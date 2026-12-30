// SPDX-License-Identifier: Apache-2.0
//! Closed Base Registry Engine package verification boundary.

#[cfg(test)]
#[path = "package/tests/change_target.rs"]
mod change_target_tests;
#[cfg(test)]
#[path = "package/tests/immediate_actions.rs"]
mod immediate_action_tests;
#[cfg(test)]
#[path = "package/tests/predecessor_predicates.rs"]
mod predecessor_predicate_tests;
#[cfg(test)]
#[path = "package/tests/predecessor_sources.rs"]
mod predecessor_source_tests;
#[cfg(test)]
#[path = "package/tests/record_timers.rs"]
mod record_timer_tests;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};

use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
#[cfg(all(test, feature = "tooling"))]
use registry_platform_config::package::write_sum_file;
use registry_platform_config::package::{
    plan_package, write_sum_file_with_mode, PackageLimits as SharedPackageLimits,
    VerifiedPackage as SharedVerifiedPackage, REVISION_FILE, SUM_FILE,
};
use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::artifacts::REGISTRY_METADATA_ARTIFACT_PATH;
#[cfg(feature = "tooling")]
use crate::compiler::module_source_digest;
use crate::compiler::{compile_project_with_assets, CompileProfile};
use crate::contract::{
    current_party_from_legacy_ownership, parse_module_yaml, parse_predecessor_module_yaml,
    parse_predecessor_project_yaml, parse_project_yaml, parse_sealed_module_yaml,
    parse_sealed_project_yaml, AccessProfileSource, ConstraintSource, FieldTypeSource,
    MembershipBoundarySource, ModuleAssetSource, PredecessorMemberships, RegistryModule,
    RegistryProject, ALPHA_MODULE_API_VERSION, ALPHA_PROJECT_API_VERSION,
};
use crate::derived_sql::MAX_DERIVED_SQL_BYTES;
use crate::generated_ddl::{
    add_blind_index_column_statement, add_column_statement, drop_spatial_bbox_function_statement,
    drop_spatial_candidate_view_statement, drop_spatial_polygon_contract_statement,
    field_rule_statement_id, generate_ddl_with_actions, quote_identifier,
    replace_length_check_statement, replace_vocabulary_check_statement,
    set_column_not_null_statement, spatial_bbox_function_statement,
    spatial_polygon_contract_statement, spatial_projection_fields, spatial_projection_statements,
    DdlInventory, DdlPolicy, DdlPolicyRole, DdlStatement, DdlStatementKind, DdlTable,
};
use crate::history_schema::{
    serialize_descriptor, HistoryEntityDescriptor, HistoryLifecycleDescriptor,
    HistoryLifecycleSource, HistorySchemaDescriptor, HISTORY_SCHEMA_ENCODING_VERSION,
};
#[cfg(feature = "tooling")]
use crate::migration_plan::{
    prepare_reviewed_migration_plan, validate_reviewed_migration_plan,
    PreparedReviewedMigrationPlan, ReviewedMigrationError, ReviewedMigrationRecovery,
    ReviewedMigrationSource, ReviewedMigrationStepDescriptor, ReviewedPlanBindings,
};
use crate::migration_plan::{
    reviewed_artifact_kind, ReviewedArtifactKind, ValidatedReviewedMigrationPlan,
};
use crate::model::CompiledStatisticalDataset;
use crate::model::{
    compiler_owned_index, CompiledAccessInventory, CompiledActionInventory, CompiledDerivedField,
    CompiledEntity, CompiledFieldEncryption, CompiledQueryInventory, CompiledQueryOperation,
    CompiledQueryTemporalValueKind, CompiledRecipients, CompiledRouteInventory,
    GENERATED_IDENTIFIER_CONSTRAINT_PREFIX,
};
use crate::physical_names::PhysicalNameInventory;
use crate::CompileFailure;
use crate::CompiledRegistry;

pub const PACKAGE_API_VERSION: &str = "id.registrystack.org/formats/breg/package/v2";
pub const PACKAGE_KIND: &str = "BRegPackage";
/// The apiVersion packages carried before the format took its
/// `id.registrystack.org` name. Every read refuses a package that carries it
/// and names the current apiVersion.
pub const RETIRED_PACKAGE_API_VERSION: &str = "registry.registrystack.org/package/v2";
pub const COMPILER_ID: &str = "breg";
pub const FIXTURE_JOURNEYS_PATH: &str = "tests/journeys.yaml";
pub const MAX_PACKAGE_SOURCE_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_RHAI_PLANNER_SOURCE_BYTES: u64 = crate::plan::MAX_PLAN_SOURCE_BYTES as u64;
pub const MAX_RHAI_PLANNER_PATH_BYTES: usize = 256;

const MANIFEST_PATH: &str = "package.json";
const MAX_MANIFEST_BYTES: u64 = 8 * 1024 * 1024;
const MAX_FILE_BYTES: u64 = MAX_PACKAGE_SOURCE_FILE_BYTES;
pub const MAX_PACKAGE_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_PACKAGE_FILES: usize = 1_024;
/// Maximum number of statements represented by one bounded package migration
/// and its durable PostgreSQL activation-ledger identity.
pub const MAX_MIGRATION_STATEMENTS: usize = 4_096;
const MAX_PATH_BYTES: usize = 512;
const MAX_PATH_COMPONENTS: usize = 16;
const MAX_MIGRATION_BASELINE_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageEnvelope {
    pub api_version: String,
    pub kind: String,
    pub manifest: PackageManifest,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageManifest {
    pub package_id: String,
    pub compiler: CompilerIdentity,
    pub engine_features: BTreeSet<PackageEngineFeature>,
    pub schema_fingerprint: String,
    pub sources: CapturedSources,
    pub files: Vec<PackageFile>,
    pub migration_plan: MigrationPlan,
}

/// Engine-owned catalog capabilities installed by the package's compiler.
/// The exact current set is mandatory hash-covered identity for every package
/// reader, including read-only predecessor planning. v0.51 and v0.52 use the
/// same markers, so exact catalog verification distinguishes their Proposal stores.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageEngineFeature {
    StatisticalReleaseStore,
    /// Spent idempotency keys are found by the verified caller, the key scope,
    /// and the key, and held responses carry a receipt horizon.
    CallerScopedIdempotency,
    /// The engine-owned durable Record timer control, binding, occurrence,
    /// current-marker, and attempt store is part of the managed catalog.
    RecordTimerStore,
}

pub(crate) fn current_engine_features() -> BTreeSet<PackageEngineFeature> {
    BTreeSet::from([
        PackageEngineFeature::StatisticalReleaseStore,
        PackageEngineFeature::CallerScopedIdempotency,
        PackageEngineFeature::RecordTimerStore,
    ])
}

fn legacy_engine_features() -> BTreeSet<PackageEngineFeature> {
    BTreeSet::from([
        PackageEngineFeature::StatisticalReleaseStore,
        PackageEngineFeature::CallerScopedIdempotency,
    ])
}

/// Every reader, a predecessor reader included, requires the current feature
/// set. The one earlier set predates every release that reads id-keyed maps,
/// so it gets the fresh-database refusal.
fn validate_engine_features(manifest: &PackageManifest) -> Result<()> {
    if manifest.engine_features == current_engine_features() {
        return Ok(());
    }
    if manifest.engine_features == legacy_engine_features() {
        return Err(PackageError::EngineFeatureUpgradeRequired);
    }
    Err(PackageError::Derivation)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompilerIdentity {
    pub id: String,
    pub source_revision: String,
    pub profile: PackageCompileProfile,
    /// The compiler's own release, distinct from the authored source revision.
    /// v0.53.0 and v0.54.0 packages did not record it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub release: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageCompileProfile {
    Production,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedSources {
    pub project: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub project_assets: Vec<String>,
    pub modules: Vec<CapturedModule>,
    pub fixture_journeys: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CapturedModule {
    pub id: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub assets: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageFile {
    pub path: String,
    pub role: PackageFileRole,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageFileRole {
    SourceProject,
    SourceProjectPlannerScript,
    SourceProjectEvidenceContract,
    SourceModule,
    SourceModuleAsset,
    SourceModulePlannerScript,
    FixtureJourneys,
    GovernedModel,
    PhysicalNameInventory,
    RouteInventory,
    AccessInventory,
    QueryInventory,
    EventInventory,
    ActionInventory,
    CallerSafeMetadata,
    GeneratedDdl,
    MigrationPlan,
    GeneratedOpenapi,
    EntityJsonSchema,
    ActionJsonSchema,
    ReviewContextSchemaIndex,
    ReviewContextJsonSchema,
    LossyManifestProjection,
    DcatCatalogProjection,
    ReviewedMigrationDescriptor,
    ReviewedMigrationStepSql,
    ReviewedMigrationAssertionSql,
    MigrationRehearsalReceipt,
    MigrationRehearsalFixture,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MigrationPlan {
    /// The digest of the package this plan migrates from, absent for the root
    /// package of a chain.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_package_digest: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_baseline: Option<CompiledRegistryMigrationBaseline>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<CompiledRegistryChange>,
    pub statements: Vec<DdlStatement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub reviewed_descriptors: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prior_schema_fingerprint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistryMigrationBaseline {
    pub package_digest: String,
    /// Hash-covered engine-owned catalog capabilities installed by the
    /// predecessor package's compiler.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub engine_features: BTreeSet<PackageEngineFeature>,
    pub registry_id: String,
    pub registry_version: String,
    pub registry_revision: String,
    #[serde(deserialize_with = "deserialize_archived_entities")]
    pub entities: BTreeMap<String, CompiledEntity>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub statistical_datasets: BTreeMap<String, CompiledStatisticalDataset>,
    #[serde(
        default,
        skip_serializing_if = "crate::external_views::CompiledExternalViews::is_empty"
    )]
    pub external_views: crate::external_views::CompiledExternalViews,
    pub physical_names: PhysicalNameInventory,
    pub routes: CompiledRouteInventory,
    pub access: CompiledAccessInventory,
    pub queries: CompiledQueryInventory,
    #[serde(default, skip_serializing_if = "CompiledActionInventory::is_empty")]
    pub actions: CompiledActionInventory,
    #[serde(default, skip_serializing_if = "CompiledRecipients::is_empty")]
    pub recipients: CompiledRecipients,
    /// The digest of the `database/ddl.sql` script the baseline package
    /// carries: the DDL its own compiler generated for this model. A plan
    /// compares it with the script the current compiler generates for the
    /// same model and refreshes compiler-owned DDL when the two differ, or
    /// when the baseline states none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generated_ddl_sha256: Option<String>,
    /// Whether an earlier release computed the sealed revisions differently
    /// than this release computes them for the same model: they cover the
    /// earlier form of a condition, or leave out the pattern of an Action
    /// input. A plan then compares what the revisions stand for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub outdated_revisions: bool,
}

/// A compiler-owned uniqueness constraint names a generated field and uses
/// the field's declared scope in order before the generated value itself.
fn deserialize_archived_entities<'de, D>(
    deserializer: D,
) -> std::result::Result<BTreeMap<String, CompiledEntity>, D::Error>
where
    D: Deserializer<'de>,
{
    let entities = BTreeMap::<String, CompiledEntity>::deserialize(deserializer)?;
    for entity in entities.values() {
        for (key, constraint) in &entity.constraints {
            let Some(field) = key.strip_prefix(GENERATED_IDENTIFIER_CONSTRAINT_PREFIX) else {
                continue;
            };
            let generation = entity
                .fields
                .get(field)
                .filter(|definition| definition.id == field)
                .and_then(|definition| definition.generate.as_ref());
            let matches_scope = matches!(
                (generation, constraint),
                (Some(generation), ConstraintSource::Unique { fields, .. })
                    if fields.split_last().is_some_and(|(generated, scope)| {
                        generated == field && scope == generation.scope.as_slice()
                            && scope.iter().all(|id| entity.fields.contains_key(id))
                    })
            );
            if !matches_scope {
                return Err(D::Error::custom("invalid generated identifier constraint"));
            }
        }
    }
    Ok(entities)
}

impl CompiledRegistryMigrationBaseline {
    pub(crate) fn generated_ddl(&self) -> DdlInventory {
        generate_ddl_with_actions(
            &self.entities,
            &self.physical_names,
            &self.actions,
            &self.access.mandate_checks,
        )
    }

    /// The baseline of a registry this compiler compiled, so the script it
    /// states is the one this compiler generates.
    pub fn from_compiled(package_digest: &str, compiled: &CompiledRegistry) -> Self {
        Self {
            package_digest: package_digest.to_owned(),
            engine_features: current_engine_features(),
            registry_id: compiled.registry_id().to_owned(),
            registry_version: compiled.version().to_owned(),
            registry_revision: compiled.revision().to_owned(),
            entities: compiled.entities().clone(),
            statistical_datasets: compiled.statistical_datasets().clone(),
            external_views: compiled.external_views().clone(),
            physical_names: compiled.physical_names().clone(),
            routes: compiled.routes().clone(),
            access: compiled.access().clone(),
            queries: compiled.queries().clone(),
            actions: compiled.actions().clone(),
            recipients: compiled.recipients().clone(),
            generated_ddl_sha256: Some(digest(compiled.ddl().script().as_bytes())),
            outdated_revisions: false,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistryChangeSet {
    pub from_package_digest: String,
    pub changes: Vec<CompiledRegistryChange>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration_plan: Option<MigrationPlan>,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistryChange {
    pub class: CompiledRegistryChangeClass,
    pub code: CompiledRegistryChangeCode,
    pub target: CompiledRegistryChangeTarget,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CompiledRegistryChangeClass {
    CompatibleAdditive,
    DataBackfillRequired,
    AccessOrDisclosureChange,
    DestructiveOrIrreversible,
    Unsupported,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CompiledRegistryChangeCode {
    RegistryIdentityChanged,
    RegistryVersionChanged,
    RecordTimerStoreAdded,
    EntityAdded,
    EntityRemoved,
    EntityPhysicalNameChanged,
    EntityRouteChanged,
    EntityMutationModeChanged,
    EntityClassificationChanged,
    EntityAccessRequirementsChanged,
    EntityAccessLogChanged,
    EntityGeoJsonChanged,
    EntityTemporalChanged,
    EntityDatasetChanged,
    EntityBatchChanged,
    EntityMembershipChanged,
    #[serde(rename = "hierarchy-added")]
    EntityHierarchyAdded,
    #[serde(rename = "hierarchy-changed")]
    EntityHierarchyChanged,
    #[serde(rename = "hierarchy-removed")]
    EntityHierarchyRemoved,
    EntityConsentRequirementsChanged,
    EntityLookupsChanged,
    EntityReadPathsChanged,
    EntityChangeControlChanged,
    EntityDisclosureConditionsChanged,
    FieldApiNameChanged,
    DerivedFieldChanged,
    RecordAttachmentSlotAdded,
    RecordAttachmentSlotRemoved,
    RecordAttachmentSlotChanged,
    FieldAddedOptional,
    FieldAddedRequired,
    FieldRemoved,
    FieldTypeChanged,
    FieldVocabularyCodesAdded,
    FieldLengthWidened,
    FieldPhysicalNameChanged,
    FieldRequirednessChanged,
    FieldGenerationChanged,
    FieldPatternAdded,
    FieldPatternChanged,
    FieldPatternRemoved,
    FieldRequiredWhenAdded,
    FieldRequiredWhenChanged,
    FieldRequiredWhenRemoved,
    FieldAllowedWhenAdded,
    FieldAllowedWhenChanged,
    FieldAllowedWhenRemoved,
    FieldEncryptionChanged,
    FieldLookupChanged,
    FieldClassificationChanged,
    FieldTemporalRoleChanged,
    DerivedRelationAdded,
    DerivedRelationRemoved,
    DerivedRelationChanged,
    ReferenceTargetChanged,
    ConstraintAdded,
    ConstraintRemoved,
    ConstraintChanged,
    IndexAdded,
    IndexRemoved,
    IndexChanged,
    AccessProfileAdded,
    AccessProfileRemoved,
    AccessProfileChanged,
    RouteAdded,
    RouteRemoved,
    RouteChanged,
    QueryInventoryChanged,
    EventAdded,
    EventRemoved,
    EventChanged,
    TimerAdded,
    TimerRemoved,
    TimerChanged,
    ActionAdded,
    ActionRemoved,
    ActionChanged,
    ConsentRecordChanged,
    RecipientOrganizationAdded,
    RecipientOrganizationRemoved,
    RecipientOrganizationChanged,
    RecipientGroupAdded,
    RecipientGroupRemoved,
    RecipientGroupChanged,
    StatisticalDatasetAdded,
    StatisticalDatasetRemoved,
    StatisticalDatasetChanged,
    ExternalViewsChanged,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistryChangeTarget {
    pub kind: CompiledRegistryChangeTargetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_type_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_id: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum CompiledRegistryChangeTargetKind {
    Registry,
    RecordType,
    RecordAttachmentSlot,
    Field,
    DerivedRelation,
    Constraint,
    Index,
    AccessProfile,
    Route,
    QueryInventory,
    Event,
    Timer,
    Action,
    Recipient,
    StatisticalDataset,
    ExternalViews,
}

/// Deployment policy for package permissions and project identity.
pub struct PackageLoadContext {
    pub posture: registry_platform_config::Posture,
}

/// Closed operator-facing migration facts retained only by a fully rederived
/// tooling inspection. This summary deliberately carries no SQL, paths,
/// identifiers, physical names, signatures, trust material, or activation
/// authority.
#[cfg(feature = "tooling")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationInspectionSummary {
    plan_kind: MigrationInspectionPlanKind,
    has_predecessor: bool,
    has_prior_baseline: bool,
    change_count: usize,
    change_counts: MigrationInspectionChangeCounts,
    generated_statement_count: usize,
    reviewed_migrations: Vec<ReviewedMigrationInspectionSummary>,
}

#[cfg(feature = "tooling")]
impl MigrationInspectionSummary {
    pub fn plan_kind(&self) -> MigrationInspectionPlanKind {
        self.plan_kind
    }

    pub fn has_predecessor(&self) -> bool {
        self.has_predecessor
    }

    pub fn has_prior_baseline(&self) -> bool {
        self.has_prior_baseline
    }

    pub fn change_count(&self) -> usize {
        self.change_count
    }

    pub fn change_counts(&self) -> &MigrationInspectionChangeCounts {
        &self.change_counts
    }

    pub fn generated_statement_count(&self) -> usize {
        self.generated_statement_count
    }

    pub fn reviewed_migrations(&self) -> &[ReviewedMigrationInspectionSummary] {
        &self.reviewed_migrations
    }
}

#[cfg(feature = "tooling")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum MigrationInspectionPlanKind {
    Initial,
    CompatibleAdditive,
    Reviewed,
}

#[cfg(feature = "tooling")]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct MigrationInspectionChangeCounts {
    compatible_additive: usize,
    data_backfill_required: usize,
    access_or_disclosure_change: usize,
    destructive_or_irreversible: usize,
    unsupported: usize,
}

#[cfg(feature = "tooling")]
impl MigrationInspectionChangeCounts {
    pub fn compatible_additive(&self) -> usize {
        self.compatible_additive
    }

    pub fn data_backfill_required(&self) -> usize {
        self.data_backfill_required
    }

    pub fn access_or_disclosure_change(&self) -> usize {
        self.access_or_disclosure_change
    }

    pub fn destructive_or_irreversible(&self) -> usize {
        self.destructive_or_irreversible
    }

    pub fn unsupported(&self) -> usize {
        self.unsupported
    }

    fn record(&mut self, class: CompiledRegistryChangeClass) {
        match class {
            CompiledRegistryChangeClass::CompatibleAdditive => self.compatible_additive += 1,
            CompiledRegistryChangeClass::DataBackfillRequired => {
                self.data_backfill_required += 1;
            }
            CompiledRegistryChangeClass::AccessOrDisclosureChange => {
                self.access_or_disclosure_change += 1;
            }
            CompiledRegistryChangeClass::DestructiveOrIrreversible => {
                self.destructive_or_irreversible += 1;
            }
            CompiledRegistryChangeClass::Unsupported => self.unsupported += 1,
        }
    }
}

#[cfg(feature = "tooling")]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewedMigrationInspectionSummary {
    change_class: CompiledRegistryChangeClass,
    recovery: ReviewedMigrationRecovery,
    lock_timeout_ms: u64,
    statement_timeout_ms: u64,
    transactional_step_count: usize,
    chunked_step_count: usize,
    pre_assertion_count: usize,
    post_assertion_count: usize,
    backup_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    chunked_step_bounds: Option<ReviewedChunkedStepBounds>,
}

#[cfg(feature = "tooling")]
impl ReviewedMigrationInspectionSummary {
    pub fn change_class(&self) -> CompiledRegistryChangeClass {
        self.change_class
    }

    pub fn recovery(&self) -> ReviewedMigrationRecovery {
        self.recovery
    }

    pub fn lock_timeout_ms(&self) -> u64 {
        self.lock_timeout_ms
    }

    pub fn statement_timeout_ms(&self) -> u64 {
        self.statement_timeout_ms
    }

    pub fn transactional_step_count(&self) -> usize {
        self.transactional_step_count
    }

    pub fn chunked_step_count(&self) -> usize {
        self.chunked_step_count
    }

    pub fn pre_assertion_count(&self) -> usize {
        self.pre_assertion_count
    }

    pub fn post_assertion_count(&self) -> usize {
        self.post_assertion_count
    }

    pub fn backup_required(&self) -> bool {
        self.backup_required
    }

    pub fn chunked_step_bounds(&self) -> Option<&ReviewedChunkedStepBounds> {
        self.chunked_step_bounds.as_ref()
    }
}

#[cfg(feature = "tooling")]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReviewedChunkedStepBounds {
    minimum_chunk_size: u32,
    maximum_chunk_size: u32,
    maximum_total_rows: u64,
}

#[cfg(feature = "tooling")]
impl ReviewedChunkedStepBounds {
    pub fn minimum_chunk_size(&self) -> u32 {
        self.minimum_chunk_size
    }

    pub fn maximum_chunk_size(&self) -> u32 {
        self.maximum_chunk_size
    }

    pub fn maximum_total_rows(&self) -> u64 {
        self.maximum_total_rows
    }
}

/// A closed package rederived for read-only comparison.
///
/// Unlike [`VerifiedPackage`], this type cannot authorize startup or apply.
pub struct IntegrityInspectedPackage {
    package_digest: String,
    schema_fingerprint: String,
    registry: CompiledRegistry,
    #[cfg(feature = "tooling")]
    migration: MigrationInspectionSummary,
}

impl IntegrityInspectedPackage {
    pub fn package_digest(&self) -> &str {
        &self.package_digest
    }

    /// The fingerprint bound by the inspected package, not a measurement of a live database.
    pub fn schema_fingerprint(&self) -> &str {
        &self.schema_fingerprint
    }

    pub fn registry(&self) -> &CompiledRegistry {
        &self.registry
    }

    /// Return a value-minimized operator summary. Its presence proves only
    /// package closure and derivation, never startup readiness, database
    /// state, or activation authority.
    #[cfg(feature = "tooling")]
    pub fn migration_summary(&self) -> &MigrationInspectionSummary {
        &self.migration
    }
}

/// A predecessor package verified for read-only successor planning. It proves
/// the package bytes against their sum file, but it does not rederive
/// historical generated artifacts with the current compiler and cannot
/// authorize startup or package execution.
pub struct VerifiedPredecessorPackage {
    manifest: PackageManifest,
    package_digest: String,
    migration_baseline: CompiledRegistryMigrationBaseline,
    /// The archived governed model, as read. The migration baseline holds
    /// only what the change set compares, so the unattended answer reads the
    /// rest here without changing what the package seals.
    governed_model: Value,
    /// The archived access inventory, as read, for the same answer.
    access_inventory: Value,
    translated_proposal_ownership_revision: Option<String>,
    history_schema_descriptor: HistorySchemaDescriptor,
    legacy_display: bool,
}

impl VerifiedPredecessorPackage {
    pub fn package_id(&self) -> &str {
        &self.manifest.package_id
    }

    pub fn package_digest(&self) -> &str {
        &self.package_digest
    }

    pub fn schema_fingerprint(&self) -> &str {
        &self.manifest.schema_fingerprint
    }

    /// The compiler release that sealed the package, absent for v0.53 and
    /// v0.54 seals.
    pub fn compiler_release(&self) -> Option<&str> {
        self.manifest.compiler.release.as_deref()
    }

    /// Every packaged file, as the sealed manifest lists it.
    #[cfg(feature = "tooling")]
    pub(crate) fn files(&self) -> &[PackageFile] {
        &self.manifest.files
    }

    pub fn migration_baseline(&self) -> &CompiledRegistryMigrationBaseline {
        &self.migration_baseline
    }

    pub(crate) fn crosses_compiler_release(&self, successor: &VerifiedPackage) -> bool {
        successor.built_by_this_release()
            && self.manifest.compiler.release != successor.manifest().compiler.release
    }

    /// Whether this predecessor was sealed before v0.60.0 introduced the
    /// bounded hook-retention function and revoked runtime table `DELETE` on
    /// the delivery tables.
    pub(crate) fn predates_hook_retention_function(&self) -> bool {
        sealed_by_an_earlier_release(&self.manifest.compiler, "0.60.0")
    }

    /// Whether this predecessor was sealed before v0.61.0 introduced the
    /// prepared-indexes ledger.
    pub(crate) fn predates_prepared_indexes(&self) -> bool {
        sealed_by_an_earlier_release(&self.manifest.compiler, "0.61.0")
    }

    pub(crate) fn membership_locks(&self) -> crate::membership::MembershipLocks {
        match self.compiler_release().and_then(parse_compiler_release) {
            Some([0, 58, _]) => crate::membership::MembershipLocks::V058,
            _ => crate::membership::MembershipLocks::Current,
        }
    }

    /// Historical v0.55.x development compatibility: while the compiler version
    /// remained on v0.55.x, a predecessor could carry legacy display blocks
    /// with the same reported release. On v0.56.0 and later, v0.55.x
    /// predecessors cross compiler releases instead.
    pub(crate) fn converts_legacy_display_in_same_release(
        &self,
        successor: &VerifiedPackage,
    ) -> bool {
        let current = env!("CARGO_PKG_VERSION");
        self.legacy_display
            && matches!(parse_compiler_release(current), Some([0, 55, _]))
            && self.manifest.compiler.release.as_deref() == Some(current)
            && successor.manifest().compiler.release.as_deref() == Some(current)
    }

    /// Whether the successor's governed model is the one this package
    /// governs, byte for byte or through the proposal-ownership translation
    /// an earlier release recorded.
    /// The archived governed model document, as verified against the sum
    /// file.
    pub fn governed_model(&self) -> &Value {
        &self.governed_model
    }

    /// The archived access inventory document, as verified against the sum
    /// file.
    pub fn access_inventory(&self) -> &Value {
        &self.access_inventory
    }

    pub(crate) fn governs_the_same_model(&self, successor: &VerifiedPackage) -> bool {
        successor.manifest().files.iter().any(|file| {
            file.role == PackageFileRole::GovernedModel
                && (file.sha256 == self.migration_baseline.registry_revision
                    || Some(file.sha256.as_str())
                        == self.translated_proposal_ownership_revision.as_deref())
        })
    }

    /// The archived engine markers, governed model, and generated DDL must
    /// agree with the verified successor. This identifies a candidate for
    /// engine-only migration; the seal and live catalogs decide its layout.
    pub(crate) fn matches_engine_only_successor(&self, successor: &VerifiedPackage) -> bool {
        let manifest = successor.manifest();
        let plan = &manifest.migration_plan;
        plan.from_package_digest.as_deref() == Some(self.package_digest())
            && plan.prior_baseline.as_ref() == Some(self.migration_baseline())
            && self.manifest.package_id == manifest.package_id
            && self.manifest.engine_features == manifest.engine_features
            && self.governs_the_same_model(successor)
            && manifest.files.iter().any(|file| {
                file.role == PackageFileRole::GeneratedDdl
                    && Some(file.sha256.as_str())
                        == self.migration_baseline.generated_ddl_sha256.as_deref()
            })
    }

    /// Return the retained schema descriptor derived from the predecessor's
    /// verified governed model. This descriptor preserves only the
    /// historical snapshot decode contract; it never authorizes startup,
    /// runtime access, SQL execution, or successor activation.
    pub fn history_schema_descriptor(&self) -> HistorySchemaDescriptor {
        self.history_schema_descriptor.clone()
    }
}

/// A package whose filesystem closure, sum file, sources, compiler
/// derivation, generated bytes, and migration plan have all been verified.
pub struct VerifiedPackage {
    posture: registry_platform_config::Posture,
    placeholder_identity: bool,
    manifest: PackageManifest,
    registry: CompiledRegistry,
    /// The packaged governed model, as verified against the sum file.
    governed_model: Value,
    package_digest: String,
    reviewed_migration_plan: Option<ValidatedReviewedMigrationPlan>,
}

impl VerifiedPackage {
    pub fn posture(&self) -> registry_platform_config::Posture {
        self.posture
    }

    /// The packaged governed model document, as verified against the sum
    /// file.
    pub fn governed_model(&self) -> &Value {
        &self.governed_model
    }

    pub(crate) fn record_posture_settings(
        &self,
        report: &mut registry_platform_config::PostureReport,
    ) {
        if self.placeholder_identity {
            crate::compiler::record_placeholder_identity(report);
        }
    }

    pub fn manifest(&self) -> &PackageManifest {
        &self.manifest
    }

    /// Whether the package was sealed before v0.63.0 introduced the table of
    /// continued Action revisions, so its schema fingerprint leaves it out.
    pub(crate) fn predates_action_continuations(&self) -> bool {
        sealed_by_an_earlier_release(&self.manifest.compiler, "0.63.0")
    }

    /// Whether this release's compiler sealed the package, so what this
    /// release computes for it is what the seal covers.
    pub(crate) fn built_by_this_release(&self) -> bool {
        self.manifest.compiler.release.as_deref() == Some(env!("CARGO_PKG_VERSION"))
    }

    pub fn registry(&self) -> &CompiledRegistry {
        &self.registry
    }

    /// Resolved reviewed SQL and evidence, present only after tooling-owned AST
    /// validation. Runtime-only package loading carries no authored-SQL parser.
    #[must_use]
    pub fn reviewed_migration_plan(&self) -> Option<&ValidatedReviewedMigrationPlan> {
        self.reviewed_migration_plan.as_ref()
    }

    /// The package identity: the SHA-256 of its `SHA256SUMS` file.
    pub fn package_digest(&self) -> &str {
        &self.package_digest
    }

    /// The value-minimized summary of the steps this package's plan runs,
    /// as `bregctl migration explain` reports it.
    #[cfg(feature = "tooling")]
    pub fn migration_summary(&self) -> Result<MigrationInspectionSummary> {
        migration_inspection_summary(&self.manifest, self.reviewed_migration_plan.as_ref())
    }
}

/// The recovery path when an older package format requires a fresh database.
pub const FRESH_DATABASE_PATH: &str = "create a fresh database, rebuild the package with this release's `bregctl test` and `bregctl package`, and run `bregctl apply --package DIR --initial`";

/// The refusal and recovery path for a retained package that a supported
/// predecessor release sealed in the authored `display` format. Startup,
/// the package refusal and `bregctl` guidance share this text.
pub const PREDECESSOR_SUCCESSOR_PATH: &str = "the package was sealed by a supported predecessor release in the authored `display` format, which this release reads only as the baseline for a successor. Keep the database. Convert the authored project with this release's `convert-display.py`, build a successor with this release's `bregctl test` and `bregctl package`, each with `--baseline-package` naming the original package, run `bregctl verify` on the successor, then `bregctl plan` and `bregctl apply` it";

/// The refusal and recovery path for a package that this release does not
/// generate again byte for byte, such as one that an earlier release sealed.
/// Startup and the package refusal share this text.
pub const REBUILD_SUCCESSOR_PATH: &str = "this release generates other files from the sources of the package than the package holds, so it does not serve the package. Keep the database and the package. If this same build of BReg made the package, the package was changed: restore the original. Otherwise build a successor with this release's `bregctl test` and `bregctl package`, each with `--baseline-package` naming the active package, then run `bregctl plan` and `bregctl apply`";

/// The refusal and recovery path for a package in the retired apiVersion.
/// Startup and the package refusal share this text.
pub const RETIRED_PACKAGE_PATH: &str = "the package carries the retired apiVersion registry.registrystack.org/package/v2, which BReg used through v0.39.x. Keep its database for reconciliation and inspect the original package with the BReg release line that sealed it. To deploy this release, create a fresh database, rebuild the package with this release's `bregctl test` and `bregctl package`, and run `bregctl apply --package DIR --initial`";

/// Recovery for a retained database when the reader cannot identify the cause.
pub const PREDECESSOR_UPGRADE_PATH: &str = "Keep the original seal and inspect it with the release line that sealed it. If it contains WASM, first replace the handlers, settle retained deliveries and activate a WASM-free successor on that same release. Then start with the release that follows the one that sealed the package, either its next patch or the next minor release, and use each release's tools to build and activate a successor one release at a time. From a v0.58.x seal, use v0.60.0 as the next release. See https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#upgrade-a-retained-breg-database";

/// Alpha packages need the stable format conversion before later upgrades.
pub const PREDECESSOR_ALPHA_PATH: &str = "Inspect the original package with the release line that sealed it (v0.52.x for packages sealed on that line). Follow the stable format conversion, then upgrade one release at a time. Use each intervening release's tools to build and activate a successor. See https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#move-to-stable-format-identifiers";

/// The refusal and recovery path for an unmarked v1 seal from v0.53.0 or
/// v0.54.0. Startup, the package refusal and `bregctl` guidance share this
/// text.
pub const PREDECESSOR_UNMARKED_V1_BRIDGE_PATH: &str = "this release cannot read a v1 package sealed without a recorded compiler release (v0.53.0 or v0.54.0). Retain the database and original seal. Use the supported BReg v0.55.1 bridge to activate a successor from the original seal. Then upgrade one release at a time, using each release's tools to build and activate a successor. See https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#recover-retained-breg-state-with-v0551";

/// Value-free failures. Paths, source values, SQL, key material, signatures,
/// and deployment bindings are deliberately absent from both Display and Debug.
#[derive(Debug, Error, Clone, Eq, PartialEq)]
pub enum PackageError {
    #[error("the package path is unsafe")]
    UnsafePath,
    #[error("the package exceeds its resource bounds")]
    Bounds,
    #[error("the package could not be read")]
    Read,
    #[error("the package is not canonical JSON")]
    CanonicalJson,
    #[error("the package filesystem closure is invalid")]
    Closure,
    #[error("the package integrity check failed")]
    Integrity,
    #[error("the shared package envelope is invalid")]
    Envelope,
    /// The package at `package.root` is not the one the runtime file's
    /// `package.expectedDigest` pins. Both digests are package identities,
    /// not secrets, so the refusal names them.
    #[error("{0}")]
    ExpectedDigestMismatch(registry_platform_config::blocks::PackageDigestMismatch),
    #[error("the package identity binding is invalid")]
    Binding,
    #[error("the package compiler derivation failed")]
    Derivation,
    /// Another release sealed the package, its sources use a historical
    /// spelling, or its content is not what a compiler generated.
    #[error("{path}", path = REBUILD_SUCCESSOR_PATH)]
    GeneratedArtifactsMismatch,
    #[error("this release cannot read the sealed predecessor. {path}", path = PREDECESSOR_UPGRADE_PATH)]
    PredecessorUnreadable,
    #[error("this release cannot read the predecessor's v1alpha1 project or module format. {path}", path = PREDECESSOR_ALPHA_PATH)]
    PredecessorAlphaFormat,
    #[error("{path}", path = PREDECESSOR_UNMARKED_V1_BRIDGE_PATH)]
    PredecessorReleaseUnmarked,
    #[error("{}", predecessor_release_unsupported(*major, *minor, *patch))]
    PredecessorReleaseUnsupported { major: u64, minor: u64, patch: u64 },
    #[error(
        "the predecessor predates the Record timer store. Use the BReg release line that sealed it (v0.44.x or earlier) to inspect the original package and retain its database for reconciliation. BReg v0.45.0 introduced a fresh baseline. To deploy this release, {path}",
        path = FRESH_DATABASE_PATH
    )]
    PredecessorBeforeRecordTimers,
    /// A package whose generated files name a Record type `entityId`, as
    /// releases up to v0.41.0 wrote them.
    #[error(
        "the package names a Record type `entityId`, as v0.41.0 and earlier wrote it, where this release writes `recordType`. It cannot be upgraded in place: {path}",
        path = FRESH_DATABASE_PATH
    )]
    EntityIdMember,
    /// A package built before this release, whose stored sources this
    /// release's reader refuses. The detail is a value-free diagnosis of
    /// the source format or the reader's own diagnostics.
    #[error(
        "the package's stored sources do not compile with this bregctl: {0}. If this same build of BReg made the package, the package was changed: restore the original. Otherwise it requires a fresh database: {path}",
        path = FRESH_DATABASE_PATH
    )]
    PreviousReleaseSources(String),
    /// A package a supported predecessor release sealed, whose only source
    /// refusal is the authored `display` format this release reads only as a
    /// successor baseline. Its database is retained.
    #[error("{path}", path = PREDECESSOR_SUCCESSOR_PATH)]
    PredecessorAuthoredDisplay,
    #[error(
        "the package was built before this release and predates the required Record timer store. It cannot be upgraded in place: {path}",
        path = FRESH_DATABASE_PATH
    )]
    EngineFeatureUpgradeRequired,
    #[error("the package carries a local-only deployment identity")]
    DeploymentIdentity,
    #[error("the package migration plan is invalid")]
    MigrationPlan,
    #[error("the package permissions are unsafe")]
    Permissions,
    /// The package carries [`RETIRED_PACKAGE_API_VERSION`]. A package is
    /// generated and never edited, so the fix is a rebuild with this release.
    #[error(
        "{path}. The current apiVersion is `{current}`",
        path = RETIRED_PACKAGE_PATH,
        current = PACKAGE_API_VERSION
    )]
    RetiredApiVersion,
    // The wrapped reason is one of `ReviewedMigrationError`'s own fixed,
    // value-free messages, so it carries no source value either.
    #[cfg(feature = "tooling")]
    #[error("the reviewed migration plan was refused: {0}")]
    ReviewedMigration(ReviewedMigrationError),
}

/// The refusal for a package sealed by another release that this release
/// does not read. It names the step an adopter runs next.
fn predecessor_release_unsupported(major: u64, minor: u64, patch: u64) -> String {
    if predecessor_release_is_later_than_reader(major, minor, patch) {
        format!(
            "the package was sealed by BReg v{major}.{minor}.{patch}, a later release than this one, and packages apply forward only. Use BReg v{major}.{minor}.{patch} or a later release with this database"
        )
    } else {
        format!(
            "the package was sealed by BReg v{major}.{minor}.{patch}, outside this release's supported upgrade path. Use the release that follows v{major}.{minor}.{patch}, its next patch or the next minor release. Rebuild the project using `bregctl package --baseline-package <this package directory>` and activate the successor with `bregctl apply`. Repeat one release at a time. From a v0.58.x seal, use v0.60.0 as the next release. See https://docs.registrystack.org/operate/advanced/upgrade-and-retire/#upgrade-a-retained-breg-database"
        )
    }
}

/// Whether a predecessor package was sealed by a later BReg release than this
/// reader.
#[must_use]
pub fn predecessor_release_is_later_than_reader(major: u64, minor: u64, patch: u64) -> bool {
    parse_compiler_release(env!("CARGO_PKG_VERSION"))
        .is_some_and(|reader| [major, minor, patch] > reader)
}

pub type Result<T> = std::result::Result<T, PackageError>;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageSourceFile {
    pub path: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageModuleSource {
    pub id: String,
    pub path: String,
    pub bytes: Vec<u8>,
    pub assets: Vec<PackageSourceFile>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PackageMigrationPlanInput {
    InitialCompiledDdl,
    Successor {
        prior_registry: Box<CompiledRegistry>,
    },
    SuccessorFromBaseline {
        prior_baseline: Box<CompiledRegistryMigrationBaseline>,
    },
    #[cfg(feature = "tooling")]
    ReviewedSuccessor {
        prior_registry: Box<CompiledRegistry>,
        prior_schema_fingerprint: String,
        migrations: Vec<ReviewedMigrationSource>,
    },
    #[cfg(feature = "tooling")]
    ReviewedSuccessorFromBaseline {
        prior_baseline: Box<CompiledRegistryMigrationBaseline>,
        prior_schema_fingerprint: String,
        migrations: Vec<ReviewedMigrationSource>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PackageBuildRequest {
    /// The digest of the predecessor package, absent for the root package of
    /// a chain.
    pub from_package_digest: Option<String>,
    pub compiler_source_revision: String,
    pub schema_fingerprint: String,
    pub project: PackageSourceFile,
    pub modules: Vec<PackageModuleSource>,
    pub fixture_journeys: PackageSourceFile,
    pub migration_plan: PackageMigrationPlanInput,
}

/// A deterministic package payload. Its identity, the digest of its sum file,
/// exists once it is published.
#[derive(Debug)]
pub struct PreparedPackage {
    manifest: PackageManifest,
    registry: CompiledRegistry,
    files: BTreeMap<String, Vec<u8>>,
}

impl PreparedPackage {
    pub fn manifest(&self) -> &PackageManifest {
        &self.manifest
    }

    /// The exact Production compilation captured by this candidate package.
    pub fn registry(&self) -> &CompiledRegistry {
        &self.registry
    }

    pub fn file_bytes(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// The reviewed migration plan this candidate carries, validated again
    /// from its captured files exactly as package loading validates it.
    #[cfg(feature = "tooling")]
    pub fn reviewed_migration_plan(&self) -> Result<Option<ValidatedReviewedMigrationPlan>> {
        rederive_reviewed_migration_plan(&self.manifest, &self.files, &self.registry)
    }

    pub fn envelope(&self) -> PackageEnvelope {
        PackageEnvelope {
            api_version: PACKAGE_API_VERSION.to_owned(),
            kind: PACKAGE_KIND.to_owned(),
            manifest: self.manifest.clone(),
        }
    }

    fn manifest_bytes(&self) -> Result<Vec<u8>> {
        let bytes = canonicalize_json(
            &serde_json::to_value(self.envelope()).map_err(|_| PackageError::CanonicalJson)?,
        )
        .map_err(|_| PackageError::CanonicalJson)?;
        if bytes.len() as u64 > MAX_MANIFEST_BYTES {
            return Err(PackageError::Bounds);
        }
        Ok(bytes)
    }

    /// The package identity this candidate has once published without a
    /// `REVISION` file: the digest of the sum file over its files and
    /// manifest. Nothing is written.
    pub fn package_digest(&self) -> Result<String> {
        let mut files = self.files.clone();
        let manifest_bytes = self.manifest_bytes()?;
        files.insert(MANIFEST_PATH.to_owned(), manifest_bytes);
        plan_package(
            Path::new("."),
            &files,
            None,
            &shared_package_limits(),
            "bregctl package",
        )
        .map_err(|_| PackageError::Bounds)
    }

    /// Publish into a new package directory. The manifest and then the sum
    /// file are written last, so a partial directory is never accepted as a
    /// package by `load_package`.
    pub fn publish_to_directory(&self, destination: &Path) -> Result<SharedVerifiedPackage> {
        self.publish_to_directory_with_revision(destination, None)
    }

    /// Publish inside the shared Registry Stack package envelope, optionally
    /// with a `REVISION` file. The deployment package is readable by a
    /// separate runtime user.
    pub fn publish_to_directory_with_revision(
        &self,
        destination: &Path,
        revision: Option<&str>,
    ) -> Result<SharedVerifiedPackage> {
        self.publish(destination, revision, 0o755, 0o644)
    }

    /// Publish a local package with owner-only Unix permissions. Package
    /// bytes and digest are independent of the permissions used to write it.
    pub fn publish_private_to_directory_with_revision(
        &self,
        destination: &Path,
        revision: Option<&str>,
    ) -> Result<SharedVerifiedPackage> {
        self.publish(destination, revision, 0o700, 0o600)
    }

    fn publish(
        &self,
        destination: &Path,
        revision: Option<&str>,
        directory_mode: u32,
        file_mode: u32,
    ) -> Result<SharedVerifiedPackage> {
        let manifest_bytes = self.manifest_bytes()?;
        reject_symlink_components(destination)?;
        if destination.exists() {
            return Err(PackageError::Closure);
        }
        let parent = destination.parent().ok_or(PackageError::UnsafePath)?;
        reject_symlink_components(parent)?;
        if !parent.is_dir() {
            return Err(PackageError::UnsafePath);
        }
        let directories = &mut fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;

            directories.mode(0o700);
        }
        directories
            .create(destination)
            .map_err(|_| PackageError::Closure)?;
        let publish = (|| {
            // Keep the root private until even a package for a separate
            // runtime user has a complete, verified envelope.
            set_directory_permissions(destination, 0o700)?;
            let mut created_directories = BTreeSet::new();
            for (path, bytes) in &self.files {
                let relative = Path::new(path);
                let parent = relative.parent().ok_or(PackageError::UnsafePath)?;
                let mut directory = destination.to_path_buf();
                for component in parent.components() {
                    directory.push(component.as_os_str());
                    if created_directories.insert(directory.clone()) {
                        directories
                            .create(&directory)
                            .map_err(|_| PackageError::Closure)?;
                        set_directory_permissions(&directory, directory_mode)?;
                    }
                }
                write_new_file(&destination.join(relative), bytes, file_mode)?;
            }
            write_new_file(&destination.join(MANIFEST_PATH), &manifest_bytes, file_mode)?;
            let package = write_sum_file_with_mode(
                destination,
                revision,
                &shared_package_limits(),
                "bregctl package",
                file_mode,
            )
            .map_err(|_| PackageError::Closure)?;
            set_directory_permissions(destination, directory_mode)?;
            Ok(package)
        })();
        if publish.is_err() {
            let _ = remove_created_package_dir(destination);
        }
        publish
    }
}

pub(crate) fn shared_package_limits() -> SharedPackageLimits {
    SharedPackageLimits {
        max_files: MAX_PACKAGE_FILES + 2,
        max_file_bytes: MAX_FILE_BYTES,
        max_total_bytes: MAX_PACKAGE_BYTES,
        max_depth: MAX_PATH_COMPONENTS,
        max_path_bytes: MAX_PATH_BYTES,
    }
}

/// Compare two compiled Registries by stable logical identifiers and return a
/// value-free change set. The embedded migration plan is present only when
/// every change is compiler-owned and can be applied without reviewed SQL.
pub fn compiled_registry_change_set(
    previous: &CompiledRegistry,
    candidate: &CompiledRegistry,
    from_package_digest: &str,
) -> CompiledRegistryChangeSet {
    let previous_baseline =
        CompiledRegistryMigrationBaseline::from_compiled(from_package_digest, previous);
    compiled_registry_change_set_from_baseline(&previous_baseline, candidate, from_package_digest)
}

/// Compare a retained predecessor baseline with the current candidate without
/// reconstructing or executing the predecessor compiler model.
pub fn compiled_registry_change_set_from_baseline(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    from_package_digest: &str,
) -> CompiledRegistryChangeSet {
    let candidate_baseline = CompiledRegistryMigrationBaseline::from_compiled("", candidate);
    let mut changes = Vec::new();
    compare_engine_features(previous, &candidate_baseline, &mut changes);
    compare_registry_identity(previous, &candidate_baseline, &mut changes);
    compare_entities(previous, &candidate_baseline, &mut changes);
    compare_statistical_datasets(previous, &candidate_baseline, &mut changes);
    let external_behavior = |views: &crate::external_views::CompiledExternalViews| {
        let mut views = views.clone();
        for record_type in views.record_types.values_mut() {
            record_type.label = None;
            record_type.description = None;
            record_type.title_field = None;
        }
        views
    };
    if external_behavior(&previous.external_views)
        != external_behavior(&candidate_baseline.external_views)
    {
        push_change(
            &mut changes,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeCode::ExternalViewsChanged,
            target(CompiledRegistryChangeTargetKind::ExternalViews, None, None),
        );
    }
    compare_routes(previous, &candidate_baseline, &mut changes);
    compare_query_inventory(previous, &candidate_baseline, &mut changes);
    compare_actions(previous, &candidate_baseline, &mut changes);
    compare_recipients(previous, &candidate_baseline, &mut changes);
    sort_changes(&mut changes);
    changes.dedup();

    let mut change_set = CompiledRegistryChangeSet {
        from_package_digest: from_package_digest.to_owned(),
        changes,
        migration_plan: None,
    };
    if change_set
        .changes
        .iter()
        .all(|change| applicable_without_review(previous, &candidate_baseline, change))
    {
        change_set.migration_plan = Some(additive_migration_plan(
            previous,
            candidate,
            from_package_digest,
            change_set.changes.clone(),
        ));
    }
    change_set
}

fn compare_engine_features(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    if previous.engine_features == candidate.engine_features {
        return;
    }
    push_change(
        changes,
        if previous.engine_features == legacy_engine_features()
            && candidate.engine_features == current_engine_features()
        {
            CompiledRegistryChangeClass::CompatibleAdditive
        } else {
            CompiledRegistryChangeClass::Unsupported
        },
        CompiledRegistryChangeCode::RecordTimerStoreAdded,
        target(CompiledRegistryChangeTargetKind::Registry, None, None),
    );
}

/// Convert a value-free change set into an applicable migration plan only when
/// the compiler can apply it without reviewed SQL.
pub fn change_set_to_applicable_migration_plan(
    change_set: &CompiledRegistryChangeSet,
) -> Result<MigrationPlan> {
    change_set
        .migration_plan
        .clone()
        .ok_or(PackageError::MigrationPlan)
}

/// The changes the compiler cannot apply without a reviewed migration. The
/// change set carries a migration plan exactly when there is none of them.
#[must_use]
pub fn changes_needing_review<'a>(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    changes: &'a [CompiledRegistryChange],
) -> Vec<&'a CompiledRegistryChange> {
    let candidate = CompiledRegistryMigrationBaseline::from_compiled("", candidate);
    changes
        .iter()
        .filter(|change| !applicable_without_review(previous, &candidate, change))
        .collect()
}

fn applicable_without_review(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    change: &CompiledRegistryChange,
) -> bool {
    match change.class {
        CompiledRegistryChangeClass::CompatibleAdditive => true,
        CompiledRegistryChangeClass::AccessOrDisclosureChange
            if change.code == CompiledRegistryChangeCode::QueryInventoryChanged =>
        {
            automatic_query_inventory_change(previous, candidate, change)
        }
        CompiledRegistryChangeClass::AccessOrDisclosureChange
            if matches!(
                change.target.kind,
                CompiledRegistryChangeTargetKind::Action | CompiledRegistryChangeTargetKind::Timer
            ) =>
        {
            false
        }
        CompiledRegistryChangeClass::AccessOrDisclosureChange => true,
        _ => false,
    }
}

fn compare_registry_identity(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    if previous.registry_id != candidate.registry_id
        || previous.registry_version != candidate.registry_version
    {
        push_change(
            changes,
            CompiledRegistryChangeClass::Unsupported,
            CompiledRegistryChangeCode::RegistryIdentityChanged,
            target(CompiledRegistryChangeTargetKind::Registry, None, None),
        );
    }
    if previous.registry_version != candidate.registry_version {
        push_change(
            changes,
            CompiledRegistryChangeClass::Unsupported,
            CompiledRegistryChangeCode::RegistryVersionChanged,
            target(CompiledRegistryChangeTargetKind::Registry, None, None),
        );
    }
}

fn compare_statistical_datasets(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    for (id, before) in &previous.statistical_datasets {
        match candidate.statistical_datasets.get(id) {
            None => push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::StatisticalDatasetRemoved,
                target(
                    CompiledRegistryChangeTargetKind::StatisticalDataset,
                    None,
                    Some(id),
                ),
            ),
            Some(after) if !statistical_dataset_behavior_eq(before.clone(), after.clone()) => {
                push_change(
                    changes,
                    CompiledRegistryChangeClass::AccessOrDisclosureChange,
                    CompiledRegistryChangeCode::StatisticalDatasetChanged,
                    target(
                        CompiledRegistryChangeTargetKind::StatisticalDataset,
                        None,
                        Some(id),
                    ),
                );
            }
            Some(_) => {}
        }
    }
    for id in candidate.statistical_datasets.keys() {
        if !previous.statistical_datasets.contains_key(id) {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::StatisticalDatasetAdded,
                target(
                    CompiledRegistryChangeTargetKind::StatisticalDataset,
                    None,
                    Some(id),
                ),
            );
        }
    }
}

/// The timers as a plan compares them. When an earlier release computed the
/// sealed revisions differently, the timer's own members and the behavior of
/// its Action decide instead. A map of equalities had no order, so conditions
/// compare in their canonical form.
fn comparable_timers(
    entity: &CompiledEntity,
    actions: &CompiledActionInventory,
    outdated_revisions: bool,
) -> BTreeMap<String, crate::model::CompiledTimer> {
    let mut timers = entity.timers.clone();
    for timer in timers.values_mut().filter(|_| outdated_revisions) {
        if let Some(when) = &mut timer.when {
            when.expr = when.expr.canonicalized();
        }
        timer.definition_revision.clear();
        timer.system_grant.revision.clear();
        timer.system_grant.action_revision.clear();
        if let Some(action) = actions
            .actions
            .iter()
            .find(|action| action.id == timer.invoke)
        {
            timer.action_revision = crate::immediate_actions::migration_review_revision(action);
        }
    }
    timers
}

pub(crate) fn statistical_dataset_behavior_eq(
    mut before: CompiledStatisticalDataset,
    mut after: CompiledStatisticalDataset,
) -> bool {
    for dataset in [&mut before, &mut after] {
        dataset.display = Default::default();
        dataset.measure_display.clear();
        dataset.historical_statistics = false;
        for profile in dataset.access_profiles.values_mut() {
            profile.display = Default::default();
        }
        for hook in &mut dataset.hooks {
            hook.display = Default::default();
        }
    }
    before == after
}

fn access_profile_behavior(profile: &AccessProfileSource) -> AccessProfileSource {
    let mut profile = profile.clone();
    profile.display = Default::default();
    profile
}

#[cfg(feature = "tooling")]
pub(crate) fn access_profile_behavior_eq(
    before: &AccessProfileSource,
    after: &AccessProfileSource,
) -> bool {
    access_profile_behavior(before) == access_profile_behavior(after)
}

impl CompiledRegistryChangeCode {
    /// The sentence an adopter needs beyond the code name, for `diff` output and
    /// for a review refusal that lists the change. `None` when the code name is
    /// the whole story.
    pub fn explanation(self) -> Option<&'static str> {
        match self {
            Self::RegistryVersionChanged => Some(
                "project.version is bound to the database for its lifetime: an installed database keeps the registry identity it was initialized with, so a package that changes the version can only initialize a new database, never migrate this one",
            ),
            Self::FieldEncryptionChanged => Some(
                "turning field encryption on rekeys storage behind a reviewed backfill before the plaintext column retires; Phase 1 does not support turning encryption off",
            ),
            Self::FieldLookupChanged => Some(
                "changing only the normalization list of an already-encrypted field's blind-index lookup re-derives every stored digest from its envelope behind a reviewed field-encryption backfill; adding, removing, or changing the uniqueness of the lookup is unsupported",
            ),
            Self::FieldAddedRequired => Some(
                "a required field on an existing entity needs a reviewed backfill; when the field is encrypted, add it as optional, populate it through authorized Registry writes, then make it required in a later package",
            ),
            Self::FieldGenerationChanged => Some(
                "enabling generation on a retained field needs a reviewed backfill of missing values; changing or removing an active generator is unsupported",
            ),
            Self::RecordAttachmentSlotRemoved | Self::RecordAttachmentSlotChanged => Some(
                "a record attachment slot id and its policy remain stable while retained record files can name it. Keep the existing slot unchanged and add a new slot id for a different policy",
            ),
            _ => None,
        }
    }
}

fn compare_entities(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    for (entity_id, previous_entity) in &previous.entities {
        let Some(candidate_entity) = candidate.entities.get(entity_id) else {
            for slot_id in previous_entity.attachments.keys() {
                push_change(
                    changes,
                    CompiledRegistryChangeClass::Unsupported,
                    CompiledRegistryChangeCode::RecordAttachmentSlotRemoved,
                    target(
                        CompiledRegistryChangeTargetKind::RecordAttachmentSlot,
                        Some(entity_id.as_str()),
                        Some(slot_id.as_str()),
                    ),
                );
            }
            for field_id in previous_entity
                .fields
                .iter()
                .filter_map(|(field_id, field)| field.generate.is_some().then_some(field_id))
            {
                push_removed_generator_change(changes, entity_id, field_id);
            }
            push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::EntityRemoved,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
            continue;
        };
        if previous_entity.physical_table != candidate_entity.physical_table {
            push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::EntityPhysicalNameChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.route != candidate_entity.route {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityRouteChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.mutation_mode != candidate_entity.mutation_mode
            || previous_entity.tombstone != candidate_entity.tombstone
        {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityMutationModeChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.classification != candidate_entity.classification {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityClassificationChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.access_requirements != candidate_entity.access_requirements {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityAccessRequirementsChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.access_log != candidate_entity.access_log {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityAccessLogChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.consent_record != candidate_entity.consent_record {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::ConsentRecordChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.geojson != candidate_entity.geojson {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::EntityGeoJsonChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        if previous_entity.temporal != candidate_entity.temporal {
            push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::EntityTemporalChanged,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
        compare_map(
            entity_id,
            &previous_entity.attachments,
            &candidate_entity.attachments,
            CompiledRegistryChangeTargetKind::RecordAttachmentSlot,
            CompiledRegistryChangeCode::RecordAttachmentSlotAdded,
            CompiledRegistryChangeCode::RecordAttachmentSlotRemoved,
            CompiledRegistryChangeCode::RecordAttachmentSlotChanged,
            CompiledRegistryChangeClass::CompatibleAdditive,
            CompiledRegistryChangeClass::Unsupported,
            CompiledRegistryChangeClass::Unsupported,
            changes,
        );
        compare_fields(entity_id, previous_entity, candidate_entity, changes);
        compare_derived_relations(entity_id, previous_entity, candidate_entity, changes);
        compare_entity_authority(entity_id, previous_entity, candidate_entity, changes);
        compare_map(
            entity_id,
            &previous_entity.constraints,
            &candidate_entity.constraints,
            CompiledRegistryChangeTargetKind::Constraint,
            CompiledRegistryChangeCode::ConstraintAdded,
            CompiledRegistryChangeCode::ConstraintRemoved,
            CompiledRegistryChangeCode::ConstraintChanged,
            CompiledRegistryChangeClass::CompatibleAdditive,
            CompiledRegistryChangeClass::DestructiveOrIrreversible,
            CompiledRegistryChangeClass::DestructiveOrIrreversible,
            changes,
        );
        // A compiler-owned reference index leaves when an authored index or
        // unique constraint takes over its column, or with its column, and a
        // row-boundary index with the boundary that needs it. Their removal
        // drops no data, so it needs no reviewed SQL.
        for compiler_owned in [false, true] {
            let select = |indexes: &BTreeMap<String, Vec<String>>| {
                indexes
                    .iter()
                    .filter(|(id, _)| compiler_owned_index(id) == compiler_owned)
                    .map(|(id, fields)| (id.clone(), fields.clone()))
                    .collect::<BTreeMap<_, _>>()
            };
            compare_map(
                entity_id,
                &select(&previous_entity.indexes),
                &select(&candidate_entity.indexes),
                CompiledRegistryChangeTargetKind::Index,
                CompiledRegistryChangeCode::IndexAdded,
                CompiledRegistryChangeCode::IndexRemoved,
                CompiledRegistryChangeCode::IndexChanged,
                CompiledRegistryChangeClass::CompatibleAdditive,
                if compiler_owned {
                    CompiledRegistryChangeClass::CompatibleAdditive
                } else {
                    CompiledRegistryChangeClass::DestructiveOrIrreversible
                },
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                changes,
            );
        }
        // A profile can hold both Record and mandate grants for the same source.
        // Compare them independently under the one access profile target.
        let access_profiles = |entity: &CompiledEntity, access: &CompiledAccessInventory| {
            let mut profiles = BTreeMap::new();
            for (id, profile) in &entity.access_profiles {
                profiles.insert(id.clone(), (Some(access_profile_behavior(profile)), None));
            }
            for grant in &access.mandate_checks {
                if grant.sources.contains(entity_id) {
                    let (_, mandate) = profiles.entry(grant.profile.id.clone()).or_default();
                    *mandate = Some(access_profile_behavior(&grant.profile));
                }
            }
            profiles
        };
        compare_map(
            entity_id,
            &access_profiles(previous_entity, &previous.access),
            &access_profiles(candidate_entity, &candidate.access),
            CompiledRegistryChangeTargetKind::AccessProfile,
            CompiledRegistryChangeCode::AccessProfileAdded,
            CompiledRegistryChangeCode::AccessProfileRemoved,
            CompiledRegistryChangeCode::AccessProfileChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            changes,
        );
        let outdated = previous.outdated_revisions;
        let hooks = |entity: &CompiledEntity| -> BTreeMap<String, crate::contract::HookSource> {
            entity
                .hooks
                .iter()
                .map(|(id, hook)| {
                    let mut hook = hook.clone();
                    hook.label = None;
                    hook.description = None;
                    if let Some(when) = hook.when.as_mut().filter(|_| outdated) {
                        for side in [&mut when.before, &mut when.after].into_iter().flatten() {
                            *side = side.canonicalized();
                        }
                    }
                    (id.clone(), hook)
                })
                .collect()
        };
        compare_map(
            entity_id,
            &hooks(previous_entity),
            &hooks(candidate_entity),
            CompiledRegistryChangeTargetKind::Event,
            CompiledRegistryChangeCode::EventAdded,
            CompiledRegistryChangeCode::EventRemoved,
            CompiledRegistryChangeCode::EventChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            changes,
        );
        compare_map(
            entity_id,
            &comparable_timers(previous_entity, &previous.actions, outdated),
            &comparable_timers(candidate_entity, &candidate.actions, outdated),
            CompiledRegistryChangeTargetKind::Timer,
            CompiledRegistryChangeCode::TimerAdded,
            CompiledRegistryChangeCode::TimerRemoved,
            CompiledRegistryChangeCode::TimerChanged,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            changes,
        );
    }

    for entity_id in candidate.entities.keys() {
        if !previous.entities.contains_key(entity_id) {
            push_change(
                changes,
                CompiledRegistryChangeClass::CompatibleAdditive,
                CompiledRegistryChangeCode::EntityAdded,
                target(
                    CompiledRegistryChangeTargetKind::RecordType,
                    Some(entity_id.as_str()),
                    None,
                ),
            );
        }
    }
}

/// Compares the entity members that decide who may read, write or receive a
/// Record and are not compared in `compare_entities`. The destructuring names
/// every member, so a member added to `CompiledEntity` does not compile until
/// it is compared or named as not affecting the plan.
fn compare_entity_authority(
    entity_id: &str,
    previous: &CompiledEntity,
    candidate: &CompiledEntity,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    let CompiledEntity {
        // Compared in `compare_entities`, `compare_fields` and
        // `compare_derived_relations`.
        route: _,
        mutation_mode: _,
        tombstone: _,
        classification: _,
        access_requirements: _,
        access_log: _,
        geojson: _,
        physical_table: _,
        temporal: _,
        attachments: _,
        timers: _,
        fields: _,
        constraints: _,
        indexes: _,
        access_profiles: _,
        consent_record: _,
        hooks: _,
        derived_relations: _,
        // Compiled from the reference fields, their requiredness and their
        // unique constraints, which are compared. The authored inverse name
        // is compared here with the field.
        relationships: _,
        // Compared here.
        primary_dataset,
        batch,
        membership,
        hierarchy,
        membership_boundaries,
        consent_requirements,
        derived_fields,
        selector_profiles,
        read_paths,
        change_control,
        disclosure_conditions,
        api_name,
        canonical_id,
        // The key both maps share.
        id: _,
        // Which module declared the entity and its members: provenance that
        // no request, grant or table reads.
        source_module: _,
        module_origins: _,
        // Compared here: a stored field's API name lives only here.
        stored_fields,
        // The order of the stored fields, which decides the source view's
        // column order. A reorder drops and recreates that view, which the
        // generated statements show.
        source_relation: _,
        // Presentation, excluded from every execution identity.
        display: _,
        grouping: _,
        event_record: _,
        // Derived from the external views, which the registry-level
        // comparison covers.
        external_link_fields: _,
        // A digest of the other members.
        definition_revision: _,
    } = previous;
    let record_type = || {
        target(
            CompiledRegistryChangeTargetKind::RecordType,
            Some(entity_id),
            None,
        )
    };
    let mut changed = |differs: bool, code| {
        if differs {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                code,
                record_type(),
            );
        }
    };
    // The dataset decides which catalog publishes the Record type, under that
    // dataset's access profile and classification ceiling.
    changed(
        *primary_dataset != candidate.primary_dataset,
        CompiledRegistryChangeCode::EntityDatasetChanged,
    );
    changed(
        *batch != candidate.batch,
        CompiledRegistryChangeCode::EntityBatchChanged,
    );
    changed(
        *membership != candidate.membership
            || *membership_boundaries != candidate.membership_boundaries,
        CompiledRegistryChangeCode::EntityMembershipChanged,
    );
    match (hierarchy, &candidate.hierarchy) {
        (None, Some(_)) => changed(true, CompiledRegistryChangeCode::EntityHierarchyAdded),
        (Some(_), None) => changed(true, CompiledRegistryChangeCode::EntityHierarchyRemoved),
        (Some(prev), Some(next)) if prev != next => {
            changed(true, CompiledRegistryChangeCode::EntityHierarchyChanged)
        }
        _ => {}
    }
    changed(
        *consent_requirements != candidate.consent_requirements,
        CompiledRegistryChangeCode::EntityConsentRequirementsChanged,
    );
    changed(
        *selector_profiles != candidate.selector_profiles,
        CompiledRegistryChangeCode::EntityLookupsChanged,
    );
    // A read path's column references are inferred from the reference
    // fields it follows, which are compared. The path itself is authored.
    let authored_paths = |paths: &BTreeMap<String, crate::model::CompiledReadPath>| {
        paths
            .values()
            .map(|path| {
                let crate::model::CompiledReadPath {
                    id,
                    through,
                    to,
                    route,
                    source_ref: _,
                    target_ref: _,
                } = path;
                (id.clone(), through.clone(), to.clone(), route.clone())
            })
            .collect::<Vec<_>>()
    };
    // A field that arrives or leaves is listed with its inverse name. A
    // field both sides keep can gain, lose or rename its inverse alone.
    let inverse_renamed = previous.fields.iter().any(|(id, field)| {
        candidate
            .fields
            .get(id)
            .is_some_and(|candidate_field| candidate_field.relationship != field.relationship)
    });
    changed(
        authored_paths(read_paths) != authored_paths(&candidate.read_paths) || inverse_renamed,
        CompiledRegistryChangeCode::EntityReadPathsChanged,
    );
    changed(
        *change_control != candidate.change_control,
        CompiledRegistryChangeCode::EntityChangeControlChanged,
    );
    changed(
        *disclosure_conditions != candidate.disclosure_conditions,
        CompiledRegistryChangeCode::EntityDisclosureConditionsChanged,
    );
    // The API name is part of the Record type's public address.
    changed(
        *api_name != candidate.api_name,
        CompiledRegistryChangeCode::EntityRouteChanged,
    );
    changed(
        *canonical_id != candidate.canonical_id,
        CompiledRegistryChangeCode::EntityClassificationChanged,
    );
    // A stored field's API name is part of the Record type's public
    // contract, and a reference field's relationship takes its name. A
    // field both sides keep can be renamed with no other change.
    for previous_field in stored_fields {
        let renamed = candidate.stored_fields.iter().any(|candidate_field| {
            candidate_field.logical.id == previous_field.logical.id
                && candidate_field.logical.api_name != previous_field.logical.api_name
        });
        if renamed {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::FieldApiNameChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(previous_field.logical.id.as_str()),
                ),
            );
        }
    }
    // A derived field arrives or leaves with its derived relation, which
    // `compare_derived_relations` lists. A field both sides keep can change
    // its type or classification without its relation changing.
    for (field_id, previous_field) in derived_fields {
        let Some(candidate_field) = candidate.derived_fields.get(field_id) else {
            continue;
        };
        // Its display is presentation.
        let CompiledDerivedField {
            logical,
            display: _,
            derivation_id,
        } = previous_field;
        if *logical != candidate_field.logical || *derivation_id != candidate_field.derivation_id {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::DerivedFieldChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
    }
}

fn push_removed_generator_change(
    changes: &mut Vec<CompiledRegistryChange>,
    entity_id: &str,
    field_id: &str,
) {
    push_change(
        changes,
        CompiledRegistryChangeClass::Unsupported,
        CompiledRegistryChangeCode::FieldGenerationChanged,
        target(
            CompiledRegistryChangeTargetKind::Field,
            Some(entity_id),
            Some(field_id),
        ),
    );
}

fn compare_derived_relations(
    entity_id: &str,
    previous: &CompiledEntity,
    candidate: &CompiledEntity,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    for (relation_id, previous_relation) in &previous.derived_relations {
        match candidate.derived_relations.get(relation_id) {
            Some(candidate_relation) if previous_relation == candidate_relation => {}
            Some(candidate_relation) => {
                let class = if previous_relation.sql_path == candidate_relation.sql_path
                    && previous_relation.key_field == candidate_relation.key_field
                    && previous_relation.execution == candidate_relation.execution
                    && previous_relation.fields == candidate_relation.fields
                {
                    CompiledRegistryChangeClass::CompatibleAdditive
                } else {
                    CompiledRegistryChangeClass::DestructiveOrIrreversible
                };
                push_change(
                    changes,
                    class,
                    CompiledRegistryChangeCode::DerivedRelationChanged,
                    target(
                        CompiledRegistryChangeTargetKind::DerivedRelation,
                        Some(entity_id),
                        Some(relation_id.as_str()),
                    ),
                );
            }
            None => push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::DerivedRelationRemoved,
                target(
                    CompiledRegistryChangeTargetKind::DerivedRelation,
                    Some(entity_id),
                    Some(relation_id.as_str()),
                ),
            ),
        }
    }
    for relation_id in candidate.derived_relations.keys() {
        if !previous.derived_relations.contains_key(relation_id) {
            push_change(
                changes,
                CompiledRegistryChangeClass::CompatibleAdditive,
                CompiledRegistryChangeCode::DerivedRelationAdded,
                target(
                    CompiledRegistryChangeTargetKind::DerivedRelation,
                    Some(entity_id),
                    Some(relation_id.as_str()),
                ),
            );
        }
    }
}

/// Whether two encryption shapes differ only in the blind index's
/// normalization list: both declare a lookup in the same column with the same
/// uniqueness, so re-deriving the digests from the envelopes is the whole
/// change.
fn blind_index_needs_reindex_only(
    previous: Option<&CompiledFieldEncryption>,
    candidate: Option<&CompiledFieldEncryption>,
) -> bool {
    let (Some(previous), Some(candidate)) = (
        previous.and_then(|encryption| encryption.blind_index.as_ref()),
        candidate.and_then(|encryption| encryption.blind_index.as_ref()),
    ) else {
        return false;
    };
    previous.physical_name == candidate.physical_name
        && previous.unique == candidate.unique
        && previous.normalization != candidate.normalization
}

fn compare_fields(
    entity_id: &str,
    previous: &CompiledEntity,
    candidate: &CompiledEntity,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    for (field_id, previous_field) in &previous.fields {
        let Some(candidate_field) = candidate.fields.get(field_id) else {
            if previous_field.generate.is_some() {
                push_removed_generator_change(changes, entity_id, field_id);
            }
            push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::FieldRemoved,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
            continue;
        };
        // Turning encryption on or off renames the storage column: the flip
        // code carries that rename, and a second physical-name change for the
        // same field would break the migration plan's exactly-one cover rule.
        let encryption_presence_changed =
            previous_field.encryption.is_none() != candidate_field.encryption.is_none();
        if previous_field.physical_name != candidate_field.physical_name
            && !encryption_presence_changed
        {
            push_change(
                changes,
                CompiledRegistryChangeClass::DestructiveOrIrreversible,
                CompiledRegistryChangeCode::FieldPhysicalNameChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if encryption_presence_changed {
            let class = if candidate_field.encryption.is_some() {
                CompiledRegistryChangeClass::DataBackfillRequired
            } else {
                // Phase 1 has no keyed engine path that can open envelopes into
                // a replacement plaintext column. Refuse the evolution instead
                // of accepting authored SQL that cannot perform it safely.
                CompiledRegistryChangeClass::Unsupported
            };
            push_change(
                changes,
                class,
                CompiledRegistryChangeCode::FieldEncryptionChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.encryption.is_some()
            && candidate_field.encryption.is_some()
            && previous_field.encryption != candidate_field.encryption
        {
            push_change(
                changes,
                // Existing envelopes are the only source value, and authored
                // SQL cannot open them to derive a changed keyed blind index.
                // The engine re-index opens them, but only for a changed
                // normalization list over an unchanged column and uniqueness;
                // any other lookup change has no keyed conversion.
                if blind_index_needs_reindex_only(
                    previous_field.encryption.as_ref(),
                    candidate_field.encryption.as_ref(),
                ) {
                    CompiledRegistryChangeClass::DataBackfillRequired
                } else {
                    CompiledRegistryChangeClass::Unsupported
                },
                CompiledRegistryChangeCode::FieldLookupChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.field_type != candidate_field.field_type
            && candidate_field
                .field_type
                .keeps_vocabulary_codes_of(&previous_field.field_type)
        {
            // Every stored code stays valid, so the change only widens the
            // column check. An encrypted column carries no check to widen.
            push_change(
                changes,
                CompiledRegistryChangeClass::CompatibleAdditive,
                CompiledRegistryChangeCode::FieldVocabularyCodesAdded,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        } else if candidate_field
            .field_type
            .widens_length_limits_of(&previous_field.field_type)
        {
            // Every stored value is within the relaxed limit, so the change
            // only replaces or drops the column's length check.
            push_change(
                changes,
                CompiledRegistryChangeClass::CompatibleAdditive,
                CompiledRegistryChangeCode::FieldLengthWidened,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        } else if previous_field.field_type != candidate_field.field_type {
            let code = match (&previous_field.field_type, &candidate_field.field_type) {
                (
                    FieldTypeSource::Reference {
                        target: previous_target,
                        ..
                    },
                    FieldTypeSource::Reference {
                        target: candidate_target,
                        ..
                    },
                ) if previous_target != candidate_target => {
                    CompiledRegistryChangeCode::ReferenceTargetChanged
                }
                _ => CompiledRegistryChangeCode::FieldTypeChanged,
            };
            push_change(
                changes,
                if previous_field.encryption.is_some() || candidate_field.encryption.is_some() {
                    // The Phase 1 keyed paths only open an existing envelope
                    // or seal the predecessor type's serialization. Neither
                    // converts a value between authored field types.
                    CompiledRegistryChangeClass::Unsupported
                } else {
                    CompiledRegistryChangeClass::DestructiveOrIrreversible
                },
                code,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.pattern != candidate_field.pattern {
            let (class, code) = match (&previous_field.pattern, &candidate_field.pattern) {
                (None, Some(_)) => (
                    CompiledRegistryChangeClass::CompatibleAdditive,
                    CompiledRegistryChangeCode::FieldPatternAdded,
                ),
                (Some(_), None) => (
                    CompiledRegistryChangeClass::DestructiveOrIrreversible,
                    CompiledRegistryChangeCode::FieldPatternRemoved,
                ),
                _ => (
                    CompiledRegistryChangeClass::DestructiveOrIrreversible,
                    CompiledRegistryChangeCode::FieldPatternChanged,
                ),
            };
            push_change(
                changes,
                class,
                code,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        // The compiler drops and adds a rule's constraint itself, and activation
        // refuses a new or changed rule that stored Records break, so no
        // direction needs a reviewed migration.
        for (before, after, [added, changed, removed]) in [
            (
                &previous_field.required_when,
                &candidate_field.required_when,
                [
                    CompiledRegistryChangeCode::FieldRequiredWhenAdded,
                    CompiledRegistryChangeCode::FieldRequiredWhenChanged,
                    CompiledRegistryChangeCode::FieldRequiredWhenRemoved,
                ],
            ),
            (
                &previous_field.allowed_when,
                &candidate_field.allowed_when,
                [
                    CompiledRegistryChangeCode::FieldAllowedWhenAdded,
                    CompiledRegistryChangeCode::FieldAllowedWhenChanged,
                    CompiledRegistryChangeCode::FieldAllowedWhenRemoved,
                ],
            ),
        ] {
            if before == after {
                continue;
            }
            let code = match (before, after) {
                (None, _) => added,
                (Some(_), Some(_)) => changed,
                (Some(_), None) => removed,
            };
            push_change(
                changes,
                CompiledRegistryChangeClass::CompatibleAdditive,
                code,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.required != candidate_field.required {
            let class = if candidate_field.required {
                CompiledRegistryChangeClass::DataBackfillRequired
            } else {
                CompiledRegistryChangeClass::DestructiveOrIrreversible
            };
            push_change(
                changes,
                class,
                CompiledRegistryChangeCode::FieldRequirednessChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.generate != candidate_field.generate {
            push_change(
                changes,
                if previous_field.generate.is_none() && candidate_field.generate.is_some() {
                    CompiledRegistryChangeClass::DataBackfillRequired
                } else {
                    CompiledRegistryChangeClass::Unsupported
                },
                CompiledRegistryChangeCode::FieldGenerationChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.classification != candidate_field.classification {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::FieldClassificationChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
        if previous_field.valid_time_role != candidate_field.valid_time_role {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::FieldTemporalRoleChanged,
                target(
                    CompiledRegistryChangeTargetKind::Field,
                    Some(entity_id),
                    Some(field_id.as_str()),
                ),
            );
        }
    }

    for (field_id, field) in &candidate.fields {
        if previous.fields.contains_key(field_id) {
            continue;
        }
        let class = if field.required && field.encryption.is_some() {
            // A new encrypted field has no predecessor plaintext for the keyed
            // engine backfill, while authored SQL cannot create envelopes.
            // Optional-first lets ordinary authorized writes populate it.
            CompiledRegistryChangeClass::Unsupported
        } else if field.required {
            CompiledRegistryChangeClass::DataBackfillRequired
        } else {
            CompiledRegistryChangeClass::CompatibleAdditive
        };
        let code = if field.required {
            CompiledRegistryChangeCode::FieldAddedRequired
        } else {
            CompiledRegistryChangeCode::FieldAddedOptional
        };
        push_change(
            changes,
            class,
            code,
            target(
                CompiledRegistryChangeTargetKind::Field,
                Some(entity_id),
                Some(field_id.as_str()),
            ),
        );
    }
}

#[allow(clippy::too_many_arguments)]
fn compare_map<T: Eq>(
    entity_id: &str,
    previous: &BTreeMap<String, T>,
    candidate: &BTreeMap<String, T>,
    target_kind: CompiledRegistryChangeTargetKind,
    added_code: CompiledRegistryChangeCode,
    removed_code: CompiledRegistryChangeCode,
    changed_code: CompiledRegistryChangeCode,
    added_class: CompiledRegistryChangeClass,
    removed_class: CompiledRegistryChangeClass,
    changed_class: CompiledRegistryChangeClass,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    for (id, previous_value) in previous {
        match candidate.get(id) {
            Some(candidate_value) if previous_value == candidate_value => {}
            Some(_) => push_change(
                changes,
                changed_class,
                changed_code,
                target(target_kind, Some(entity_id), Some(id.as_str())),
            ),
            None => push_change(
                changes,
                removed_class,
                removed_code,
                target(target_kind, Some(entity_id), Some(id.as_str())),
            ),
        }
    }
    for id in candidate.keys() {
        if !previous.contains_key(id) {
            push_change(
                changes,
                added_class,
                added_code,
                target(target_kind, Some(entity_id), Some(id.as_str())),
            );
        }
    }
}

fn compare_actions(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    let previous_actions = previous
        .actions
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect::<BTreeMap<_, _>>();
    let candidate_actions = candidate
        .actions
        .actions
        .iter()
        .map(|action| (action.id.as_str(), action))
        .collect::<BTreeMap<_, _>>();
    for (id, before) in &previous_actions {
        let (class, code) = match candidate_actions.get(id) {
            Some(after)
                if crate::immediate_actions::migration_review_revision(before)
                    == crate::immediate_actions::migration_review_revision(after) =>
            {
                continue;
            }
            Some(_) => (
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::ActionChanged,
            ),
            None => (
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::ActionRemoved,
            ),
        };
        push_change(
            changes,
            class,
            code,
            target(CompiledRegistryChangeTargetKind::Action, None, Some(id)),
        );
    }
    for id in candidate_actions.keys() {
        if !previous_actions.contains_key(id) {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::ActionAdded,
                target(CompiledRegistryChangeTargetKind::Action, None, Some(id)),
            );
        }
    }
}

/// Recipients are project-level runtime configuration: they change no DDL, so
/// each change needs its own code for the diff to show it and for activation
/// to carry it as a metadata-only plan.
fn compare_recipients(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    use CompiledRegistryChangeCode as Code;
    compare_recipient_list(
        &previous.recipients.organizations,
        &candidate.recipients.organizations,
        |organization| &organization.id,
        [
            Code::RecipientOrganizationAdded,
            Code::RecipientOrganizationRemoved,
            Code::RecipientOrganizationChanged,
        ],
        changes,
    );
    compare_recipient_list(
        &previous.recipients.groups,
        &candidate.recipients.groups,
        |group| &group.id,
        [
            Code::RecipientGroupAdded,
            Code::RecipientGroupRemoved,
            Code::RecipientGroupChanged,
        ],
        changes,
    );
}

fn compare_recipient_list<T: PartialEq>(
    previous: &[T],
    candidate: &[T],
    id: impl Fn(&T) -> &String,
    [added, removed, changed]: [CompiledRegistryChangeCode; 3],
    changes: &mut Vec<CompiledRegistryChange>,
) {
    let before = previous
        .iter()
        .map(|item| (id(item), item))
        .collect::<BTreeMap<_, _>>();
    let after = candidate
        .iter()
        .map(|item| (id(item), item))
        .collect::<BTreeMap<_, _>>();
    for recipient in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
        let code = match (before.get(recipient), after.get(recipient)) {
            (Some(left), Some(right)) if left == right => continue,
            (Some(_), Some(_)) => changed,
            (Some(_), None) => removed,
            (None, _) => added,
        };
        push_change(
            changes,
            CompiledRegistryChangeClass::AccessOrDisclosureChange,
            code,
            target(
                CompiledRegistryChangeTargetKind::Recipient,
                None,
                Some(recipient),
            ),
        );
    }
}

fn compare_routes(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    let previous_routes = previous
        .routes
        .routes
        .iter()
        .map(|route| (route.id.as_str(), route))
        .collect::<BTreeMap<_, _>>();
    let candidate_routes = candidate
        .routes
        .routes
        .iter()
        .map(|route| (route.id.as_str(), route))
        .collect::<BTreeMap<_, _>>();
    for (route_id, previous_route) in &previous_routes {
        match candidate_routes.get(route_id) {
            Some(candidate_route) if previous_route == candidate_route => {}
            Some(candidate_route) => {
                if previous.entities.contains_key(&previous_route.entity_id)
                    && candidate.entities.contains_key(&candidate_route.entity_id)
                {
                    push_change(
                        changes,
                        CompiledRegistryChangeClass::AccessOrDisclosureChange,
                        CompiledRegistryChangeCode::RouteChanged,
                        target(
                            CompiledRegistryChangeTargetKind::Route,
                            Some(candidate_route.entity_id.as_str()),
                            Some(route_id),
                        ),
                    );
                }
            }
            None => {
                if previous.entities.contains_key(&previous_route.entity_id)
                    && candidate.entities.contains_key(&previous_route.entity_id)
                {
                    push_change(
                        changes,
                        CompiledRegistryChangeClass::AccessOrDisclosureChange,
                        CompiledRegistryChangeCode::RouteRemoved,
                        target(
                            CompiledRegistryChangeTargetKind::Route,
                            Some(previous_route.entity_id.as_str()),
                            Some(route_id),
                        ),
                    );
                }
            }
        }
    }
    for (route_id, candidate_route) in &candidate_routes {
        if !previous_routes.contains_key(route_id)
            && previous.entities.contains_key(&candidate_route.entity_id)
        {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::RouteAdded,
                target(
                    CompiledRegistryChangeTargetKind::Route,
                    Some(candidate_route.entity_id.as_str()),
                    Some(route_id),
                ),
            );
        }
    }
}

fn compare_query_inventory(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    changes: &mut Vec<CompiledRegistryChange>,
) {
    let previous_queries = previous
        .queries
        .operations
        .iter()
        .map(|query| (query.id.as_str(), query))
        .collect::<BTreeMap<_, _>>();
    let candidate_queries = candidate
        .queries
        .operations
        .iter()
        .map(|query| (query.id.as_str(), query))
        .collect::<BTreeMap<_, _>>();
    for (query_id, previous_query) in &previous_queries {
        match candidate_queries.get(query_id) {
            Some(candidate_query) if previous_query == candidate_query => {}
            Some(candidate_query)
                if previous.entities.contains_key(&previous_query.entity_id)
                    && candidate.entities.contains_key(&candidate_query.entity_id) =>
            {
                push_change(
                    changes,
                    CompiledRegistryChangeClass::AccessOrDisclosureChange,
                    CompiledRegistryChangeCode::QueryInventoryChanged,
                    target(
                        CompiledRegistryChangeTargetKind::QueryInventory,
                        Some(candidate_query.entity_id.as_str()),
                        Some(query_id),
                    ),
                );
            }
            None if previous.entities.contains_key(&previous_query.entity_id)
                && candidate.entities.contains_key(&previous_query.entity_id) =>
            {
                push_change(
                    changes,
                    CompiledRegistryChangeClass::AccessOrDisclosureChange,
                    CompiledRegistryChangeCode::QueryInventoryChanged,
                    target(
                        CompiledRegistryChangeTargetKind::QueryInventory,
                        Some(previous_query.entity_id.as_str()),
                        Some(query_id),
                    ),
                );
            }
            _ => {}
        }
    }
    for (query_id, candidate_query) in &candidate_queries {
        if !previous_queries.contains_key(query_id)
            && previous.entities.contains_key(&candidate_query.entity_id)
        {
            push_change(
                changes,
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
                CompiledRegistryChangeCode::QueryInventoryChanged,
                target(
                    CompiledRegistryChangeTargetKind::QueryInventory,
                    Some(candidate_query.entity_id.as_str()),
                    Some(query_id),
                ),
            );
        }
    }
}

fn automatic_query_inventory_change(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    change: &CompiledRegistryChange,
) -> bool {
    let Some(query_id) = change.target.member_id.as_deref() else {
        return false;
    };
    let before = previous
        .queries
        .operations
        .iter()
        .find(|query| query.id == query_id);
    let after = candidate
        .queries
        .operations
        .iter()
        .find(|query| query.id == query_id);
    query_changed_by_access_grant_delta(previous, candidate, before, after)
}

fn query_changed_by_access_grant_delta(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistryMigrationBaseline,
    before: Option<&CompiledQueryOperation>,
    after: Option<&CompiledQueryOperation>,
) -> bool {
    match (before, after) {
        (Some(before), None) => {
            previous.entities.contains_key(&before.entity_id)
                && candidate.entities.contains_key(&before.entity_id)
                && route_grants_query(previous, before)
                && !route_grants_query(candidate, before)
        }
        (None, Some(after)) => {
            previous.entities.contains_key(&after.entity_id)
                && candidate.entities.contains_key(&after.entity_id)
                && !route_grants_query(previous, after)
                && route_grants_query(candidate, after)
        }
        _ => false,
    }
}

fn route_grants_query(
    baseline: &CompiledRegistryMigrationBaseline,
    query: &CompiledQueryOperation,
) -> bool {
    // The canonical route owns the grant: lookup shares List's execution kind,
    // and a read-path query names its target entity while its route names the source.
    baseline.routes.routes.iter().any(|route| {
        route.id == query.route_id && route.access_profiles.contains(&query.profile_id)
    })
}

fn additive_migration_plan(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    from_package_digest: &str,
    changes: Vec<CompiledRegistryChange>,
) -> MigrationPlan {
    let mut new_statement_ids = BTreeSet::<String>::new();
    let mut replacement_statement_ids = BTreeSet::<String>::new();
    let mut added_columns = BTreeMap::<String, Vec<DdlStatement>>::new();
    let mut widened_checks = BTreeMap::<String, Vec<DdlStatement>>::new();
    let previous_ddl = previous.generated_ddl();
    // The statements below compare this compiler's DDL for the baseline model
    // with its DDL for the candidate, which is the installed schema only when
    // this compiler also generated the baseline package's script. A baseline
    // that states another script, or none, was installed by another compiler,
    // so the plan also refreshes the DDL this compiler owns over every
    // retained entity.
    let refresh_compiler_owned_ddl = previous.generated_ddl_sha256.as_deref()
        != Some(digest(previous_ddl.script().as_bytes()).as_str());
    // Automatic apply may reconcile candidate policies before executing DDL.
    // Only retire obsolete policies here; reconciliation owns candidate creates.
    let (policy_drops, _) = successor_managed_policy_delta(&previous_ddl, candidate.ddl());
    let mut dropped_policy_statement_ids = policy_drops
        .iter()
        .map(|statement| statement.id.clone())
        .collect::<BTreeSet<_>>();
    let mut removed_dependency_statements = policy_drops;
    if refresh_compiler_owned_ddl {
        let candidate_tables_by_entity = candidate
            .ddl()
            .tables
            .iter()
            .map(|table| (table.entity_id.as_str(), table))
            .collect::<BTreeMap<_, _>>();
        for previous_table in &previous_ddl.tables {
            let Some(previous_entity) = previous.entities.get(previous_table.entity_id.as_str())
            else {
                continue;
            };
            let Some(candidate_table) =
                candidate_tables_by_entity.get(previous_table.entity_id.as_str())
            else {
                continue;
            };
            if previous_table.physical_name != candidate_table.physical_name {
                continue;
            }
            let candidate_policy_names: BTreeSet<&str> = candidate_table
                .policies
                .iter()
                .map(|policy| policy.name.as_str())
                .collect();
            for legacy_policy in
                crate::generated_ddl::legacy_proposal_policies(previous_entity, &previous.actions)
            {
                if !candidate_policy_names.contains(legacy_policy.name.as_str()) {
                    let stmt = drop_policy_statement(
                        &previous_table.entity_id,
                        previous_table,
                        &legacy_policy.name,
                    );
                    if dropped_policy_statement_ids.insert(stmt.id.clone()) {
                        removed_dependency_statements.push(stmt);
                    }
                }
            }
        }
    }
    let (active_reference_drops, active_reference_additions) =
        active_reference_support_delta(previous, candidate, &previous_ddl);
    removed_dependency_statements.extend(active_reference_drops);
    new_statement_ids.extend(active_reference_additions);
    let previous_probe_functions = previous_ddl
        .statements
        .iter()
        .filter(|statement| {
            statement.kind == DdlStatementKind::Function
                && is_row_probe_function_statement(&statement.id)
        })
        .map(|statement| (statement.id.as_str(), statement))
        .collect::<BTreeMap<_, _>>();
    let candidate_probe_functions = candidate
        .ddl()
        .statements
        .iter()
        .filter(|statement| {
            statement.kind == DdlStatementKind::Function
                && is_row_probe_function_statement(&statement.id)
        })
        .map(|statement| (statement.id.as_str(), statement))
        .collect::<BTreeMap<_, _>>();
    for (id, statement) in &candidate_probe_functions {
        if previous_probe_functions.get(id) != Some(statement)
            || (refresh_compiler_owned_ddl
                && ["registry_context.membership_", "registry_context.within_"]
                    .iter()
                    .any(|prefix| id.starts_with(prefix)))
        {
            new_statement_ids.insert((*id).to_owned());
            if previous_probe_functions.contains_key(id) {
                if let Some(name) = id.strip_prefix("registry_context.") {
                    if name.starts_with("membership_lock_") {
                        // Lock helpers changed return type from boolean to TABLE;
                        // drop and recreate rather than CREATE OR REPLACE.
                        removed_dependency_statements.push(DdlStatement {
                            id: format!("{id}.drop"),
                            kind: DdlStatementKind::Function,
                            sql: format!(
                                "DROP FUNCTION IF EXISTS registry_context.{}(uuid)",
                                quote_identifier(name),
                            ),
                        });
                        continue;
                    }
                }
                replacement_statement_ids.insert((*id).to_owned());
            }
        }
    }
    // A reviewed table replacement or removal runs later, but any policy that
    // depends on a retiring membership, hierarchy or consent helper must be removed
    // first so PostgreSQL can drop the helper function. The complete same-table
    // delta above already owns these drops; deduplicate that shared case.
    for table in &previous_ddl.tables {
        let candidate_table = candidate
            .ddl()
            .tables
            .iter()
            .find(|candidate| candidate.entity_id == table.entity_id);
        for policy in &table.policies {
            if policy_depends_on_row_probe(policy)
                && !candidate_table.is_some_and(|candidate| candidate.policies.contains(policy))
            {
                let drop = drop_policy_statement(&table.entity_id, table, &policy.name);
                if dropped_policy_statement_ids.insert(drop.id.clone()) {
                    removed_dependency_statements.push(drop);
                }
            }
        }
    }
    for function in &previous_ddl.functions {
        if ROW_PROBE_PREFIXES
            .iter()
            .any(|prefix| function.name.starts_with(prefix))
            && !candidate_probe_functions.contains_key(function.id.as_str())
        {
            removed_dependency_statements.push(DdlStatement {
                id: format!("{}.drop", function.id),
                kind: DdlStatementKind::Function,
                sql: format!(
                    "DROP FUNCTION IF EXISTS registry_context.{}({})",
                    quote_identifier(&function.name),
                    function.arguments
                ),
            });
        }
    }
    if candidate.ddl().requires_spatial_bbox() && !previous_ddl.requires_spatial_bbox() {
        new_statement_ids.insert(spatial_bbox_function_statement().id);
    }
    if candidate.ddl().requires_spatial_polygon_contract()
        && !previous_ddl.requires_spatial_polygon_contract()
    {
        new_statement_ids.insert(spatial_polygon_contract_statement().id);
    }
    for previous_table in &previous_ddl.tables {
        let previous_entity = &previous.entities[&previous_table.entity_id];
        let previous_fields = spatial_projection_fields(previous_entity);
        let candidate_entity = candidate.entities().get(&previous_table.entity_id);
        let candidate_fields = candidate_entity
            .map(spatial_projection_fields)
            .unwrap_or_default();
        let changed_fields = candidate_entity
            .map(|candidate_entity| {
                changed_spatial_projection_fields(previous_entity, candidate_entity)
            })
            .unwrap_or_default();
        let candidate_view_statement_id =
            format!("entity.{}.spatial-candidates-view", previous_entity.id);
        let previous_view_statement = previous_ddl
            .statements
            .iter()
            .find(|statement| statement.id == candidate_view_statement_id);
        let candidate_view_statement = candidate
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == candidate_view_statement_id);
        let bbox_projection_changed = changed_fields.iter().any(|field| {
            (previous_view_statement.is_some()
                && previous_entity
                    .geojson
                    .as_ref()
                    .is_some_and(|geojson| geojson.geometry_field.as_str() == field.as_str()))
                || (candidate_view_statement.is_some()
                    && candidate_entity
                        .and_then(|entity| entity.geojson.as_ref())
                        .is_some_and(|geojson| geojson.geometry_field.as_str() == field.as_str()))
        });
        if previous_view_statement.map(|statement| &statement.sql)
            != candidate_view_statement.map(|statement| &statement.sql)
            || bbox_projection_changed
        {
            if previous_view_statement.is_some() {
                // The view depends on the generated geometry and helper. Drop
                // it before either dependency changes, then recreate it below.
                removed_dependency_statements.push(
                    drop_spatial_candidate_view_statement(previous_entity)
                        .expect("generated candidate view has a drop statement"),
                );
            }
            if candidate_view_statement.is_some() {
                new_statement_ids.insert(candidate_view_statement_id);
            }
        }
        let removed_fields: Vec<_> = previous_fields.difference(&candidate_fields).collect();
        let candidate_table = candidate
            .ddl()
            .tables
            .iter()
            .find(|table| table.entity_id == previous_table.entity_id);
        for policy in &previous_table.policies {
            if policy.applies_to == DdlPolicyRole::SpatialBbox
                && (!removed_fields.is_empty()
                    || bbox_projection_changed
                    || !candidate_table.is_some_and(|table| {
                        table
                            .policies
                            .iter()
                            .any(|candidate| candidate.name == policy.name)
                    }))
            {
                let drop =
                    drop_policy_statement(&previous_table.entity_id, previous_table, &policy.name);
                if dropped_policy_statement_ids.insert(drop.id.clone()) {
                    removed_dependency_statements.push(drop);
                }
            }
        }
        for field in removed_fields.into_iter().chain(&changed_fields) {
            let projection = spatial_projection_statements(previous_entity, field);
            removed_dependency_statements.extend([projection.drop_index, projection.drop_column]);
        }
    }
    if previous_ddl.requires_spatial_polygon_contract()
        && !candidate.ddl().requires_spatial_polygon_contract()
    {
        removed_dependency_statements.push(drop_spatial_polygon_contract_statement());
    }
    if previous_ddl.requires_spatial_bbox() && !candidate.ddl().requires_spatial_bbox() {
        removed_dependency_statements.push(drop_spatial_bbox_function_statement());
    }

    for (entity_id, candidate_entity) in candidate.entities() {
        if !previous.entities.contains_key(entity_id) {
            let prefix = format!("entity.{entity_id}.");
            new_statement_ids.extend(
                candidate
                    .ddl()
                    .statements
                    .iter()
                    .filter(|statement| statement.id.starts_with(&prefix))
                    .map(|statement| statement.id.clone()),
            );
            continue;
        }
        let previous_entity = &previous.entities[entity_id];
        if refresh_compiler_owned_ddl {
            // PostgreSQL replaces the source view without rewriting stored
            // rows, keeps its owner and grants, and sets its options to
            // exactly the ones the statement names.
            let source_view_id = format!("entity.{entity_id}.source-view");
            replacement_statement_ids.insert(source_view_id.clone());
            new_statement_ids.insert(source_view_id);
            // An authored index carries compiler-owned key columns after its
            // declared fields, so it is dropped and built again; each build
            // reads the entity table once. A reference index has no
            // compiler-owned key column, and no compiler has built a
            // row-boundary index in another shape, so both stay in place. An
            // authored index whose declared fields or columns changed belongs
            // to the reviewed change that moves them.
            for index_id in candidate_entity.indexes.keys() {
                let index_statement_id = format!("entity.{entity_id}.index.{index_id}");
                if compiler_owned_index(index_id)
                    || !previous_entity.indexes.contains_key(index_id)
                    || statement_sql(&previous_ddl, &index_statement_id)
                        != statement_sql(candidate.ddl(), &index_statement_id)
                {
                    continue;
                }
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{index_statement_id}.drop"),
                    kind: DdlStatementKind::Index,
                    sql: format!(
                        "DROP INDEX IF EXISTS registry_data.{}",
                        quote_identifier(
                            &previous.physical_names.entities[entity_id].indexes[index_id]
                        )
                    ),
                });
                new_statement_ids.insert(index_statement_id);
            }
        }
        for (field_id, field) in &candidate_entity.fields {
            if field.generate.is_some()
                && previous_entity
                    .fields
                    .get(field_id)
                    .is_none_or(|previous| previous.generate.is_none())
            {
                new_statement_ids.insert(format!(
                    "entity.{entity_id}.field.{field_id}.generated-identifiers.seed"
                ));
            }
            // Added checks always scan existing data, including when a previously
            // unconstrained column is present. Changes/removals require reviewed
            // DDL. An encrypted column stores ciphertext, which no authored
            // pattern can match, so its DDL carries no pattern statement to add.
            if field.pattern.is_some()
                && field.encryption.is_none()
                && previous_entity
                    .fields
                    .get(field_id)
                    .is_none_or(|prior| prior.pattern.is_none())
            {
                new_statement_ids.insert(format!("entity.{entity_id}.field.{field_id}.pattern"));
            }
            // Conditional field rules (`requiredWhen` / `allowedWhen`, #3523 D12)
            // drop the old named CHECK constraint when removed or changed and add
            // a single validating CHECK constraint when added or changed.
            let prior_field = previous_entity.fields.get(field_id);
            for (kind, prev_rule, cand_rule) in [
                (
                    "required-when",
                    prior_field.and_then(|prior| prior.required_when.as_ref()),
                    field.required_when.as_ref(),
                ),
                (
                    "allowed-when",
                    prior_field.and_then(|prior| prior.allowed_when.as_ref()),
                    field.allowed_when.as_ref(),
                ),
            ] {
                if prev_rule == cand_rule {
                    continue;
                }
                let stmt_id = field_rule_statement_id(entity_id, field_id, kind);
                if prev_rule.is_some() {
                    let name =
                        crate::predicate::field_rule_constraint_name(entity_id, field_id, kind);
                    removed_dependency_statements.push(DdlStatement {
                        id: format!("{stmt_id}.drop"),
                        kind: DdlStatementKind::Constraint,
                        sql: format!(
                            "ALTER TABLE registry_data.{} DROP CONSTRAINT IF EXISTS {}",
                            quote_identifier(&previous_entity.physical_table),
                            quote_identifier(&name),
                        ),
                    });
                }
                if cand_rule.is_some() {
                    new_statement_ids.insert(stmt_id);
                }
            }
            if let Some(previous_field) = previous_entity.fields.get(field_id) {
                // Generated identifiers are required in the compiled model even
                // when the retained authored field was optional. The reviewed
                // backfill populates its missing values before this compiler-owned
                // constraint brings the upgraded catalog in line with a fresh one.
                if previous_field.generate.is_none()
                    && field.generate.is_some()
                    && !previous_field.required
                {
                    added_columns
                        .entry(entity_id.clone())
                        .or_default()
                        .extend(set_column_not_null_statement(candidate_entity, field));
                }
                if previous_field.field_type != field.field_type
                    && field
                        .field_type
                        .keeps_vocabulary_codes_of(&previous_field.field_type)
                {
                    widened_checks.entry(entity_id.clone()).or_default().extend(
                        replace_vocabulary_check_statement(
                            candidate_entity,
                            &candidate.physical_names().entities[entity_id],
                            field,
                        ),
                    );
                }
                if field
                    .field_type
                    .widens_length_limits_of(&previous_field.field_type)
                {
                    widened_checks.entry(entity_id.clone()).or_default().extend(
                        replace_length_check_statement(
                            candidate_entity,
                            &candidate.physical_names().entities[entity_id],
                            field,
                        ),
                    );
                }
                // Turning encryption on swaps the field's storage: the envelope
                // and blind-index columns arrive nullable, a unique lookup
                // index lands empty ahead of the reviewed backfill that fills
                // it, and the plaintext column and the rekey itself belong to
                // the reviewed SQL, never to this additive prefix.
                if previous_field.encryption.is_none() && field.encryption.is_some() {
                    let columns = added_columns.entry(entity_id.clone()).or_default();
                    columns.push(add_column_statement(candidate_entity, field));
                    columns.extend(set_column_not_null_statement(candidate_entity, field));
                    if field
                        .encryption
                        .as_ref()
                        .and_then(|encryption| encryption.blind_index.as_ref())
                        .is_some()
                    {
                        columns.push(add_blind_index_column_statement(candidate_entity, field));
                    }
                    if field_requires_unique_lookup_index(field) {
                        new_statement_ids
                            .insert(format!("entity.{entity_id}.field.{field_id}.lookup-unique"));
                    }
                    let source_view_id = format!("entity.{entity_id}.source-view");
                    replacement_statement_ids.insert(source_view_id.clone());
                    new_statement_ids.insert(source_view_id);
                }
                // A lookup gained or made unique on an already-encrypted field
                // keeps the envelope column: only the blind-index sibling and
                // its unique index arrive, empty, ahead of the backfill.
                if previous_field.encryption.is_some() && field.encryption.is_some() {
                    let previous_blind = previous_field
                        .encryption
                        .as_ref()
                        .and_then(|encryption| encryption.blind_index.as_ref());
                    let blind = field
                        .encryption
                        .as_ref()
                        .and_then(|encryption| encryption.blind_index.as_ref());
                    if previous_blind.is_none() && blind.is_some() {
                        added_columns
                            .entry(entity_id.clone())
                            .or_default()
                            .push(add_blind_index_column_statement(candidate_entity, field));
                    }
                    if blind.is_some_and(|blind| blind.unique)
                        && !previous_blind.is_some_and(|blind| blind.unique)
                    {
                        new_statement_ids
                            .insert(format!("entity.{entity_id}.field.{field_id}.lookup-unique"));
                    }
                }
                continue;
            }
            // A required field's column arrives nullable and is constrained
            // by a second statement the interlock runs after the reviewed
            // backfill has populated the rows the entity already holds.
            let columns = added_columns.entry(entity_id.clone()).or_default();
            columns.push(add_column_statement(candidate_entity, field));
            columns.extend(set_column_not_null_statement(candidate_entity, field));
            if field
                .encryption
                .as_ref()
                .and_then(|encryption| encryption.blind_index.as_ref())
                .is_some()
            {
                columns.push(add_blind_index_column_statement(candidate_entity, field));
            }
            if field_requires_unique_lookup_index(field) {
                new_statement_ids
                    .insert(format!("entity.{entity_id}.field.{field_id}.lookup-unique"));
            }
            if matches!(field.field_type, FieldTypeSource::Reference { .. }) {
                new_statement_ids.insert(format!("entity.{entity_id}.field.{field_id}.reference"));
            }
            let source_view_id = format!("entity.{entity_id}.source-view");
            replacement_statement_ids.insert(source_view_id.clone());
            new_statement_ids.insert(source_view_id);
        }
        let previous_fields = spatial_projection_fields(previous_entity);
        let candidate_fields = spatial_projection_fields(candidate_entity);
        let changed_fields = changed_spatial_projection_fields(previous_entity, candidate_entity);
        for field_id in candidate_fields
            .difference(&previous_fields)
            .chain(&changed_fields)
        {
            let projection = spatial_projection_statements(candidate_entity, field_id);
            added_columns
                .entry(entity_id.clone())
                .or_default()
                .push(projection.add_column);
            new_statement_ids.insert(projection.create_index.id);
        }
        for (relation_id, relation) in &candidate_entity.derived_relations {
            match previous_entity.derived_relations.get(relation_id) {
                Some(previous)
                    if previous.sql_path == relation.sql_path
                        && previous.key_field == relation.key_field
                        && previous.execution == relation.execution
                        && previous.fields == relation.fields =>
                {
                    // The wrapper around authored derived SQL is compiler-owned
                    // DDL. Refresh every retained compatible relation so a
                    // successor built by a newer compiler installs changes to
                    // that wrapper even when the authored SQL and field model
                    // are unchanged. PostgreSQL replaces the view definition
                    // without rewriting stored rows, and the final catalog
                    // fingerprint still fences the exact candidate definition.
                    let derived_view_id = format!("entity.{entity_id}.derived.{relation_id}.view");
                    replacement_statement_ids.insert(derived_view_id.clone());
                    new_statement_ids.insert(derived_view_id);
                }
                None => {
                    new_statement_ids
                        .insert(format!("entity.{entity_id}.derived.{relation_id}.view"));
                }
                _ => {}
            }
        }
        for constraint_id in candidate_entity.constraints.keys() {
            if !previous_entity.constraints.contains_key(constraint_id) {
                new_statement_ids.insert(format!("entity.{entity_id}.constraint.{constraint_id}"));
            }
        }
        for index_id in candidate_entity.indexes.keys() {
            if !previous_entity.indexes.contains_key(index_id) {
                new_statement_ids.insert(format!("entity.{entity_id}.index.{index_id}"));
            }
        }
        for index_id in previous_entity.indexes.keys() {
            if compiler_owned_index(index_id) && !candidate_entity.indexes.contains_key(index_id) {
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.index.{index_id}.drop"),
                    kind: DdlStatementKind::Index,
                    sql: format!(
                        "DROP INDEX IF EXISTS registry_data.{}",
                        quote_identifier(
                            &previous.physical_names.entities[entity_id].indexes[index_id]
                        )
                    ),
                });
            }
        }
        // Consent indexes follow the consent record: a changed key or revoke
        // set drops the prior index and builds the candidate one.
        let previous_indexes = crate::consent::index_statements(previous_entity);
        let candidate_indexes = crate::consent::index_statements(candidate_entity);
        for (id, name, sql) in &previous_indexes {
            if !candidate_indexes
                .iter()
                .any(|candidate| &candidate.2 == sql)
            {
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{id}.drop"),
                    kind: DdlStatementKind::Index,
                    sql: format!(
                        "DROP INDEX IF EXISTS registry_data.{}",
                        quote_identifier(name)
                    ),
                });
            }
        }
        for (id, _, sql) in &candidate_indexes {
            if !previous_indexes.iter().any(|previous| &previous.2 == sql) {
                new_statement_ids.insert(id.clone());
            }
        }
        let previous_membership = crate::membership::uniqueness_statements(previous_entity);
        let candidate_membership = crate::membership::uniqueness_statements(candidate_entity);
        // A baseline compiled without the index still projects it when
        // regenerated here. Refresh on compiler drift even if the model
        // declares the same membership columns.
        if refresh_compiler_owned_ddl || previous_membership != candidate_membership {
            let table = quote_identifier(&previous_entity.physical_table);
            for (id, kind, name, _) in previous_membership {
                let sql = match kind {
                    DdlStatementKind::Index => {
                        format!(
                            "DROP INDEX IF EXISTS registry_data.{}",
                            quote_identifier(&name)
                        )
                    }
                    DdlStatementKind::Constraint => format!(
                        "ALTER TABLE registry_data.{table} DROP CONSTRAINT IF EXISTS {}",
                        quote_identifier(&name)
                    ),
                    _ => unreachable!("membership uniqueness emits only index or constraint"),
                };
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{id}.drop"),
                    kind,
                    sql,
                });
            }
            for (id, _, _, _) in candidate_membership {
                new_statement_ids.insert(id);
            }
        }
        if previous_entity.hierarchy != candidate_entity.hierarchy {
            if previous_entity.hierarchy.is_some() {
                let table = quote_identifier(&previous_entity.physical_table);
                let closure =
                    quote_identifier(&crate::hierarchy::closure_table_name(&previous_entity.id));
                let ins_fn = quote_identifier(&crate::hierarchy::insert_trigger_function_name(
                    &previous_entity.id,
                ));
                let upd_fn = quote_identifier(&crate::hierarchy::update_trigger_function_name(
                    &previous_entity.id,
                ));
                let ins_trig =
                    quote_identifier(&crate::hierarchy::insert_trigger_name(&previous_entity.id));
                let upd_trig =
                    quote_identifier(&crate::hierarchy::update_trigger_name(&previous_entity.id));
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.hierarchy.insert-trigger.drop"),
                    kind: DdlStatementKind::Trigger,
                    sql: format!("DROP TRIGGER IF EXISTS {ins_trig} ON registry_data.{table}"),
                });
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.hierarchy.update-trigger.drop"),
                    kind: DdlStatementKind::Trigger,
                    sql: format!("DROP TRIGGER IF EXISTS {upd_trig} ON registry_data.{table}"),
                });
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.hierarchy.insert-function.drop"),
                    kind: DdlStatementKind::Function,
                    sql: format!("DROP FUNCTION IF EXISTS registry_internal.{ins_fn}()"),
                });
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.hierarchy.update-function.drop"),
                    kind: DdlStatementKind::Function,
                    sql: format!("DROP FUNCTION IF EXISTS registry_internal.{upd_fn}()"),
                });
                removed_dependency_statements.push(DdlStatement {
                    id: format!("entity.{entity_id}.hierarchy.closure-table.drop"),
                    kind: DdlStatementKind::Table,
                    sql: format!("DROP TABLE IF EXISTS registry_derived.{closure}"),
                });
            }
            if candidate_entity.hierarchy.is_some() {
                for suffix in [
                    "closure-table",
                    "closure-descendant-index",
                    "insert-function",
                    "update-function",
                    "insert-trigger",
                    "update-trigger",
                ] {
                    new_statement_ids.insert(format!("entity.{entity_id}.hierarchy.{suffix}"));
                }
            }
        }
    }

    // Add or drop compiler-generated hierarchy move-count functions when a
    // hierarchy or a referencing entity/field changes between packages.
    {
        let prev_cnt_fns: BTreeMap<String, &str> = previous_ddl
            .functions
            .iter()
            .filter(|f| f.schema == "registry_internal" && f.name.starts_with("breg_h_cnt_"))
            .map(|f| (f.id.clone(), f.name.as_str()))
            .collect();
        let cand_cnt_stmts: BTreeMap<&str, &DdlStatement> = candidate
            .ddl()
            .statements
            .iter()
            .filter(|s| {
                s.kind == DdlStatementKind::Function && s.id.contains(".hierarchy.move-count.")
            })
            .map(|s| (s.id.as_str(), s))
            .collect();
        let prev_cnt_stmts: BTreeMap<&str, &DdlStatement> = previous_ddl
            .statements
            .iter()
            .filter(|s| {
                s.kind == DdlStatementKind::Function && s.id.contains(".hierarchy.move-count.")
            })
            .map(|s| (s.id.as_str(), s))
            .collect();
        for (id, name) in &prev_cnt_fns {
            let cand_fn = candidate.ddl().functions.iter().find(|f| f.id == *id);
            let prev_sql = prev_cnt_stmts
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            let cand_sql = cand_cnt_stmts
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            if cand_fn.is_none() || prev_sql != cand_sql {
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{id}.drop"),
                    kind: DdlStatementKind::Function,
                    sql: format!(
                        "DROP FUNCTION IF EXISTS registry_internal.{}(uuid)",
                        quote_identifier(name)
                    ),
                });
            }
        }
        for (id, stmt) in &cand_cnt_stmts {
            let prev_sql = prev_cnt_stmts.get(id).map(|s| s.sql.as_str());
            if prev_sql != Some(stmt.sql.as_str()) {
                new_statement_ids.insert((*id).to_owned());
            }
        }
    }

    // Add, drop, or replace `within` write guard triggers and functions.
    {
        let prev_within_trigs: BTreeMap<(&str, &str), &crate::generated_ddl::DdlTrigger> =
            previous_ddl
                .triggers
                .iter()
                .filter(|t| t.name.starts_with("breg_within_upd_"))
                .map(|t| ((t.table.as_str(), t.name.as_str()), t))
                .collect();
        let prev_within_fns: BTreeMap<&str, &str> = previous_ddl
            .functions
            .iter()
            .filter(|f| f.schema == "registry_internal" && f.name.starts_with("breg_within_upd_"))
            .map(|f| (f.id.as_str(), f.name.as_str()))
            .collect();
        let cand_within_fns: BTreeMap<&str, &DdlStatement> = candidate
            .ddl()
            .statements
            .iter()
            .filter(|s| {
                s.kind == DdlStatementKind::Function && s.id.ends_with(".within.update-function")
            })
            .map(|s| (s.id.as_str(), s))
            .collect();
        let prev_within_stmts: BTreeMap<&str, &DdlStatement> = previous_ddl
            .statements
            .iter()
            .filter(|s| {
                s.kind == DdlStatementKind::Function && s.id.ends_with(".within.update-function")
            })
            .map(|s| (s.id.as_str(), s))
            .collect();
        let cand_within_trigs: BTreeMap<&str, &DdlStatement> = candidate
            .ddl()
            .statements
            .iter()
            .filter(|s| {
                s.kind == DdlStatementKind::Trigger && s.id.ends_with(".within.update-trigger")
            })
            .map(|s| (s.id.as_str(), s))
            .collect();
        let cand_fn_ids: BTreeSet<&str> = candidate
            .ddl()
            .functions
            .iter()
            .filter(|f| f.schema == "registry_internal" && f.name.starts_with("breg_within_upd_"))
            .map(|f| f.id.as_str())
            .collect();
        for (table, name) in prev_within_trigs.keys() {
            let still_exists = candidate
                .ddl()
                .triggers
                .iter()
                .any(|t| t.table == *table && t.name == *name);
            let fn_id = format!("registry_internal.{name}");
            let prev_sql = prev_within_stmts
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            let cand_sql = cand_within_fns
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            if !still_exists || prev_sql != cand_sql {
                let table_name = table.strip_prefix("registry_data.").unwrap_or(table);
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{fn_id}.trigger.drop"),
                    kind: DdlStatementKind::Trigger,
                    sql: format!(
                        "DROP TRIGGER IF EXISTS {} ON registry_data.{}",
                        quote_identifier(name),
                        quote_identifier(table_name)
                    ),
                });
            }
        }
        for (id, name) in &prev_within_fns {
            let prev_sql = prev_within_stmts
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            let cand_sql = cand_within_fns
                .values()
                .find(|s| s.sql.contains(name))
                .map(|s| s.sql.as_str());
            if !cand_fn_ids.contains(id) || prev_sql != cand_sql {
                removed_dependency_statements.push(DdlStatement {
                    id: format!("{id}.drop"),
                    kind: DdlStatementKind::Function,
                    sql: format!(
                        "DROP FUNCTION IF EXISTS registry_internal.{}()",
                        quote_identifier(name)
                    ),
                });
            }
        }
        for (id, stmt) in &cand_within_fns {
            let prev_sql = prev_within_stmts.get(id).map(|s| s.sql.as_str());
            if prev_sql != Some(stmt.sql.as_str()) {
                new_statement_ids.insert((*id).to_owned());
                let trig_id = id.replace(".update-function", ".update-trigger");
                if cand_within_trigs.contains_key(trig_id.as_str()) {
                    new_statement_ids.insert(trig_id);
                }
            }
        }
    }

    // PostgreSQL can replace a view only when its existing columns keep their
    // positions. An insertion or reordering, or an upgrade from an earlier
    // compiler whose source views lacked SOURCE_VIEW_REVISION_COLUMN, needs
    // the candidate's exact projection, including in the derived views that
    // read the source views.
    if refresh_compiler_owned_ddl
        || previous.entities.iter().any(|(id, prior)| {
            candidate.entities().get(id).is_some_and(|current| {
                !current
                    .source_relation
                    .stored_fields
                    .starts_with(&prior.source_relation.stored_fields)
            })
        })
    {
        let prior_views = previous_ddl
            .views
            .iter()
            .filter(|view| matches!(view.schema.as_str(), "registry_source" | "registry_derived"))
            .map(|view| format!("{}.{}", view.schema, quote_identifier(&view.name)))
            .collect::<Vec<_>>();
        // One RESTRICT drop includes dependencies within the managed set and
        // refuses any dependents outside it. The candidate DDL below installs
        // source views before derived views.
        if !prior_views.is_empty() {
            removed_dependency_statements.push(DdlStatement {
                id: "registry.read-views.drop".to_owned(),
                kind: DdlStatementKind::View,
                sql: format!("DROP VIEW IF EXISTS {} RESTRICT", prior_views.join(", ")),
            });
        }
        for statement in &candidate.ddl().statements {
            if statement.kind == DdlStatementKind::View
                && !is_spatial_candidate_view_statement(statement)
            {
                replacement_statement_ids.remove(&statement.id);
                new_statement_ids.insert(statement.id.clone());
            }
        }
    }

    let mut statements = removed_dependency_statements;
    for statement in &candidate.ddl().statements {
        if let Some(entity_id) = table_statement_entity_id(&statement.id) {
            if let Some(columns) = added_columns.get(entity_id) {
                statements.extend(columns.iter().cloned());
            }
            if let Some(checks) = widened_checks.get(entity_id) {
                statements.extend(checks.iter().cloned());
            }
        }
        if new_statement_ids.contains(statement.id.as_str()) {
            statements.push(
                if replacement_statement_ids.contains(statement.id.as_str()) {
                    replacement_statement(statement)
                } else {
                    statement.clone()
                },
            );
        }
    }
    MigrationPlan {
        from_package_digest: Some(from_package_digest.to_owned()),
        prior_baseline: Some(previous.clone()),
        changes,
        statements,
        reviewed_descriptors: Vec::new(),
        prior_schema_fingerprint: None,
    }
}

fn changed_spatial_projection_fields(
    previous: &CompiledEntity,
    candidate: &CompiledEntity,
) -> BTreeSet<String> {
    let previous_fields = spatial_projection_fields(previous);
    let candidate_fields = spatial_projection_fields(candidate);
    previous_fields
        .intersection(&candidate_fields)
        .filter(|field| {
            spatial_projection_statements(previous, field)
                != spatial_projection_statements(candidate, field)
        })
        .cloned()
        .collect()
}

fn statement_sql<'a>(ddl: &'a DdlInventory, id: &str) -> Option<&'a str> {
    ddl.statements
        .iter()
        .find(|statement| statement.id == id)
        .map(|statement| statement.sql.as_str())
}

const ACTIVE_REFERENCE_CONSTRAINT_PREFIX: &str = "active-reference:";
const ACTIVE_REFERENCE_KEY: &str = "active-reference-key:record-lifecycle";

/// Plan the compiler-owned half of live reference enforcement independently
/// from authored reference changes. The predecessor's physical-name inventory
/// is the version marker: packages compiled before this support have no marker
/// and therefore reconstruct their exact original DDL.
fn active_reference_support_delta(
    previous: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    previous_ddl: &DdlInventory,
) -> (Vec<DdlStatement>, BTreeSet<String>) {
    let candidate_ddl = candidate.ddl();
    let mut drops = Vec::new();

    // Retire every changed or removed live-reference FK before its target key
    // or its source projection. This also covers a reviewed reference retarget.
    for (entity_id, names) in &previous.physical_names.entities {
        for (constraint_id, constraint_name) in &names.constraints {
            let Some(field_id) = constraint_id.strip_prefix(ACTIVE_REFERENCE_CONSTRAINT_PREFIX)
            else {
                continue;
            };
            let statement_id = format!("entity.{entity_id}.field.{field_id}.active-reference");
            if ddl_statement(previous_ddl, &statement_id)
                == ddl_statement(candidate_ddl, &statement_id)
            {
                continue;
            }
            drops.push(DdlStatement {
                id: format!("{statement_id}.drop"),
                kind: DdlStatementKind::Reference,
                sql: format!(
                    "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
                    quote_identifier(&names.table),
                    quote_identifier(constraint_name)
                ),
            });
        }
    }

    // A target key may be retired only after every predecessor FK that could
    // depend on it has been removed.
    for (entity_id, names) in &previous.physical_names.entities {
        let Some(constraint_name) = names.constraints.get(ACTIVE_REFERENCE_KEY) else {
            continue;
        };
        let statement_id = format!("entity.{entity_id}.reference-lifecycle.key");
        if ddl_statement(previous_ddl, &statement_id) == ddl_statement(candidate_ddl, &statement_id)
        {
            continue;
        }
        drops.push(DdlStatement {
            id: format!("{statement_id}.drop"),
            kind: DdlStatementKind::Constraint,
            sql: format!(
                "ALTER TABLE registry_data.{} DROP CONSTRAINT {}",
                quote_identifier(&names.table),
                quote_identifier(constraint_name)
            ),
        });
    }

    // One generated projection serves every reference field on an entity, so
    // remove it only when the candidate no longer carries the same statement.
    for (entity_id, names) in &previous.physical_names.entities {
        if !names
            .constraints
            .keys()
            .any(|key| key.starts_with(ACTIVE_REFERENCE_CONSTRAINT_PREFIX))
        {
            continue;
        }
        let statement_id = format!("entity.{entity_id}.reference-lifecycle.column");
        if ddl_statement(previous_ddl, &statement_id) == ddl_statement(candidate_ddl, &statement_id)
        {
            continue;
        }
        drops.push(DdlStatement {
            id: format!("{statement_id}.drop"),
            kind: DdlStatementKind::Column,
            sql: format!(
                "ALTER TABLE registry_data.{} DROP COLUMN {}",
                quote_identifier(&names.table),
                quote_identifier(crate::generated_ddl::REFERENCE_LIFECYCLE_COLUMN)
            ),
        });
    }

    let additions = candidate_ddl
        .statements
        .iter()
        .filter(|statement| is_active_reference_support_statement(&statement.id))
        .filter(|statement| ddl_statement(previous_ddl, &statement.id) != Some(*statement))
        .map(|statement| statement.id.clone())
        .collect();
    (drops, additions)
}

fn ddl_statement<'a>(ddl: &'a DdlInventory, id: &str) -> Option<&'a DdlStatement> {
    ddl.statements.iter().find(|statement| statement.id == id)
}

fn is_active_reference_support_statement(id: &str) -> bool {
    id.ends_with(".reference-lifecycle.column")
        || id.ends_with(".reference-lifecycle.key")
        || id.ends_with(".active-reference")
}

/// Name prefixes of the generated row probe helpers, membership, hierarchy
/// (`within`) and consent, which migrations replace and drop together with
/// their policies.
const ROW_PROBE_PREFIXES: [&str; 3] = ["membership_", "within_", "consent_"];

fn is_row_probe_function_statement(id: &str) -> bool {
    id.strip_prefix("registry_context.").is_some_and(|name| {
        ROW_PROBE_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
    })
}

fn policy_depends_on_row_probe(policy: &DdlPolicy) -> bool {
    ROW_PROBE_PREFIXES.iter().any(|prefix| {
        policy.name.starts_with(&format!("registry_{prefix}"))
            || policy
                .using_expression
                .iter()
                .chain(&policy.check_expression)
                .any(|expression| expression.contains(&format!("registry_context.\"{prefix}")))
    })
}

/// The statement that installs the same object in the place of the installed
/// one, for a view or a row probe function.
pub(crate) fn replacement_statement(statement: &DdlStatement) -> DdlStatement {
    if statement.kind == DdlStatementKind::Function
        && is_row_probe_function_statement(&statement.id)
    {
        return DdlStatement {
            id: statement.id.clone(),
            kind: statement.kind,
            sql: statement
                .sql
                .replacen("CREATE FUNCTION ", "CREATE OR REPLACE FUNCTION ", 1),
        };
    }
    if statement.kind != DdlStatementKind::View {
        return statement.clone();
    }
    DdlStatement {
        id: statement.id.clone(),
        kind: statement.kind,
        sql: statement.sql.strip_prefix("CREATE VIEW ").map_or_else(
            || statement.sql.clone(),
            |suffix| format!("CREATE OR REPLACE VIEW {suffix}"),
        ),
    }
}

fn initial_migration_plan(compiled: &CompiledRegistry) -> MigrationPlan {
    MigrationPlan {
        from_package_digest: None,
        prior_baseline: None,
        changes: Vec::new(),
        statements: compiled.ddl().statements.clone(),
        reviewed_descriptors: Vec::new(),
        prior_schema_fingerprint: None,
    }
}

fn reviewed_successor_migration_plan(
    baseline: &CompiledRegistryMigrationBaseline,
    candidate: &CompiledRegistry,
    change_set: &CompiledRegistryChangeSet,
    descriptor_paths: Vec<String>,
    prior_schema_fingerprint: String,
) -> Result<MigrationPlan> {
    if descriptor_paths.is_empty()
        || change_set
            .changes
            .iter()
            .any(|change| change.class == CompiledRegistryChangeClass::Unsupported)
    {
        return Err(PackageError::MigrationPlan);
    }
    let additive_changes = change_set
        .changes
        .iter()
        .filter(|change| change.class == CompiledRegistryChangeClass::CompatibleAdditive)
        .cloned()
        .collect::<Vec<_>>();
    let additive = additive_migration_plan(
        baseline,
        candidate,
        &change_set.from_package_digest,
        additive_changes,
    );
    // The reviewed executor drops every managed read view before reviewed
    // steps when the plan carries any non-spatial view statement, including a
    // retained derived-view replacement. Plan the complete candidate view set
    // in that case so the views that replacement depends on are rebuilt too.
    let refresh_views = additive.statements.iter().any(|statement| {
        statement.kind == DdlStatementKind::View && !is_spatial_candidate_view_statement(statement)
    }) || change_set.changes.iter().any(|change| {
        matches!(
            change.code,
            CompiledRegistryChangeCode::EntityRemoved
                | CompiledRegistryChangeCode::FieldAddedRequired
                | CompiledRegistryChangeCode::FieldRemoved
                | CompiledRegistryChangeCode::FieldTypeChanged
                | CompiledRegistryChangeCode::FieldPhysicalNameChanged
                | CompiledRegistryChangeCode::FieldEncryptionChanged
                | CompiledRegistryChangeCode::FieldLookupChanged
                | CompiledRegistryChangeCode::DerivedRelationRemoved
                | CompiledRegistryChangeCode::DerivedRelationChanged
        )
    });
    let mut statements = additive.statements;
    if refresh_views {
        statements.retain(|statement| statement.kind != DdlStatementKind::View);
        // Candidate views depend directly on source columns too. A structural
        // change can require their removal even when the rendered predicate
        // stays identical, so remove them before compiler or reviewed DDL.
        let mut candidate_view_drops = baseline
            .entities
            .values()
            .filter_map(drop_spatial_candidate_view_statement)
            .collect::<Vec<_>>();
        candidate_view_drops.append(&mut statements);
        statements = candidate_view_drops;
        statements.extend(
            candidate
                .ddl()
                .statements
                .iter()
                .filter(|statement| statement.kind == DdlStatementKind::View)
                .cloned(),
        );
    }
    let previous_ddl = baseline.generated_ddl();
    let (_, policy_creates) = successor_managed_policy_delta(&previous_ddl, candidate.ddl());
    statements.extend(policy_creates);
    Ok(MigrationPlan {
        from_package_digest: Some(change_set.from_package_digest.clone()),
        prior_baseline: Some(baseline.clone()),
        changes: change_set.changes.clone(),
        statements,
        reviewed_descriptors: descriptor_paths,
        prior_schema_fingerprint: Some(prior_schema_fingerprint),
    })
}

fn successor_managed_policy_delta(
    previous_ddl: &DdlInventory,
    candidate_ddl: &DdlInventory,
) -> (Vec<DdlStatement>, Vec<DdlStatement>) {
    let previous_tables = previous_ddl
        .tables
        .iter()
        .map(|table| (table.entity_id.as_str(), table))
        .collect::<BTreeMap<_, _>>();
    let candidate_tables = candidate_ddl
        .tables
        .iter()
        .map(|table| (table.entity_id.as_str(), table))
        .collect::<BTreeMap<_, _>>();
    let candidate_policy_statements = candidate_ddl
        .statements
        .iter()
        .filter(|statement| statement.kind == DdlStatementKind::Policy)
        .map(|statement| (statement.id.as_str(), statement))
        .collect::<BTreeMap<_, _>>();

    let mut drops = Vec::new();
    let mut creates = Vec::new();
    for (entity_id, previous_table) in previous_tables {
        let Some(candidate_table) = candidate_tables.get(entity_id) else {
            continue;
        };
        if previous_table.physical_name != candidate_table.physical_name {
            continue;
        }
        let previous_policies = managed_policies(previous_table);
        let candidate_policies = managed_policies(candidate_table);
        let created_policies = reviewed_successor_created_policies(candidate_table);
        for (name, previous_policy) in &previous_policies {
            if candidate_policies.get(name) != Some(previous_policy) {
                drops.push(drop_policy_statement(entity_id, previous_table, name));
            }
        }
        // Runtime ACL reconciliation installs every candidate policy after the
        // complete migration. Keep compiler-plan creates to the reviewed
        // action and change-request policies it historically owned; ordinary
        // and probe policies may refer to columns installed by reviewed SQL.
        for (name, candidate_policy) in created_policies {
            if previous_policies.get(name).copied() == Some(candidate_policy) {
                continue;
            }
            let statement_id = format!("entity.{entity_id}.policy.{name}");
            if let Some(statement) = candidate_policy_statements.get(statement_id.as_str()) {
                creates.push((*statement).clone());
            }
        }
    }
    (drops, creates)
}

fn managed_policies(table: &DdlTable) -> BTreeMap<&str, &DdlPolicy> {
    table
        .policies
        .iter()
        .map(|policy| (policy.name.as_str(), policy))
        .collect()
}

fn reviewed_successor_created_policies(table: &DdlTable) -> BTreeMap<&str, &DdlPolicy> {
    table
        .policies
        .iter()
        .filter(|policy| {
            policy.name.starts_with("registry_action_rls_")
                || policy.name.starts_with("registry_action_link_rls_")
                || policy.name.starts_with("registry_proposal_")
        })
        .map(|policy| (policy.name.as_str(), policy))
        .collect()
}

fn drop_policy_statement(entity_id: &str, table: &DdlTable, policy_name: &str) -> DdlStatement {
    // A predecessor baseline may come from an older compiler that did
    // not emit this reconstructed policy. Tolerate absence of this exact name;
    // candidate catalog verification still refuses any unmanaged policies.
    DdlStatement {
        id: format!("entity.{entity_id}.policy.{policy_name}.drop"),
        kind: DdlStatementKind::Policy,
        sql: format!(
            "DROP POLICY IF EXISTS {} ON registry_data.{}",
            quote_sql_identifier(policy_name),
            quote_sql_identifier(&table.physical_name)
        ),
    }
}

fn quote_sql_identifier(identifier: &str) -> String {
    format!("\"{}\"", identifier.replace('"', "\"\""))
}

fn is_spatial_candidate_view_statement(statement: &DdlStatement) -> bool {
    statement.kind == DdlStatementKind::View
        && (statement.id.ends_with(".spatial-candidates-view")
            || statement.id.ends_with(".spatial-candidates-view.drop"))
}

fn table_statement_entity_id(statement_id: &str) -> Option<&str> {
    statement_id
        .strip_prefix("entity.")
        .and_then(|suffix| suffix.strip_suffix(".table"))
}

/// Whether the field's DDL carries a unique blind-index statement. The unique
/// lookup index is content-addressed per entity and field, so gaining or
/// rekeying it is always a new statement id, never a replacement.
pub(crate) fn field_requires_unique_lookup_index(field: &crate::model::CompiledField) -> bool {
    field
        .encryption
        .as_ref()
        .and_then(|encryption| encryption.blind_index.as_ref())
        .is_some_and(|blind| blind.unique)
}

fn push_change(
    changes: &mut Vec<CompiledRegistryChange>,
    class: CompiledRegistryChangeClass,
    code: CompiledRegistryChangeCode,
    target: CompiledRegistryChangeTarget,
) {
    changes.push(CompiledRegistryChange {
        class,
        code,
        target,
    });
}

fn sort_changes(changes: &mut [CompiledRegistryChange]) {
    changes.sort_by(|left, right| {
        left.target
            .cmp(&right.target)
            .then_with(|| left.code.cmp(&right.code))
            .then_with(|| left.class.cmp(&right.class))
    });
}

fn target(
    kind: CompiledRegistryChangeTargetKind,
    record_type_id: Option<&str>,
    member_id: Option<&str>,
) -> CompiledRegistryChangeTarget {
    CompiledRegistryChangeTarget {
        kind,
        record_type_id: record_type_id.map(str::to_owned),
        member_id: member_id.map(str::to_owned),
    }
}

pub fn prepare_package(request: PackageBuildRequest) -> Result<PreparedPackage> {
    prepare_package_with_project_assets(request, Vec::new())
}

/// Prepare a package whose project-level governed source declares Rhai planner
/// scripts. The separate argument preserves the existing package build request
/// API while keeping script bytes inside the sealed source closure.
pub fn prepare_package_with_project_assets(
    request: PackageBuildRequest,
    project_assets: Vec<PackageSourceFile>,
) -> Result<PreparedPackage> {
    prepare_package_with_project_reader(request, project_assets, parse_project_yaml)
}

/// Recreate a previously issued package for statistical migration tests.
#[cfg(feature = "postgres-test")]
#[doc(hidden)]
pub fn prepare_historical_statistics_package_for_test(
    request: PackageBuildRequest,
) -> Result<PreparedPackage> {
    prepare_package_with_project_reader(request, Vec::new(), |bytes| {
        parse_sealed_project_yaml(bytes).map(|(project, _)| project)
    })
}

fn prepare_package_with_project_reader(
    mut request: PackageBuildRequest,
    mut project_assets: Vec<PackageSourceFile>,
    read_project: fn(&[u8]) -> std::result::Result<RegistryProject, CompileFailure>,
) -> Result<PreparedPackage> {
    request
        .modules
        .sort_by(|left, right| left.id.cmp(&right.id));
    project_assets.sort_by(|left, right| left.path.cmp(&right.path));
    for module in &mut request.modules {
        module
            .assets
            .sort_by(|left, right| left.path.cmp(&right.path));
    }
    validate_build_identity(&request)?;
    validate_relative(&request.project.path)?;
    if request.fixture_journeys.path != FIXTURE_JOURNEYS_PATH
        || request.fixture_journeys.bytes.is_empty()
        || request.fixture_journeys.bytes.len() as u64 > MAX_PACKAGE_SOURCE_FILE_BYTES
    {
        return Err(PackageError::Closure);
    }
    let project = read_project(&request.project.bytes).map_err(|_| PackageError::Derivation)?;
    let modules = request
        .modules
        .iter()
        .map(|source| {
            validate_relative(&source.path)?;
            if source.id.is_empty() {
                return Err(PackageError::Derivation);
            }
            let module = parse_module_yaml(&source.bytes).map_err(|_| PackageError::Derivation)?;
            if module.id != source.id {
                return Err(PackageError::Derivation);
            }
            Ok(module)
        })
        .collect::<Result<Vec<_>>>()?;
    validate_declared_package_assets(&project, &modules, &project_assets, &request.modules)?;
    let module_assets = package_compiler_assets(&project_assets, &request.modules)?;
    let compiled = compile_project_with_assets(
        &project,
        &modules,
        &module_assets,
        CompileProfile::Production,
    )
    .map_err(|_| PackageError::Derivation)?;
    validate_build_bindings(&request, &project, &compiled)?;
    let from_package_digest = request.from_package_digest.clone();
    #[cfg(feature = "tooling")]
    let request_schema_fingerprint = request.schema_fingerprint.clone();

    let (migration_plan, reviewed_files): (MigrationPlan, BTreeMap<String, Vec<u8>>) =
        match request.migration_plan {
            PackageMigrationPlanInput::InitialCompiledDdl => {
                if from_package_digest.is_some() {
                    return Err(PackageError::MigrationPlan);
                }
                (initial_migration_plan(&compiled), BTreeMap::new())
            }
            PackageMigrationPlanInput::Successor { prior_registry } => {
                let from_package_digest = from_package_digest
                    .as_deref()
                    .ok_or(PackageError::MigrationPlan)?;
                let change_set =
                    compiled_registry_change_set(&prior_registry, &compiled, from_package_digest);
                (
                    change_set_to_applicable_migration_plan(&change_set)?,
                    BTreeMap::new(),
                )
            }
            PackageMigrationPlanInput::SuccessorFromBaseline { prior_baseline } => {
                let from_package_digest = from_package_digest
                    .as_deref()
                    .ok_or(PackageError::MigrationPlan)?;
                if prior_baseline.package_digest != from_package_digest {
                    return Err(PackageError::MigrationPlan);
                }
                let change_set = compiled_registry_change_set_from_baseline(
                    &prior_baseline,
                    &compiled,
                    from_package_digest,
                );
                (
                    change_set_to_applicable_migration_plan(&change_set)?,
                    BTreeMap::new(),
                )
            }
            #[cfg(feature = "tooling")]
            PackageMigrationPlanInput::ReviewedSuccessor {
                prior_registry,
                prior_schema_fingerprint,
                migrations,
            } => {
                let from_package_digest = from_package_digest
                    .as_deref()
                    .ok_or(PackageError::MigrationPlan)?;
                let baseline = CompiledRegistryMigrationBaseline::from_compiled(
                    from_package_digest,
                    &prior_registry,
                );
                reviewed_successor_inputs(
                    Some(from_package_digest),
                    &request_schema_fingerprint,
                    &compiled,
                    &baseline,
                    prior_schema_fingerprint,
                    migrations,
                )?
            }
            #[cfg(feature = "tooling")]
            PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
                prior_baseline,
                prior_schema_fingerprint,
                migrations,
            } => reviewed_successor_inputs(
                from_package_digest.as_deref(),
                &request_schema_fingerprint,
                &compiled,
                &prior_baseline,
                prior_schema_fingerprint,
                migrations,
            )?,
        };

    let mut files = BTreeMap::new();
    files.insert(request.project.path.clone(), request.project.bytes.clone());
    for asset in &project_assets {
        let path = package_project_asset_path(&asset.path)?;
        if files.insert(path, asset.bytes.clone()).is_some() {
            return Err(PackageError::Closure);
        }
    }
    for module in &request.modules {
        if files
            .insert(module.path.clone(), module.bytes.clone())
            .is_some()
        {
            return Err(PackageError::Closure);
        }
        for asset in &module.assets {
            let path = package_module_asset_path(&module.id, &asset.path)?;
            if files.insert(path, asset.bytes.clone()).is_some() {
                return Err(PackageError::Closure);
            }
        }
    }
    if files
        .insert(
            request.fixture_journeys.path.clone(),
            request.fixture_journeys.bytes.clone(),
        )
        .is_some()
    {
        return Err(PackageError::Closure);
    }
    for (path, bytes) in reviewed_files {
        validate_relative(&path)?;
        if files.insert(path, bytes).is_some() {
            return Err(PackageError::Closure);
        }
    }
    add_compiled_artifacts(&compiled, &migration_plan, &mut files)?;

    let mut entries = Vec::new();
    entries.push(file_entry(
        &request.project.path,
        PackageFileRole::SourceProject,
        &request.project.bytes,
    )?);
    for asset in &project_assets {
        let path = package_project_asset_path(&asset.path)?;
        entries.push(file_entry(
            &path,
            if asset.path.ends_with(".json") {
                PackageFileRole::SourceProjectEvidenceContract
            } else {
                PackageFileRole::SourceProjectPlannerScript
            },
            &asset.bytes,
        )?);
    }
    for module in &request.modules {
        entries.push(file_entry(
            &module.path,
            PackageFileRole::SourceModule,
            &module.bytes,
        )?);
        for asset in &module.assets {
            let path = package_module_asset_path(&module.id, &asset.path)?;
            entries.push(file_entry(
                &path,
                package_module_asset_role(&asset.path)?,
                &asset.bytes,
            )?);
        }
    }
    entries.push(file_entry(
        &request.fixture_journeys.path,
        PackageFileRole::FixtureJourneys,
        &request.fixture_journeys.bytes,
    )?);
    for (path, bytes) in &files {
        if path == &request.project.path
            || path == &request.fixture_journeys.path
            || project_assets.iter().any(|asset| {
                package_project_asset_path(&asset.path).is_ok_and(|asset_path| asset_path == *path)
            })
            || request.modules.iter().any(|module| module.path == *path)
            || request.modules.iter().any(|module| {
                module.assets.iter().any(|asset| {
                    package_module_asset_path(&module.id, &asset.path)
                        .is_ok_and(|asset_path| asset_path == *path)
                })
            })
        {
            continue;
        }
        entries.push(file_entry(path, package_role_for_path(path)?, bytes)?);
    }
    entries.sort_by(|left, right| left.path.cmp(&right.path));
    ensure_unique_file_entries(&entries)?;

    let manifest = PackageManifest {
        package_id: compiled.registry_id().to_owned(),
        compiler: CompilerIdentity {
            id: COMPILER_ID.to_owned(),
            source_revision: request.compiler_source_revision,
            profile: PackageCompileProfile::Production,
            release: Some(env!("CARGO_PKG_VERSION").to_owned()),
        },
        engine_features: current_engine_features(),
        schema_fingerprint: request.schema_fingerprint,
        sources: CapturedSources {
            project: request.project.path,
            project_assets: project_assets
                .into_iter()
                .map(|asset| package_project_asset_path(&asset.path))
                .collect::<Result<Vec<_>>>()?,
            modules: request
                .modules
                .into_iter()
                .map(|module| CapturedModule {
                    assets: module.assets.into_iter().map(|asset| asset.path).collect(),
                    id: module.id,
                    path: module.path,
                })
                .collect(),
            fixture_journeys: request.fixture_journeys.path,
        },
        files: entries,
        migration_plan,
    };
    validate_migration_plan(&manifest, &compiled)?;
    validate_source_inventory(&manifest.sources, &manifest.files)?;
    finish_prepared_package(manifest, compiled, files)
}

fn finish_prepared_package(
    manifest: PackageManifest,
    registry: CompiledRegistry,
    files: BTreeMap<String, Vec<u8>>,
) -> Result<PreparedPackage> {
    let prepared = PreparedPackage {
        manifest,
        registry,
        files,
    };
    prepared.manifest_bytes()?;
    Ok(prepared)
}

#[cfg(feature = "tooling")]
fn reviewed_successor_inputs(
    from_package_digest: Option<&str>,
    schema_fingerprint: &str,
    compiled: &CompiledRegistry,
    baseline: &CompiledRegistryMigrationBaseline,
    prior_schema_fingerprint: String,
    migrations: Vec<ReviewedMigrationSource>,
) -> Result<(MigrationPlan, BTreeMap<String, Vec<u8>>)> {
    let from_package_digest = from_package_digest.ok_or(PackageError::MigrationPlan)?;
    if !valid_digest(&prior_schema_fingerprint) || baseline.package_digest != from_package_digest {
        return Err(PackageError::MigrationPlan);
    }
    let change_set =
        compiled_registry_change_set_from_baseline(baseline, compiled, from_package_digest);
    let reviewed = prepare_reviewed_migration_plan(
        &migrations,
        &ReviewedPlanBindings {
            prior_package_digest: from_package_digest,
            prior_schema_fingerprint: &prior_schema_fingerprint,
            final_schema_fingerprint: schema_fingerprint,
            changes: &change_set.changes,
            prior_entities: &baseline.entities,
            candidate_entities: compiled.entities(),
            prior_physical_names: &baseline.physical_names,
            candidate_physical_names: compiled.physical_names(),
        },
    )
    .map_err(PackageError::ReviewedMigration)?;
    let PreparedReviewedMigrationPlan {
        descriptor_paths,
        files,
        statement_count,
        open_work,
    } = reviewed;
    // Construction only: a package already built is rederived without this
    // check, so tightening it never refuses a sealed package.
    refuse_open_work_statements(baseline, compiled, &change_set.changes, &open_work)?;
    let plan = reviewed_successor_migration_plan(
        baseline,
        compiled,
        &change_set,
        descriptor_paths,
        prior_schema_fingerprint,
    )?;
    validate_migration_plan_bounds(&plan, statement_count)?;
    Ok((plan, files))
}

#[cfg(feature = "tooling")]
fn refuse_open_work_statements(
    baseline: &CompiledRegistryMigrationBaseline,
    compiled: &CompiledRegistry,
    changes: &[CompiledRegistryChange],
    statements: &[crate::migration_plan::OpenWorkStatement],
) -> Result<()> {
    use crate::migration_plan::open_work::{classify_open_work, OpenWorkDecision};
    let refusals = classify_open_work(baseline, compiled, changes, statements)
        .into_iter()
        .filter_map(|(action, decision)| match decision {
            OpenWorkDecision::Refused(refusal) => Some((action, refusal)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if refusals.is_empty() {
        Ok(())
    } else {
        Err(PackageError::ReviewedMigration(
            ReviewedMigrationError::OpenWork { refusals },
        ))
    }
}

fn package_compiler_assets(
    project_assets: &[PackageSourceFile],
    modules: &[PackageModuleSource],
) -> Result<Vec<ModuleAssetSource>> {
    let mut assets = Vec::new();
    let mut paths = BTreeSet::new();
    for asset in project_assets {
        validate_project_asset(&asset.path, &asset.bytes)?;
        if !paths.insert((None, asset.path.as_str())) {
            return Err(PackageError::Derivation);
        }
        assets.push(ModuleAssetSource {
            module: None,
            path: asset.path.clone(),
            bytes: asset.bytes.clone(),
        });
    }
    for module in modules {
        validate_relative(&module.id)?;
        for asset in &module.assets {
            validate_relative(&asset.path)?;
            validate_module_asset(&asset.path, &asset.bytes)?;
            if !paths.insert((Some(module.id.as_str()), asset.path.as_str())) {
                return Err(PackageError::Derivation);
            }
            assets.push(ModuleAssetSource {
                module: Some(module.id.clone()),
                path: asset.path.clone(),
                bytes: asset.bytes.clone(),
            });
        }
    }
    Ok(assets)
}

/// The script owned by a local hook. URL handlers own no program.
fn hook_handler_source_path(hook: &crate::contract::HookSource) -> Option<&str> {
    crate::proposal_hooks::handler_source_path(hook.handler.as_ref()?)
}

fn validate_declared_package_assets(
    project: &RegistryProject,
    modules: &[RegistryModule],
    project_assets: &[PackageSourceFile],
    module_sources: &[PackageModuleSource],
) -> Result<()> {
    let declared_project = project
        .functions
        .iter()
        .map(|function| function.source.as_str())
        .chain(
            project
                .evidence_providers
                .iter()
                .map(|provider| provider.contracts.as_str()),
        )
        .chain(
            project
                .entities
                .iter()
                .flat_map(|entity| entity.hooks.iter())
                .filter_map(hook_handler_source_path),
        )
        .chain(
            crate::proposal_hooks::source_hooks(&project.actions)
                .filter_map(|(_, hook)| crate::proposal_hooks::handler_source_path(&hook.handler)),
        )
        .collect::<BTreeSet<_>>();
    let supplied_project = project_assets
        .iter()
        .map(|asset| asset.path.as_str())
        .collect::<BTreeSet<_>>();
    if declared_project != supplied_project || supplied_project.len() != project_assets.len() {
        return Err(PackageError::Derivation);
    }

    let sources_by_id = module_sources
        .iter()
        .map(|module| (module.id.as_str(), module))
        .collect::<BTreeMap<_, _>>();
    for module in modules {
        let source = sources_by_id
            .get(module.id.as_str())
            .ok_or(PackageError::Derivation)?;
        let mut declared = module
            .functions
            .iter()
            .map(|function| function.source.as_str())
            .collect::<BTreeSet<_>>();
        declared.extend(
            crate::proposal_hooks::source_hooks(&module.actions)
                .filter_map(|(_, hook)| crate::proposal_hooks::handler_source_path(&hook.handler)),
        );
        for entity in &module.entities {
            declared.extend(entity.derived.iter().map(|derived| derived.sql.as_str()));
            declared.extend(entity.hooks.iter().filter_map(hook_handler_source_path));
        }
        for extension in &module.extend_entities {
            declared.extend(extension.derived.iter().map(|derived| derived.sql.as_str()));
            declared.extend(extension.hooks.iter().filter_map(hook_handler_source_path));
        }
        let supplied = source
            .assets
            .iter()
            .map(|asset| asset.path.as_str())
            .collect::<BTreeSet<_>>();
        if declared != supplied || supplied.len() != source.assets.len() {
            return Err(PackageError::Derivation);
        }
    }
    if sources_by_id.len() != modules.len() {
        return Err(PackageError::Derivation);
    }
    Ok(())
}

fn validate_project_asset(path: &str, bytes: &[u8]) -> Result<()> {
    if crate::action_evidence_contracts::valid_contract_path(path) {
        validate_relative(path)?;
        if !bytes.is_empty()
            && bytes.len() <= crate::action_evidence_contracts::MAX_EVIDENCE_CONTRACT_BYTES
        {
            return Ok(());
        }
        return Err(PackageError::Derivation);
    }
    validate_planner_asset(path, bytes)
}

fn validate_planner_asset(path: &str, bytes: &[u8]) -> Result<()> {
    validate_relative(path)?;
    if path.len() > MAX_RHAI_PLANNER_PATH_BYTES
        || !path.ends_with(".rhai")
        || path == "registry.yaml"
        || bytes.is_empty()
        || bytes.len() as u64 > MAX_RHAI_PLANNER_SOURCE_BYTES
    {
        return Err(PackageError::Derivation);
    }
    Ok(())
}

fn validate_module_asset(path: &str, bytes: &[u8]) -> Result<()> {
    validate_relative(path)?;
    match Path::new(path)
        .extension()
        .and_then(|extension| extension.to_str())
    {
        Some("sql")
            if path != "module.yaml"
                && !bytes.is_empty()
                && bytes.len() <= MAX_DERIVED_SQL_BYTES =>
        {
            Ok(())
        }
        Some("rhai")
            if path != "module.yaml" && bytes.len() as u64 <= MAX_RHAI_PLANNER_SOURCE_BYTES =>
        {
            validate_planner_asset(path, bytes)
        }
        _ => Err(PackageError::Derivation),
    }
}

fn package_project_asset_path(asset_path: &str) -> Result<String> {
    validate_relative(asset_path)?;
    if (!asset_path.ends_with(".rhai")
        && !crate::action_evidence_contracts::valid_contract_path(asset_path))
        || asset_path == "registry.yaml"
    {
        return Err(PackageError::Derivation);
    }
    let path = format!("source/project/{asset_path}");
    validate_relative(&path)?;
    Ok(path)
}

fn project_asset_source_path(package_path: &str) -> Result<&str> {
    validate_relative(package_path)?;
    let source_path = package_path
        .strip_prefix("source/project/")
        .ok_or(PackageError::Derivation)?;
    if package_project_asset_path(source_path)? != package_path {
        return Err(PackageError::Derivation);
    }
    Ok(source_path)
}

fn package_module_asset_path(module_id: &str, asset_path: &str) -> Result<String> {
    validate_relative(module_id)?;
    validate_relative(asset_path)?;
    if (!asset_path.ends_with(".sql") && !asset_path.ends_with(".rhai"))
        || asset_path == "module.yaml"
    {
        return Err(PackageError::Derivation);
    }
    let path = format!("source/modules/{module_id}/{asset_path}");
    validate_relative(&path)?;
    Ok(path)
}

fn package_module_asset_role(asset_path: &str) -> Result<PackageFileRole> {
    if asset_path.ends_with(".sql") {
        Ok(PackageFileRole::SourceModuleAsset)
    } else if asset_path.ends_with(".rhai") {
        Ok(PackageFileRole::SourceModulePlannerScript)
    } else {
        Err(PackageError::Derivation)
    }
}

fn add_compiled_artifacts(
    compiled: &CompiledRegistry,
    migration_plan: &MigrationPlan,
    files: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    insert_generated(
        files,
        "effective-model.json",
        compiled
            .artifacts()
            .get("compiled/effective-model.json")
            .ok_or(PackageError::Derivation)?
            .bytes
            .clone(),
    )?;
    insert_json_file(
        files,
        "inventories/physical-names.json",
        compiled.physical_names(),
    )?;
    insert_json_file(files, "inventories/routes.json", compiled.routes())?;
    insert_json_file(files, "inventories/access.json", compiled.access())?;
    insert_json_file(files, "inventories/queries.json", compiled.queries())?;
    if !compiled.actions().is_empty() {
        insert_json_file(files, "inventories/actions.json", compiled.actions())?;
    }
    insert_json_file(
        files,
        "inventories/events.json",
        compiled.event_deliveries(),
    )?;
    insert_generated(
        files,
        "metadata/registry.json",
        compiled
            .artifacts()
            .get(REGISTRY_METADATA_ARTIFACT_PATH)
            .ok_or(PackageError::Derivation)?
            .bytes
            .clone(),
    )?;
    insert_generated(
        files,
        "database/ddl.sql",
        compiled.ddl().script().into_bytes(),
    )?;
    insert_json_file(files, "database/migration-plan.json", migration_plan)?;
    insert_generated(
        files,
        "openapi/openapi.json",
        compiled
            .artifacts()
            .get("generated/openapi.json")
            .ok_or(PackageError::Derivation)?
            .bytes
            .clone(),
    )?;
    let registry_manifest = compiled
        .artifacts()
        .get("generated/manifest/registry-manifest.json");
    let dcat = compiled.artifacts().get("generated/manifest/dcat.jsonld");
    match (compiled.manifest_projection(), registry_manifest, dcat) {
        (Some(_), Some(registry_manifest), Some(dcat)) => {
            insert_generated(
                files,
                "manifest/registry-manifest.json",
                registry_manifest.bytes.clone(),
            )?;
            insert_generated(files, "manifest/dcat.jsonld", dcat.bytes.clone())?;
        }
        (None, None, None) => {}
        _ => return Err(PackageError::Derivation),
    }
    for (path, artifact) in compiled.artifacts().entries() {
        if path.starts_with("generated/review-context-schemas/") {
            insert_generated(files, path, artifact.bytes.clone())?;
            continue;
        }
        if let Some(schema_name) = path.strip_prefix("generated/action-schemas/") {
            insert_generated(
                files,
                &format!("action-schemas/{schema_name}"),
                artifact.bytes.clone(),
            )?;
            continue;
        }
        let Some(schema_name) = path.strip_prefix("generated/schemas/") else {
            continue;
        };
        insert_generated(
            files,
            &format!("schemas/{schema_name}"),
            artifact.bytes.clone(),
        )?;
    }
    Ok(())
}

fn expected_artifact_bytes(
    manifest: &PackageManifest,
    compiled: &CompiledRegistry,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let mut files = BTreeMap::new();
    add_compiled_artifacts(compiled, &manifest.migration_plan, &mut files)?;
    Ok(files)
}

fn insert_json_file(
    files: &mut BTreeMap<String, Vec<u8>>,
    path: &str,
    value: &impl Serialize,
) -> Result<()> {
    let bytes =
        canonicalize_json(&serde_json::to_value(value).map_err(|_| PackageError::CanonicalJson)?)
            .map_err(|_| PackageError::CanonicalJson)?;
    insert_generated(files, path, bytes)
}

fn insert_generated(
    files: &mut BTreeMap<String, Vec<u8>>,
    path: &str,
    bytes: Vec<u8>,
) -> Result<()> {
    validate_relative(path)?;
    if files.insert(path.to_owned(), bytes).is_some() {
        return Err(PackageError::Closure);
    }
    Ok(())
}

fn package_role_for_path(path: &str) -> Result<PackageFileRole> {
    if let Some(kind) = reviewed_artifact_kind(path) {
        return Ok(match kind {
            ReviewedArtifactKind::Descriptor => PackageFileRole::ReviewedMigrationDescriptor,
            ReviewedArtifactKind::StepSql => PackageFileRole::ReviewedMigrationStepSql,
            ReviewedArtifactKind::AssertionSql => PackageFileRole::ReviewedMigrationAssertionSql,
            ReviewedArtifactKind::RehearsalReceipt => PackageFileRole::MigrationRehearsalReceipt,
            ReviewedArtifactKind::Fixture => PackageFileRole::MigrationRehearsalFixture,
        });
    }
    Ok(match path {
        FIXTURE_JOURNEYS_PATH => PackageFileRole::FixtureJourneys,
        path if path.starts_with("source/project/") && path.ends_with(".json") => {
            PackageFileRole::SourceProjectEvidenceContract
        }
        path if path.starts_with("source/project/") && path.ends_with(".rhai") => {
            PackageFileRole::SourceProjectPlannerScript
        }
        path if path.starts_with("source/modules/")
            && path.ends_with(".sql")
            && !path.ends_with("/module.yaml") =>
        {
            PackageFileRole::SourceModuleAsset
        }
        path if path.starts_with("source/modules/")
            && path.ends_with(".rhai")
            && !path.ends_with("/module.yaml") =>
        {
            PackageFileRole::SourceModulePlannerScript
        }
        "effective-model.json" => PackageFileRole::GovernedModel,
        "inventories/physical-names.json" => PackageFileRole::PhysicalNameInventory,
        "inventories/routes.json" => PackageFileRole::RouteInventory,
        "inventories/access.json" => PackageFileRole::AccessInventory,
        "inventories/queries.json" => PackageFileRole::QueryInventory,
        "inventories/events.json" => PackageFileRole::EventInventory,
        "inventories/actions.json" => PackageFileRole::ActionInventory,
        "metadata/registry.json" => PackageFileRole::CallerSafeMetadata,
        "database/ddl.sql" => PackageFileRole::GeneratedDdl,
        "database/migration-plan.json" => PackageFileRole::MigrationPlan,
        "openapi/openapi.json" => PackageFileRole::GeneratedOpenapi,
        path if path.starts_with("schemas/") && path.ends_with(".schema.json") => {
            PackageFileRole::EntityJsonSchema
        }
        path if path.starts_with("action-schemas/") && path.ends_with(".schema.json") => {
            PackageFileRole::ActionJsonSchema
        }
        "generated/review-context-schemas/index.json" => PackageFileRole::ReviewContextSchemaIndex,
        path if path.starts_with("generated/review-context-schemas/")
            && path.ends_with(".schema.json") =>
        {
            PackageFileRole::ReviewContextJsonSchema
        }
        "manifest/registry-manifest.json" => PackageFileRole::LossyManifestProjection,
        "manifest/dcat.jsonld" => PackageFileRole::DcatCatalogProjection,
        _ => return Err(PackageError::Closure),
    })
}

fn reviewed_package_role(role: PackageFileRole) -> bool {
    matches!(
        role,
        PackageFileRole::ReviewedMigrationDescriptor
            | PackageFileRole::ReviewedMigrationStepSql
            | PackageFileRole::ReviewedMigrationAssertionSql
            | PackageFileRole::MigrationRehearsalReceipt
            | PackageFileRole::MigrationRehearsalFixture
    )
}

fn file_entry(path: &str, role: PackageFileRole, bytes: &[u8]) -> Result<PackageFile> {
    validate_relative(path)?;
    Ok(PackageFile {
        path: path.to_owned(),
        role,
        size: bytes.len() as u64,
        sha256: digest(bytes),
    })
}

fn ensure_unique_file_entries(entries: &[PackageFile]) -> Result<()> {
    let mut previous = None;
    let mut paths = BTreeSet::new();
    for entry in entries {
        if previous.is_some_and(|path: &str| path >= entry.path.as_str())
            || !paths.insert(entry.path.as_str())
        {
            return Err(PackageError::Closure);
        }
        previous = Some(entry.path.as_str());
    }
    Ok(())
}

fn validate_build_identity(request: &PackageBuildRequest) -> Result<()> {
    if request.compiler_source_revision.is_empty()
        || !valid_digest(&request.schema_fingerprint)
        || request
            .from_package_digest
            .as_deref()
            .is_some_and(|digest| !valid_digest(digest))
    {
        return Err(PackageError::Binding);
    }
    Ok(())
}

/// The closed grammar the envelope wrapper proof budgets: no byte serde_json
/// escapes, at most `compiler::MAX_BUILD_ID_BYTES` of them.
pub(crate) fn valid_build_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= crate::compiler::MAX_BUILD_ID_BYTES as usize
        && value
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_lowercase())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'_')
        })
}

fn validate_build_bindings(
    request: &PackageBuildRequest,
    project: &RegistryProject,
    compiled: &CompiledRegistry,
) -> Result<()> {
    let identity = project.package.as_ref().ok_or(PackageError::Derivation)?;
    if project.project.id.as_str() != compiled.registry_id()
        || identity.source_revision != request.compiler_source_revision
    {
        return Err(PackageError::Derivation);
    }
    let mut prior_id = None;
    for module in &request.modules {
        if prior_id.is_some_and(|id: &str| id >= module.id.as_str()) {
            return Err(PackageError::Derivation);
        }
        prior_id = Some(module.id.as_str());
    }
    Ok(())
}

fn write_new_file(
    path: &Path,
    bytes: &[u8],
    #[cfg_attr(not(unix), allow(unused_variables))] mode: u32,
) -> Result<()> {
    reject_symlink_components(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;

        options.mode(0o600);
    }
    let mut file = options.open(path).map_err(|_| PackageError::Closure)?;
    file.write_all(bytes).map_err(|_| PackageError::Read)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|_| PackageError::Permissions)?;
    }
    file.sync_all().map_err(|_| PackageError::Read)
}

#[cfg(unix)]
fn set_directory_permissions(path: &Path, mode: u32) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    fs::set_permissions(path, fs::Permissions::from_mode(mode))
        .map_err(|_| PackageError::Permissions)
}

#[cfg(not(unix))]
fn set_directory_permissions(_path: &Path, _mode: u32) -> Result<()> {
    Ok(())
}

fn remove_created_package_dir(path: &Path) -> Result<()> {
    reject_symlink_components(path)?;
    if path.is_dir() {
        fs::remove_dir_all(path).map_err(|_| PackageError::Read)?;
    }
    Ok(())
}

/// Load one package from the caller-selected local root. This function performs
/// no network resolution and must complete before a database mutation or
/// listener construction is attempted.
pub fn load_package(root: &Path, context: &PackageLoadContext) -> Result<VerifiedPackage> {
    let shared = verify_shared_package(root)?;
    load_package_with_verified_envelope(root, context, &shared)
}

/// Load the BReg package whose complete shared envelope was just verified.
/// The package carries no deployment binding: its identity is the digest of
/// its sum file, which the caller compares with the database's active
/// package.
pub fn load_package_with_verified_envelope(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
) -> Result<VerifiedPackage> {
    let package = load_verified_package_for_startup(root, context, shared)?;
    if package.posture == registry_platform_config::Posture::Production
        && package.placeholder_identity
    {
        return Err(PackageError::DeploymentIdentity);
    }
    Ok(package)
}

/// Verify the full closure under the real posture's file rules. Startup
/// reads the verified package's settings before making the posture decision.
pub(crate) fn load_verified_package_for_startup(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
) -> Result<VerifiedPackage> {
    let production = context.posture == registry_platform_config::Posture::Production;
    let (manifest, loaded) = load_verified_closure(root, shared, production)?;
    let (registry, reviewed_migration_plan, placeholder_identity) = rederive(&manifest, &loaded)
        .map_err(|error| {
            classify_strict_refusal(root, context, shared, &manifest, &loaded, error)
        })?;
    let governed_model = packaged_governed_model(&manifest, &loaded)?;

    Ok(VerifiedPackage {
        posture: context.posture,
        placeholder_identity,
        manifest,
        registry,
        governed_model,
        package_digest: shared.digest().to_owned(),
        reviewed_migration_plan,
    })
}

/// Verify the shared envelope of the package at `root` and return its
/// digest, the package identity every activation and startup check names.
pub fn verify_shared_package(root: &Path) -> Result<SharedVerifiedPackage> {
    registry_platform_config::package::verify_package(
        root,
        &shared_package_limits(),
        "bregctl package",
    )
    .map_err(shared_package_error)
}

fn shared_package_error(error: registry_platform_config::package::PackageError) -> PackageError {
    match error.kind() {
        // A symbolic-link, missing, or special package root or entry is a
        // path refusal, so operators get the path fix rather than a rebuild.
        registry_platform_config::package::PackageErrorKind::RootInvalid { .. }
        | registry_platform_config::package::PackageErrorKind::UnsafeEntry { .. } => {
            PackageError::UnsafePath
        }
        _ => PackageError::Envelope,
    }
}

fn bind_shared_file(shared: &SharedVerifiedPackage, relative: &str, bytes: &[u8]) -> Result<()> {
    if shared.file_digest(relative).as_deref() != Some(digest(bytes).as_str()) {
        return Err(PackageError::Envelope);
    }
    Ok(())
}

fn bind_shared_envelope_files(
    root: &Path,
    shared: &SharedVerifiedPackage,
    production: bool,
) -> Result<()> {
    let sums = read_bounded_regular(&root.join(SUM_FILE), MAX_MANIFEST_BYTES, production)?;
    if digest(&sums) != shared.digest() {
        return Err(PackageError::Envelope);
    }
    if shared.file_digest(REVISION_FILE).is_some() {
        let revision = read_bounded_regular(&root.join(REVISION_FILE), 257, production)?;
        bind_shared_file(shared, REVISION_FILE, &revision)?;
    }
    Ok(())
}

/// Read the hash-bound envelope without interpreting the compiler's model.
/// A retired apiVersion names its replacement. An unknown apiVersion or
/// another kind is an integrity failure because packages are generated.
fn read_verified_envelope(
    root: &Path,
    shared: &SharedVerifiedPackage,
    production: bool,
) -> Result<(Value, usize)> {
    validate_root(root)?;
    if production {
        ensure_safe_permissions(root)?;
    }
    bind_shared_envelope_files(root, shared, production)?;

    let bytes = read_bounded_regular(&root.join(MANIFEST_PATH), MAX_MANIFEST_BYTES, production)?;
    bind_shared_file(shared, MANIFEST_PATH, &bytes)?;
    let value: Value = parse_canonical(&bytes)?;
    match value.get("apiVersion").and_then(Value::as_str) {
        Some(PACKAGE_API_VERSION) => match value.get("kind").and_then(Value::as_str) {
            Some(PACKAGE_KIND) => Ok((value, bytes.len())),
            Some(_) => Err(PackageError::Integrity),
            None => Err(PackageError::CanonicalJson),
        },
        Some(RETIRED_PACKAGE_API_VERSION) => Err(PackageError::RetiredApiVersion),
        _ => Err(PackageError::Integrity),
    }
}

fn parse_package_manifest(value: Value) -> Result<PackageManifest> {
    let envelope: PackageEnvelope =
        serde_json::from_value(value).map_err(|_| PackageError::CanonicalJson)?;
    validate_intrinsic_bindings(&envelope.manifest)?;
    Ok(envelope.manifest)
}

/// Read the manifest and every listed file of a package whose shared envelope
/// was verified, binding each byte to the sum file and the manifest.
fn load_verified_closure(
    root: &Path,
    shared: &SharedVerifiedPackage,
    production: bool,
) -> Result<(PackageManifest, BTreeMap<String, Vec<u8>>)> {
    let (envelope, size) = read_verified_envelope(root, shared, production)?;
    let manifest = parse_package_manifest(envelope)?;
    let entries = manifest
        .files
        .iter()
        .map(|entry| (entry.path.as_str(), entry.size, entry.sha256.as_str()));
    let loaded = load_closure(root, entries, size, production, shared)?;
    Ok((manifest, loaded))
}

/// Rederive a closed package for integrity-only comparison. Safe permissions
/// are mandatory. The returned type carries no startup or activation
/// authority.
pub fn inspect_package_integrity(root: &Path) -> Result<IntegrityInspectedPackage> {
    let shared = verify_shared_package(root)?;
    inspect_package_integrity_with_verified_envelope(root, &shared)
}

/// Inspect a BReg package through the retained shared envelope verification
/// that selected it.
pub fn inspect_package_integrity_with_verified_envelope(
    root: &Path,
    shared: &SharedVerifiedPackage,
) -> Result<IntegrityInspectedPackage> {
    let (manifest, loaded) = load_verified_closure(root, shared, true)?;
    let (registry, _reviewed_migration_plan, _) =
        rederive(&manifest, &loaded).map_err(|error| {
            let context = PackageLoadContext {
                posture: registry_platform_config::Posture::Production,
            };
            classify_strict_refusal(root, &context, shared, &manifest, &loaded, error)
        })?;
    #[cfg(feature = "tooling")]
    let migration = migration_inspection_summary(&manifest, _reviewed_migration_plan.as_ref())?;

    Ok(IntegrityInspectedPackage {
        package_digest: shared.digest().to_owned(),
        schema_fingerprint: manifest.schema_fingerprint,
        registry,
        #[cfg(feature = "tooling")]
        migration,
    })
}

/// Name the supported path for a retained package that the strict read
/// refuses because it was sealed in an earlier supported format:
/// - a supported predecessor release sealed in the authored `display` format
///   keeps its database and upgrades through a converted successor;
/// - an unmarked v1 seal from v0.53.0 or v0.54.0 keeps its database and
///   upgrades through the supported v0.55.1 bridge.
///
/// The same verified envelope is read again, read-only, through the
/// predecessor reader, which checks the whole closure, its bindings and the
/// sealing release. Any other refusal, including mixed or unreadable sources
/// and historical formats that require a fresh baseline, is returned
/// unchanged.
fn classify_strict_refusal(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    error: PackageError,
) -> PackageError {
    if !matches!(
        error,
        PackageError::PreviousReleaseSources(_) | PackageError::GeneratedArtifactsMismatch
    ) {
        return error;
    }
    match load_predecessor_closure(root, context, shared) {
        Ok((predecessor, _))
            if predecessor.legacy_display
                && matches!(error, PackageError::PreviousReleaseSources(_)) =>
        {
            PackageError::PredecessorAuthoredDisplay
        }
        Err(PackageError::PredecessorReleaseUnmarked)
            if validate_predecessor_body(manifest.clone(), loaded, shared.digest()).is_ok() =>
        {
            PackageError::PredecessorReleaseUnmarked
        }
        _ => error,
    }
}

/// Verify a predecessor package for read-only successor planning.
///
/// The predecessor's filesystem closure is verified against its sum file and
/// manifest. The caller compares the returned package digest with the
/// database's active package, or names the predecessor directly with
/// `--baseline-package`. Historical generated artifacts are not rederived
/// with the current compiler; only the packaged governed model is parsed from
/// the verified closure to expose a baseline.
pub fn load_predecessor_package(
    root: &Path,
    context: &PackageLoadContext,
) -> Result<VerifiedPredecessorPackage> {
    let shared = verify_shared_package(root)?;
    load_predecessor_package_with_verified_envelope(root, context, &shared)
}

/// Load a predecessor from the same shared envelope verification used to
/// select it.
pub fn load_predecessor_package_with_verified_envelope(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
) -> Result<VerifiedPredecessorPackage> {
    load_predecessor_closure(root, context, shared).map(|(package, _)| package)
}

/// Verify a predecessor package exactly as [`load_predecessor_package`] does,
/// then prepare its schema for successor rehearsal. Earlier releases and
/// historical membership packages use their archived governed model. The rehearsal
/// compares the installed baseline fingerprint with the archived fingerprint
/// and requires the final catalog to match the candidate fingerprint.
#[cfg(feature = "tooling")]
pub fn load_predecessor_rehearsal_baseline(
    root: &Path,
    context: &PackageLoadContext,
) -> Result<(VerifiedPredecessorPackage, CompiledRegistry)> {
    let shared = verify_shared_package(root)?;
    load_predecessor_rehearsal_baseline_with_verified_envelope(root, context, &shared)
}

#[cfg(feature = "tooling")]
pub fn load_predecessor_rehearsal_baseline_with_verified_envelope(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
) -> Result<(VerifiedPredecessorPackage, CompiledRegistry)> {
    let (package, loaded) = load_predecessor_closure(root, context, shared)?;
    let registry =
        project_rehearsal_baseline(&package.manifest, &loaded, package.migration_baseline())
            .map_err(predecessor_model_refusal)?;
    Ok((package, registry))
}

fn load_predecessor_closure(
    root: &Path,
    context: &PackageLoadContext,
    shared: &SharedVerifiedPackage,
) -> Result<(VerifiedPredecessorPackage, BTreeMap<String, Vec<u8>>)> {
    let production = context.posture == registry_platform_config::Posture::Production;
    let (mut envelope, size) = read_verified_envelope(root, shared, production)?;
    let header = &envelope["manifest"];
    let seal = PredecessorSeal::deserialize(header).map_err(|_| PackageError::CanonicalJson)?;
    let compiler = predecessor_compiler(&seal.compiler)?;
    let entries = seal
        .files
        .iter()
        .map(|entry| (entry.path.as_str(), entry.size, entry.sha256.as_str()));
    let loaded = load_closure(root, entries, size, production, shared)?;
    match classify_predecessor_seal(&compiler, header, &loaded) {
        Ok(()) => {}
        // A package this release rebuilds to the same bytes is its own
        // package, whatever earlier release sealed it: the strict reader that
        // serving runs proves it, so no other release's format is read. A
        // package that does not reproduce keeps the window refusal.
        Err(
            window @ (PackageError::PredecessorReleaseUnsupported { .. }
            | PackageError::PredecessorReleaseUnmarked),
        ) => {
            if !(sealed_by_an_earlier_release(&compiler, env!("CARGO_PKG_VERSION"))
                && reproduces_with_this_release(&envelope, &loaded))
            {
                return Err(window);
            }
        }
        Err(error) => return Err(error),
    }

    // A successor's manifest holds the compiled model it migrated from.
    if let Some(prior) = envelope
        .pointer_mut("/manifest/migrationPlan/priorBaseline")
        .and_then(Value::as_object_mut)
    {
        rewrite_archived_predicates(prior, "entities", "actions");
    }
    let manifest = parse_package_manifest(envelope).map_err(predecessor_model_refusal)?;
    let package = validate_predecessor_body(manifest, &loaded, shared.digest())?;
    Ok((package, loaded))
}

fn validate_predecessor_body(
    manifest: PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    package_digest: &str,
) -> Result<VerifiedPredecessorPackage> {
    validate_engine_features(&manifest).map_err(predecessor_model_refusal)?;
    let sources = parse_package_sources(&manifest, loaded, PackageSourceMode::Predecessor)
        .map_err(predecessor_model_refusal)?;
    validate_captured_bindings(&manifest, &sources.project, &sources.modules)
        .map_err(predecessor_model_refusal)?;
    let mut governed =
        package_predecessor_governed_model(&manifest, loaded).map_err(predecessor_model_refusal)?;
    if governed.translated_conditions {
        let assets =
            captured_compiler_assets(&manifest, loaded).map_err(predecessor_model_refusal)?;
        restate_commit_evidence(&mut governed.actions, &sources, &assets);
    }
    validate_predecessor_registry_bindings(&manifest, &governed)
        .map_err(predecessor_model_refusal)?;
    let package_digest = package_digest.to_owned();
    // The closure read above held the packaged script to this digest. The
    // script itself is not compared with the current compiler's output here:
    // the plan does that, and refreshes compiler-owned DDL when they differ.
    let generated_ddl_sha256 = manifest
        .files
        .iter()
        .find(|entry| entry.role == PackageFileRole::GeneratedDdl)
        .map(|entry| entry.sha256.clone());
    let migration_baseline = governed.migration_baseline(
        &package_digest,
        manifest.engine_features.clone(),
        generated_ddl_sha256,
    );
    validate_migration_baseline(&migration_baseline).map_err(predecessor_model_refusal)?;
    if sources.has_historical_membership() {
        validate_predecessor_membership_inventory(&sources, &migration_baseline)
            .map_err(predecessor_model_refusal)?;
    }
    let history_schema_descriptor = governed
        .history_schema_descriptor(&package_digest)
        .map_err(predecessor_model_refusal)?;

    let governed_model = packaged_governed_model(&manifest, loaded)?;
    let access_inventory =
        packaged_manifest_value(&manifest, loaded, PackageFileRole::AccessInventory)?;

    Ok(VerifiedPredecessorPackage {
        manifest,
        package_digest,
        migration_baseline,
        governed_model,
        access_inventory,
        translated_proposal_ownership_revision: governed.translated_proposal_ownership_revision,
        history_schema_descriptor,
        legacy_display: sources.has_legacy_display(),
    })
}

/// The contract fingerprint of a commit Evidence rule covers the form its
/// condition was written in. State the fingerprint this release gives the
/// translated source, so that only a changed contract compares as changed. A
/// rule this release cannot compile keeps the sealed one and compares as changed.
fn restate_commit_evidence(
    inventory: &mut CompiledActionInventory,
    sources: &ParsedPackageSources,
    assets: &[ModuleAssetSource],
) {
    let modules = sources.modules.iter().flat_map(|module| &module.actions);
    for source in sources.project.actions.iter().chain(modules) {
        let Some(action) = inventory
            .actions
            .iter_mut()
            .find(|action| action.id == source.id)
        else {
            continue;
        };
        for rule in &source.commit_guards.evidence {
            let compiled = crate::action_evidence_contracts::compile_commit_evidence(
                &sources.project,
                assets,
                rule,
            );
            let sealed = action
                .commit_evidence
                .iter_mut()
                .find(|sealed| sealed.capability.id == rule.id);
            if let (Ok(compiled), Some(sealed)) = (compiled, sealed) {
                sealed.capability.contract_fingerprint = compiled.contract_fingerprint;
            }
        }
    }
}

fn predecessor_model_refusal(error: PackageError) -> PackageError {
    match error {
        PackageError::Derivation
        | PackageError::GeneratedArtifactsMismatch
        | PackageError::CanonicalJson => PackageError::PredecessorUnreadable,
        error => error,
    }
}

/// The part of the manifest needed to check the closure and identify the
/// writing release before decoding its file roles or engine features.
#[derive(Deserialize)]
struct PredecessorSeal {
    compiler: Value,
    files: Vec<SealedFile>,
}

/// The seal's compiler identity. A later release may add a compiler member
/// this release does not know, so a seal this release cannot parse still names
/// its release when that release is later, and the refusal is the forward-only
/// one. Any other unparsable identity stays a canonical JSON refusal.
fn predecessor_compiler(value: &Value) -> Result<CompilerIdentity> {
    CompilerIdentity::deserialize(value).map_err(|_| {
        match value
            .get("release")
            .and_then(Value::as_str)
            .and_then(parse_compiler_release)
        {
            Some([major, minor, patch])
                if predecessor_release_is_later_than_reader(major, minor, patch) =>
            {
                PackageError::PredecessorReleaseUnsupported {
                    major,
                    minor,
                    patch,
                }
            }
            _ => PackageError::CanonicalJson,
        }
    })
}

#[derive(Deserialize)]
struct SealedFile {
    path: String,
    size: u64,
    sha256: String,
}

fn classify_predecessor_seal(
    compiler: &CompilerIdentity,
    manifest: &Value,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    let release = validate_predecessor_compiler_release(compiler, env!("CARGO_PKG_VERSION"));
    // Older unmarked packages need the historical format diagnosis even
    // after the v0.55.1 bridge for unmarked v1 packages has closed.
    match release {
        Ok(()) | Err(PackageError::PredecessorReleaseUnmarked) => {}
        Err(error) => return Err(error),
    }
    let sources = CapturedSources::deserialize(&manifest["sources"])
        .map_err(|_| PackageError::CanonicalJson)?;
    let files = Vec::<PackageFile>::deserialize(&manifest["files"])
        .map_err(|_| PackageError::CanonicalJson)?;
    validate_source_inventory(&sources, &files).map_err(predecessor_model_refusal)?;
    let paths =
        std::iter::once(&sources.project).chain(sources.modules.iter().map(|module| &module.path));
    for path in paths {
        let bytes = loaded.get(path).ok_or(PackageError::Closure)?;
        // The source parser keeps its structural and integrity diagnostics
        // when there is no readable header to classify here.
        let Ok(Some(document)) = registry_platform_yaml::Reader::new(path).scan(bytes) else {
            continue;
        };
        let version = document
            .pointer("/apiVersion")
            .map(|node| node.to_json_value());
        if matches!(
            version.as_ref().and_then(Value::as_str),
            Some(ALPHA_PROJECT_API_VERSION | ALPHA_MODULE_API_VERSION)
        ) {
            if let Some(Ok(features)) = compiler
                .release
                .is_none()
                .then(|| BTreeSet::<PackageEngineFeature>::deserialize(&manifest["engineFeatures"]))
            {
                if features == legacy_engine_features() {
                    return Err(PackageError::PredecessorBeforeRecordTimers);
                }
                if features.contains(&PackageEngineFeature::RecordTimerStore)
                    && has_list_form_sources(&document)
                {
                    return Err(PackageError::PreviousReleaseSources(
                        concat!(
                            "the package uses the list-form source format from BReg v0.45.x or v0.46.x. ",
                            "Use the BReg release line that sealed it to inspect the original package and retain its database for reconciliation. ",
                            "BReg v0.47.0 introduced a fresh baseline"
                        )
                        .into(),
                    ));
                }
            }
            return Err(PackageError::PredecessorAlphaFormat);
        }
    }
    release
}

fn has_list_form_sources(document: &registry_platform_yaml::Node) -> bool {
    // These top-level collections changed from lists to id-keyed maps in v0.47.0.
    [
        "/accessProfiles",
        "/actions",
        "/datasets",
        "/evidenceProviders",
        "/extendRecordTypes",
        "/functions",
        "/modules",
        "/recordTypes",
        "/reviewAuthorities",
        "/statisticalDatasets",
        "/vocabularies",
    ]
    .iter()
    .any(|pointer| {
        document.pointer(pointer).is_some_and(|node| {
            matches!(node.value, registry_platform_yaml::NodeValue::Sequence(_))
        })
    })
}

fn validate_predecessor_compiler_release(
    compiler: &CompilerIdentity,
    reader_release: &str,
) -> Result<()> {
    let reader = parse_compiler_release(reader_release).ok_or(PackageError::Binding)?;
    let Some(producer_release) = compiler.release.as_deref() else {
        // v0.53.0 and v0.54.0 sealed v1 sources without a compiler release.
        // v0.55.x (specifically the supported v0.55.1 bridge) activates a
        // marked successor before upgrading to v0.56.0.
        return if matches!(reader, [0, 55, _]) {
            Ok(())
        } else {
            Err(PackageError::PredecessorReleaseUnmarked)
        };
    };
    let producer = parse_compiler_release(producer_release).ok_or(PackageError::Binding)?;
    let [major, minor, patch] = producer;
    let [reader_major, reader_minor, reader_patch] = reader;
    // The previous minor line is eligible for a .0 release. A patch
    // release reads the immediately preceding patch of its own line.
    let immediate_predecessor = major == reader_major
        && if reader_patch == 0 {
            minor.checked_add(1) == Some(reader_minor)
        } else {
            minor == reader_minor && patch.checked_add(1) == Some(reader_patch)
        };
    // The v0.55 bridge also accepts v0.55.0 as a predecessor for later
    // v0.55 patches, such as moving from v0.55.0 to v0.55.1.
    let v055_initial_predecessor =
        producer == [0, 55, 0] && reader_major == 0 && reader_minor == 55 && reader_patch >= 2;
    if producer == reader || immediate_predecessor || v055_initial_predecessor {
        Ok(())
    } else {
        Err(PackageError::PredecessorReleaseUnsupported {
            major,
            minor,
            patch,
        })
    }
}

/// Whether `compiler` names a release before `reader_release`. A seal with
/// no recorded release was written by v0.53 or v0.54.
fn sealed_by_an_earlier_release(compiler: &CompilerIdentity, reader_release: &str) -> bool {
    let Some(reader) = parse_compiler_release(reader_release) else {
        return false;
    };
    match compiler.release.as_deref() {
        None => true,
        Some(release) => parse_compiler_release(release).is_some_and(|producer| producer < reader),
    }
}

/// Whether this release's strict reader, the one serving runs at every
/// start, rebuilds the sealed sources to every generated byte of the
/// package. Any refusal means it does not; the caller then keeps the
/// release-window refusal it already holds.
fn reproduces_with_this_release(envelope: &Value, loaded: &BTreeMap<String, Vec<u8>>) -> bool {
    parse_package_manifest(envelope.clone())
        .is_ok_and(|manifest| rederive(&manifest, loaded).is_ok())
}

fn parse_compiler_release(release: &str) -> Option<[u64; 3]> {
    let mut parts = release.split('.');
    let mut version = [0; 3];
    for number in &mut version {
        let part = parts.next()?;
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        *number = part.parse().ok()?;
    }
    parts.next().is_none().then_some(version)
}

#[cfg(feature = "tooling")]
fn migration_inspection_summary(
    manifest: &PackageManifest,
    reviewed_plan: Option<&ValidatedReviewedMigrationPlan>,
) -> Result<MigrationInspectionSummary> {
    let plan = &manifest.migration_plan;
    let plan_kind = if !plan.reviewed_descriptors.is_empty() {
        MigrationInspectionPlanKind::Reviewed
    } else if plan.from_package_digest.is_some() {
        MigrationInspectionPlanKind::CompatibleAdditive
    } else {
        MigrationInspectionPlanKind::Initial
    };
    let mut change_counts = MigrationInspectionChangeCounts::default();
    for change in &plan.changes {
        change_counts.record(change.class);
    }
    let reviewed_migrations = match plan_kind {
        MigrationInspectionPlanKind::Reviewed => {
            let reviewed_plan = reviewed_plan.ok_or(PackageError::MigrationPlan)?;
            if reviewed_plan.migrations().len() != plan.reviewed_descriptors.len() {
                return Err(PackageError::MigrationPlan);
            }
            reviewed_plan
                .migrations()
                .iter()
                .map(reviewed_migration_inspection_summary)
                .collect()
        }
        MigrationInspectionPlanKind::Initial | MigrationInspectionPlanKind::CompatibleAdditive => {
            if reviewed_plan.is_some() {
                return Err(PackageError::MigrationPlan);
            }
            Vec::new()
        }
    };
    Ok(MigrationInspectionSummary {
        plan_kind,
        has_predecessor: plan.from_package_digest.is_some(),
        has_prior_baseline: plan.prior_baseline.is_some(),
        change_count: plan.changes.len(),
        change_counts,
        generated_statement_count: plan.statements.len(),
        reviewed_migrations,
    })
}

#[cfg(feature = "tooling")]
fn reviewed_migration_inspection_summary(
    migration: &crate::migration_plan::ValidatedReviewedMigration,
) -> ReviewedMigrationInspectionSummary {
    let mut transactional_step_count = 0;
    let mut chunked_step_count = 0;
    let mut minimum_chunk_size = None;
    let mut maximum_chunk_size = 0;
    let mut maximum_total_rows = 0;
    for step in &migration.steps {
        match &step.descriptor {
            ReviewedMigrationStepDescriptor::TransactionalSql { .. } => {
                transactional_step_count += 1;
            }
            ReviewedMigrationStepDescriptor::ChunkedBackfill {
                chunk_size,
                max_total_rows,
                ..
            }
            | ReviewedMigrationStepDescriptor::FieldEncryptionBackfill {
                chunk_size,
                max_total_rows,
                ..
            } => {
                chunked_step_count += 1;
                minimum_chunk_size = Some(
                    minimum_chunk_size.map_or(*chunk_size, |minimum: u32| minimum.min(*chunk_size)),
                );
                maximum_chunk_size = maximum_chunk_size.max(*chunk_size);
                maximum_total_rows = maximum_total_rows.max(*max_total_rows);
            }
        }
    }
    ReviewedMigrationInspectionSummary {
        change_class: migration.descriptor.change_class,
        recovery: migration.descriptor.recovery,
        lock_timeout_ms: migration.descriptor.lock_timeout_ms,
        statement_timeout_ms: migration.descriptor.statement_timeout_ms,
        transactional_step_count,
        chunked_step_count,
        pre_assertion_count: migration.pre_assertions.len(),
        post_assertion_count: migration.post_assertions.len(),
        backup_required: migration.descriptor.change_class
            == CompiledRegistryChangeClass::DestructiveOrIrreversible,
        chunked_step_bounds: minimum_chunk_size.map(|minimum_chunk_size| {
            ReviewedChunkedStepBounds {
                minimum_chunk_size,
                maximum_chunk_size,
                maximum_total_rows,
            }
        }),
    }
}

fn validate_root(root: &Path) -> Result<()> {
    if root.as_os_str().is_empty() {
        return Err(PackageError::UnsafePath);
    }
    reject_symlink_components(root)?;
    let metadata = fs::symlink_metadata(root).map_err(|_| PackageError::Read)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(PackageError::UnsafePath);
    }
    Ok(())
}

fn validate_intrinsic_bindings(manifest: &PackageManifest) -> Result<()> {
    if manifest.package_id.is_empty()
        || manifest.compiler.id != COMPILER_ID
        || manifest.compiler.source_revision.is_empty()
        || manifest.compiler.profile != PackageCompileProfile::Production
        || manifest
            .compiler
            .release
            .as_deref()
            .is_some_and(|release| parse_compiler_release(release).is_none())
        || !valid_digest(&manifest.schema_fingerprint)
        || manifest
            .migration_plan
            .from_package_digest
            .as_deref()
            .is_some_and(|digest| !valid_digest(digest))
    {
        return Err(PackageError::Binding);
    }
    Ok(())
}

struct PredecessorGovernedModel {
    registry_id: String,
    version: String,
    model_revision: String,
    translated_proposal_ownership_revision: Option<String>,
    entities: BTreeMap<String, CompiledEntity>,
    statistical_datasets: BTreeMap<String, CompiledStatisticalDataset>,
    external_views: crate::external_views::CompiledExternalViews,
    physical_names: PhysicalNameInventory,
    routes: CompiledRouteInventory,
    access: CompiledAccessInventory,
    queries: CompiledQueryInventory,
    actions: CompiledActionInventory,
    recipients: CompiledRecipients,
    translated_conditions: bool,
    /// Whether a timer's revisions leave out the pattern of an Action input.
    unsealed_timer_patterns: bool,
}

impl PredecessorGovernedModel {
    fn migration_baseline(
        &self,
        package_digest: &str,
        engine_features: BTreeSet<PackageEngineFeature>,
        generated_ddl_sha256: Option<String>,
    ) -> CompiledRegistryMigrationBaseline {
        CompiledRegistryMigrationBaseline {
            package_digest: package_digest.to_owned(),
            engine_features,
            registry_id: self.registry_id.clone(),
            registry_version: self.version.clone(),
            registry_revision: self.model_revision.clone(),
            entities: self.entities.clone(),
            statistical_datasets: self.statistical_datasets.clone(),
            external_views: self.external_views.clone(),
            physical_names: self.physical_names.clone(),
            routes: self.routes.clone(),
            access: self.access.clone(),
            queries: self.queries.clone(),
            actions: self.actions.clone(),
            recipients: self.recipients.clone(),
            generated_ddl_sha256,
            outdated_revisions: self.translated_conditions || self.unsealed_timer_patterns,
        }
    }

    fn history_schema_descriptor(&self, package_digest: &str) -> Result<HistorySchemaDescriptor> {
        let descriptor = HistorySchemaDescriptor {
            encoding_version: HISTORY_SCHEMA_ENCODING_VERSION.to_owned(),
            registry_id: self.registry_id.clone(),
            package_revision: package_digest.to_owned(),
            lifecycle: HistoryLifecycleDescriptor {
                source: HistoryLifecycleSource::RevisionJournalRecordLifecycle,
                active_value: "active".to_owned(),
                tombstoned_value: "tombstoned".to_owned(),
            },
            entities: self
                .entities
                .values()
                .map(|entity| (entity.id.clone(), HistoryEntityDescriptor::from(entity)))
                .collect(),
        };
        serialize_descriptor(&descriptor).map_err(|_| PackageError::Derivation)?;
        Ok(descriptor)
    }
}

/// Rewrite the conditions an earlier release wrote in an archived compiled
/// model, whose Record type and Action members are named by the document.
fn rewrite_archived_predicates(
    model: &mut serde_json::Map<String, Value>,
    record_types: &str,
    actions: &str,
) {
    let mut members = [record_types, "statisticalDatasets", actions]
        .map(|member| model.remove(member).map(|value| (member, value)));
    let [record_types, statistical_datasets, actions] = &mut members;
    crate::sealed_predicates::rewrite_compiled_model(
        record_types.as_mut().map(|(_, value)| value),
        statistical_datasets.as_mut().map(|(_, value)| value),
        actions.as_mut().map(|(_, value)| value),
    );
    for (member, value) in members.into_iter().flatten() {
        model.insert(member.to_owned(), value);
    }
    if let Some(inventory) = model.get_mut("eventDeliveryInventory") {
        crate::sealed_predicates::rewrite_compiled_deliveries(inventory);
    }
}

/// The governed model document a verified closure holds.
fn packaged_governed_model(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<Value> {
    let entry = unique_manifest_file(manifest, PackageFileRole::GovernedModel)?;
    let bytes = loaded.get(&entry.path).ok_or(PackageError::Closure)?;
    parse_canonical::<Value>(bytes).map_err(|_| PackageError::Derivation)
}

fn package_predecessor_governed_model(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<PredecessorGovernedModel> {
    let entry = unique_manifest_file(manifest, PackageFileRole::GovernedModel)?;
    let bytes = loaded.get(&entry.path).ok_or(PackageError::Closure)?;
    let archived = parse_canonical::<Value>(bytes).map_err(|_| PackageError::Derivation)?;
    let mut value = archived.clone();
    if let Some(members) = value.as_object_mut() {
        rewrite_archived_predicates(members, "recordTypes", "actionInventory");
    }
    let translated_conditions = value != archived;

    let registry_id = required_str(&value, "registryId")?.to_owned();
    let version = required_str(&value, "version")?.to_owned();
    let entities = value.get("recordTypes").ok_or(PackageError::Derivation)?;
    let entities = deserialize_archived_entities(entities)
        .map_err(|error| generated_member_refusal(&error))?;
    let statistical_datasets: BTreeMap<String, CompiledStatisticalDataset> = value
        .get("statisticalDatasets")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| PackageError::Derivation)?
        .unwrap_or_default();
    let external_views = value
        .get("externalViews")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| PackageError::Derivation)?
        .unwrap_or_default();
    let effective_physical_names: PhysicalNameInventory = serde_json::from_value(
        value
            .get("physicalNames")
            .cloned()
            .ok_or(PackageError::Derivation)?,
    )
    .map_err(|_| PackageError::Derivation)?;
    let effective_queries: CompiledQueryInventory = serde_json::from_value(
        value
            .get("queryInventory")
            .cloned()
            .ok_or(PackageError::Derivation)?,
    )
    .map_err(|error| generated_member_refusal(&error))?;
    let effective_actions: CompiledActionInventory = value
        .get("actionInventory")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| PackageError::Derivation)?
        .unwrap_or_default();
    let recipients: CompiledRecipients = value
        .get("recipients")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| PackageError::Derivation)?
        .unwrap_or_default();

    let physical_names: PhysicalNameInventory =
        packaged_manifest_json(manifest, loaded, PackageFileRole::PhysicalNameInventory)?;
    let routes: CompiledRouteInventory =
        packaged_manifest_json(manifest, loaded, PackageFileRole::RouteInventory)?;
    let access: CompiledAccessInventory =
        packaged_manifest_json(manifest, loaded, PackageFileRole::AccessInventory)?;
    let queries: CompiledQueryInventory =
        packaged_manifest_json(manifest, loaded, PackageFileRole::QueryInventory)?;
    let mut action_entries = manifest
        .files
        .iter()
        .filter(|entry| entry.role == PackageFileRole::ActionInventory);
    let actions = match action_entries.next() {
        Some(entry) => {
            if action_entries.next().is_some() {
                return Err(PackageError::Derivation);
            }
            let bytes = loaded.get(&entry.path).ok_or(PackageError::Closure)?;
            let mut inventory =
                parse_canonical::<Value>(bytes).map_err(|_| PackageError::Derivation)?;
            let fields = crate::sealed_predicates::CompiledFields::of_record_types(
                value.get("recordTypes").unwrap_or(&Value::Null),
            );
            crate::sealed_predicates::rewrite_compiled_actions(&mut inventory, &fields);
            serde_json::from_value(inventory).map_err(|_| PackageError::Derivation)?
        }
        None => CompiledActionInventory::default(),
    };

    if effective_physical_names != physical_names
        || effective_queries != queries
        || effective_actions != actions
    {
        return Err(PackageError::Derivation);
    }
    validate_predecessor_temporal_value_kinds(&entities, &queries)?;

    // An Action revision covers the pattern of an input from v0.61.0, and the
    // revisions of a timer cover the revision of its Action.
    let unsealed_timer_patterns = sealed_by_an_earlier_release(&manifest.compiler, "0.61.0")
        && entities
            .values()
            .flat_map(|entity| entity.timers.values())
            .filter_map(|timer| {
                actions
                    .actions
                    .iter()
                    .find(|action| action.id == timer.invoke)
            })
            .any(|action| action.inputs.iter().any(|input| input.pattern.is_some()));

    Ok(PredecessorGovernedModel {
        registry_id,
        version,
        model_revision: entry.sha256.clone(),
        translated_proposal_ownership_revision: translate_historical_proposal_ownership(archived)?,
        entities,
        statistical_datasets,
        external_views,
        physical_names,
        routes,
        access,
        queries,
        actions,
        recipients,
        translated_conditions,
        unsealed_timer_patterns,
    })
}

/// Compare the whole governed model across the v0.51 Proposal grant spelling
/// change. The archived bytes and their manifest digest still bind the baseline.
fn translate_historical_proposal_ownership(mut model: Value) -> Result<Option<String>> {
    let Some(actions) = model
        .pointer_mut("/actionInventory/actions")
        .and_then(Value::as_array_mut)
    else {
        return Ok(None);
    };
    let mut translated = false;
    for action in actions {
        let Some(permissions) = action
            .pointer_mut("/execution/proposal/permissions")
            .and_then(Value::as_array_mut)
        else {
            continue;
        };
        for permission in permissions {
            let Some(grant) = permission.as_object_mut() else {
                continue;
            };
            let Some(ownership) = grant.remove("ownership") else {
                continue;
            };
            if grant.contains_key("party") {
                return Ok(None);
            }
            // The compiled grant reader also accepts current party names via
            // the alias. Only the two values actually written by v0.51 qualify.
            let Some(party) = current_party_from_legacy_ownership(&ownership) else {
                return Ok(None);
            };
            if !party.is_null() {
                grant.insert("party".to_owned(), party);
            }
            translated = true;
        }
    }
    if !translated {
        return Ok(None);
    }
    let canonical = canonicalize_json(&model).map_err(|_| PackageError::CanonicalJson)?;
    Ok(Some(digest(&canonical)))
}

fn packaged_manifest_json<T: for<'de> Deserialize<'de>>(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    role: PackageFileRole,
) -> Result<T> {
    let value = packaged_manifest_value(manifest, loaded, role)?;
    serde_json::from_value(value).map_err(|error| generated_member_refusal(&error))
}

/// The refusal for a generated file this release cannot deserialize. A
/// package that still names a Record type `entityId` gets its own refusal.
fn generated_member_refusal(error: &serde_json::Error) -> PackageError {
    if error.to_string().contains("`entityId`") {
        PackageError::EntityIdMember
    } else {
        PackageError::Derivation
    }
}

fn packaged_manifest_value(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    role: PackageFileRole,
) -> Result<Value> {
    let entry = unique_manifest_file(manifest, role)?;
    let bytes = loaded.get(&entry.path).ok_or(PackageError::Closure)?;
    parse_canonical(bytes).map_err(|_| PackageError::Derivation)
}

fn required_str<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(PackageError::Derivation)
}

fn validate_predecessor_temporal_value_kinds(
    entities: &BTreeMap<String, CompiledEntity>,
    queries: &CompiledQueryInventory,
) -> Result<()> {
    for operation in &queries.operations {
        let Some(temporal) = &operation.temporal else {
            continue;
        };
        let entity = entities
            .get(&operation.entity_id)
            .ok_or(PackageError::Derivation)?;
        let expected =
            temporal_value_kind_for_fields(entity, &temporal.start_field, &temporal.end_field)?;
        if temporal.value_kind != expected {
            return Err(PackageError::Derivation);
        }
    }
    Ok(())
}

fn temporal_value_kind_for_fields(
    entity: &CompiledEntity,
    start_field: &str,
    end_field: &str,
) -> Result<CompiledQueryTemporalValueKind> {
    let start = entity
        .fields
        .get(start_field)
        .ok_or(PackageError::Derivation)?;
    let end = entity
        .fields
        .get(end_field)
        .ok_or(PackageError::Derivation)?;
    match (&start.field_type, &end.field_type) {
        (FieldTypeSource::Date, FieldTypeSource::Date) => Ok(CompiledQueryTemporalValueKind::Date),
        (FieldTypeSource::Timestamp, FieldTypeSource::Timestamp) => {
            Ok(CompiledQueryTemporalValueKind::Timestamp)
        }
        _ => Err(PackageError::Derivation),
    }
}

fn unique_manifest_file(manifest: &PackageManifest, role: PackageFileRole) -> Result<&PackageFile> {
    let mut matches = manifest.files.iter().filter(|entry| entry.role == role);
    let entry = matches.next().ok_or(PackageError::Derivation)?;
    if matches.next().is_some() {
        return Err(PackageError::Derivation);
    }
    Ok(entry)
}

fn validate_predecessor_registry_bindings(
    manifest: &PackageManifest,
    governed: &PredecessorGovernedModel,
) -> Result<()> {
    if governed.registry_id != manifest.package_id {
        return Err(PackageError::Derivation);
    }
    Ok(())
}

fn load_closure<'a>(
    root: &Path,
    entries: impl ExactSizeIterator<Item = (&'a str, u64, &'a str)>,
    manifest_size: usize,
    production: bool,
    shared: &SharedVerifiedPackage,
) -> Result<BTreeMap<String, Vec<u8>>> {
    if entries.len() == 0 || entries.len() > MAX_PACKAGE_FILES {
        return Err(PackageError::Integrity);
    }
    let mut listed = BTreeSet::new();
    let mut loaded = BTreeMap::new();
    let mut total = u64::try_from(manifest_size).map_err(|_| PackageError::Bounds)?;
    let mut previous = None;
    for (name, size, sha256) in entries {
        validate_relative(name)?;
        if previous.is_some_and(|path: &str| path >= name)
            || !listed.insert(name)
            || size > MAX_FILE_BYTES
            || !valid_digest(sha256)
        {
            return Err(PackageError::Closure);
        }
        previous = Some(name);
        let relative = Path::new(name);
        reject_relative_symlinks(root, relative)?;
        let path = root.join(relative);
        let bytes = read_bounded_regular(&path, MAX_FILE_BYTES, production)?;
        bind_shared_file(shared, name, &bytes)?;
        if bytes.len() as u64 != size || digest(&bytes) != sha256 {
            return Err(PackageError::Integrity);
        }
        total = total.checked_add(size).ok_or(PackageError::Bounds)?;
        if total > MAX_PACKAGE_BYTES {
            return Err(PackageError::Bounds);
        }
        loaded.insert(name.to_owned(), bytes);
    }
    let actual = enumerate_files(root, production)?;
    let mut expected = listed
        .into_iter()
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    expected.insert(MANIFEST_PATH.to_owned());
    let shared_files = shared.files().map(str::to_owned).collect::<BTreeSet<_>>();
    if shared_files.contains(REVISION_FILE) {
        expected.insert(REVISION_FILE.to_owned());
    }
    if shared_files != expected {
        return Err(PackageError::Envelope);
    }
    expected.insert(SUM_FILE.to_owned());
    if actual != expected {
        return Err(PackageError::Closure);
    }
    Ok(loaded)
}

/// The refusal for stored sources that do not parse. A package closure holds
/// sources an earlier release may have written, so the refusal carries the
/// reader's diagnostics for the operator to act on. No release seals a file
/// that mixes Action Plan, membership or statistical dataset spellings or
/// doubles an Action Plan, Proposal grant, membership or statistical unit key.
fn source_refusal(failure: &CompileFailure) -> PackageError {
    const SHOWN: usize = 3;
    let diagnostics = failure.diagnostics();
    if diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "breg.action-plan.mixed-spelling"
            || diagnostic.code == "breg.membership.mixed-spelling"
            || diagnostic.code == "breg.statistical-dataset.mixed-spelling"
            || (diagnostic.code == "yaml.duplicate-key"
                && (diagnostic.path.ends_with(".functions")
                    || diagnostic.path.ends_with(".function")
                    || diagnostic.path.ends_with(".ownership")
                    || diagnostic.path.ends_with(".membershipBoundaries")
                    || matches!(
                        diagnostic
                            .path
                            .strip_prefix("project.statisticalDatasets.")
                            .and_then(|path| path.split_once('.')),
                        Some((_, "unit"))
                    )))
    }) {
        return PackageError::Integrity;
    }
    let mut detail = diagnostics
        .iter()
        .take(SHOWN)
        .map(|diagnostic| format!("{}: {}", diagnostic.path, diagnostic.message))
        .collect::<Vec<_>>()
        .join(". ");
    if diagnostics.len() > SHOWN {
        detail.push_str(&format!(" ({} more)", diagnostics.len() - SHOWN));
    }
    PackageError::PreviousReleaseSources(detail)
}

#[derive(Clone, Copy)]
enum PackageSourceMode {
    Strict,
    Predecessor,
}

impl PackageSourceMode {
    fn accept<T>(self, parsed: std::result::Result<(T, bool), CompileFailure>) -> Result<T> {
        let (source, translated) = parsed.map_err(|failure| source_refusal(&failure))?;
        if translated && matches!(self, Self::Strict) {
            return Err(PackageError::GeneratedArtifactsMismatch);
        }
        Ok(source)
    }

    fn project(self, bytes: &[u8]) -> Result<(RegistryProject, PredecessorMemberships)> {
        match self {
            Self::Strict => Ok((
                self.accept(parse_sealed_project_yaml(bytes))?,
                PredecessorMemberships::default(),
            )),
            Self::Predecessor => {
                parse_predecessor_project_yaml(bytes).map_err(|failure| source_refusal(&failure))
            }
        }
    }

    fn module(self, bytes: &[u8]) -> Result<(RegistryModule, PredecessorMemberships)> {
        match self {
            Self::Strict => Ok((
                self.accept(parse_sealed_module_yaml(bytes))?,
                PredecessorMemberships::default(),
            )),
            Self::Predecessor => {
                parse_predecessor_module_yaml(bytes).map_err(|failure| source_refusal(&failure))
            }
        }
    }
}

struct ParsedPackageSources {
    project: RegistryProject,
    modules: Vec<RegistryModule>,
    project_memberships: PredecessorMemberships,
    module_memberships: Vec<PredecessorMemberships>,
}

/// Parse verified source bytes. Both modes can read the previous project and
/// module envelopes. Only predecessor planning and rehearsal can use translated
/// historical Action Plan, Proposal grant or membership keys.
fn parse_package_sources(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    mode: PackageSourceMode,
) -> Result<ParsedPackageSources> {
    let project_bytes = loaded
        .get(&manifest.sources.project)
        .ok_or(PackageError::Derivation)?;
    let (mut project, project_memberships) = mode.project(project_bytes)?;
    let (modules, module_memberships) = manifest
        .sources
        .modules
        .iter()
        .map(|source| {
            loaded
                .get(&source.path)
                .ok_or(PackageError::Derivation)
                .and_then(|bytes| mode.module(bytes))
        })
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip::<_, _, Vec<_>, Vec<_>>();
    crate::sealed_predicates::resolve_population_fields(
        &mut project,
        &modules,
        &project_memberships.legacy_populations,
    );
    let sources = ParsedPackageSources {
        project,
        modules,
        project_memberships,
        module_memberships,
    };
    if sources.has_historical_membership()
        && sources
            .memberships()
            .any(|source| source.current_site.is_some())
    {
        return Err(PackageError::Integrity);
    }
    Ok(sources)
}

impl ParsedPackageSources {
    fn memberships(&self) -> impl Iterator<Item = &PredecessorMemberships> {
        std::iter::once(&self.project_memberships).chain(&self.module_memberships)
    }

    fn has_historical_membership(&self) -> bool {
        self.memberships()
            .any(|source| !source.historical.is_empty())
    }

    fn has_legacy_display(&self) -> bool {
        self.memberships().any(|source| source.legacy_display)
    }
}

#[cfg(feature = "tooling")]
fn project_rehearsal_baseline(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    baseline: &CompiledRegistryMigrationBaseline,
) -> Result<CompiledRegistry> {
    let (sources, assets) =
        capture_compiler_inputs(manifest, loaded, PackageSourceMode::Predecessor)?;
    let release = manifest.compiler.release.as_deref();
    let same_release = release == Some(env!("CARGO_PKG_VERSION"));
    let archived_display = sources.has_legacy_display()
        || !same_release
            && release
                .and_then(parse_compiler_release)
                .is_none_or(|version| version < [0, 56, 0]);
    if same_release && !sources.has_historical_membership() && !archived_display {
        return crate::compiler::compile_verified_predecessor_for_rehearsal(
            &sources.project,
            &sources.modules,
            &assets,
        )
        .map_err(|_| PackageError::Derivation);
    }

    validate_predecessor_module_locks(&sources, &assets, release)?;
    let mut model = packaged_manifest_value(manifest, loaded, PackageFileRole::GovernedModel)?;
    if let Some(members) = model.as_object_mut() {
        rewrite_archived_predicates(members, "recordTypes", "actionInventory");
    }
    for collection in ["datasets", "reviewAuthorities"] {
        if let Some(items) = model.get_mut(collection).and_then(Value::as_array_mut) {
            for item in items {
                use crate::contract::presentation::{promote_archived_display, LegacyDisplay};
                promote_archived_display(item, LegacyDisplay::Title)
                    .map_err(|_| PackageError::Derivation)?;
            }
        }
    }
    project_archived_registry(model, &sources.project, baseline)
}

fn validate_predecessor_membership_inventory(
    sources: &ParsedPackageSources,
    baseline: &CompiledRegistryMigrationBaseline,
) -> Result<()> {
    if sources.project.project.version != baseline.registry_version
        || baseline
            .entities
            .values()
            .any(|entity| entity.membership.is_some())
        || baseline.actions.actions.iter().any(|action| {
            let target_membership = action
                .permissions
                .iter()
                .flat_map(|grant| &grant.targets)
                .any(|target| !target.membership_boundaries.is_empty());
            let proposal_targets = match &action.execution {
                crate::model::CompiledActionExecution::Proposal { proposal } => {
                    proposal.permissions.as_slice()
                }
                crate::model::CompiledActionExecution::Immediate => &[],
            };
            target_membership
                || proposal_targets
                    .iter()
                    .flat_map(|grant| &grant.targets)
                    .any(|target| !target.membership_boundaries.is_empty())
        })
    {
        return Err(PackageError::Derivation);
    }

    // Historical read paths never inherited the direct target's membership.
    // Unused declarations on other Records cannot disclose a protected row.
    let granted_read_path_targets = baseline
        .entities
        .values()
        .flat_map(|entity| {
            entity
                .access_profiles
                .values()
                .flat_map(|profile| &profile.read_paths)
                .filter_map(|grant| entity.read_paths.get(&grant.path))
        })
        .flat_map(|path| [path.through.as_str(), path.to.as_str()])
        .collect::<BTreeSet<_>>();

    let project = serde_json::to_value(&sources.project).map_err(|_| PackageError::Derivation)?;
    let mut seen = BTreeSet::new();
    let mut compare_grants = |source: &Value, memberships: &PredecessorMemberships| {
        for (site, boundaries) in &memberships.historical {
            if boundaries.is_empty() {
                continue;
            }
            let grant = source
                .pointer(
                    site.strip_suffix("/membershipBoundaries")
                        .ok_or(PackageError::Derivation)?,
                )
                .ok_or(PackageError::Derivation)?;
            let parts = site.split('/').collect::<Vec<_>>();
            let (id, profile_id) = match parts.as_slice() {
                ["", "accessProfiles", profile, "permissions", "records", _, _] => {
                    (required_str(grant, "recordType")?, *profile)
                }
                ["", "recordTypes" | "extendRecordTypes", id, "accessProfiles", profile, _] => {
                    (*id, *profile)
                }
                _ => return Err(PackageError::Derivation),
            };
            let entity = baseline.entities.get(id).ok_or(PackageError::Derivation)?;
            let profile = entity
                .access_profiles
                .get(profile_id)
                .ok_or(PackageError::Derivation)?;
            let physical = entity
                .membership_boundaries
                .get(profile_id)
                .ok_or(PackageError::Derivation)?;
            let rows = grant
                .get("rowBoundaries")
                .and_then(Value::as_array)
                .ok_or(PackageError::Derivation)?;
            let claim_count = rows
                .len()
                .checked_sub(boundaries.len())
                .ok_or(PackageError::Derivation)?;
            let claims = &rows[..claim_count];
            let archived_claims = serde_json::to_value(&profile.row_boundaries)
                .map_err(|_| PackageError::Derivation)?;
            let archived_operations =
                serde_json::to_value(&profile.operations).map_err(|_| PackageError::Derivation)?;
            let expected_memberships = boundaries
                .iter()
                .cloned()
                .map(MembershipBoundarySource::Expanded);
            if entity.id != id
                || profile.id != profile_id
                || granted_read_path_targets.contains(id)
                || !seen.insert((id.to_owned(), profile_id.to_owned()))
                || !profile.writable_fields.is_empty()
                || profile.spatial_queries.is_some()
                || grant.get("operations") != Some(&archived_operations)
                || archived_claims.as_array().map(Vec::as_slice) != Some(claims)
                || !profile
                    .membership_boundaries
                    .iter()
                    .cloned()
                    .eq(expected_memberships)
                || physical.len() != boundaries.len()
            {
                return Err(PackageError::Derivation);
            }
            for (logical, physical) in boundaries.iter().zip(physical) {
                verify_predecessor_membership_columns(
                    baseline, entity, profile, logical, physical,
                )?;
            }
        }
        Ok(())
    };
    compare_grants(&project, &sources.project_memberships)?;
    for (module, memberships) in sources.modules.iter().zip(&sources.module_memberships) {
        let module = serde_json::to_value(module).map_err(|_| PackageError::Derivation)?;
        compare_grants(&module, memberships)?;
    }
    let logical_count = baseline
        .entities
        .values()
        .flat_map(|entity| entity.access_profiles.values())
        .filter(|profile| !profile.membership_boundaries.is_empty())
        .count();
    let physical_count: usize = baseline
        .entities
        .values()
        .map(|entity| entity.membership_boundaries.len())
        .sum();
    // Each matched grant already has equal, ordered logical and physical
    // tuples. Both inventories must contain exactly those matched grants.
    if seen.len() != logical_count || seen.len() != physical_count {
        return Err(PackageError::Derivation);
    }
    Ok(())
}

fn verify_predecessor_membership_columns(
    baseline: &CompiledRegistryMigrationBaseline,
    protected: &CompiledEntity,
    profile: &crate::contract::AccessProfileSource,
    logical: &crate::contract::ExpandedMembershipBoundarySource,
    physical: &crate::model::CompiledMembershipBoundary,
) -> Result<()> {
    let source = baseline
        .entities
        .get(&logical.membership_entity)
        .ok_or(PackageError::Derivation)?;
    let names = baseline
        .physical_names
        .entities
        .get(&source.id)
        .ok_or(PackageError::Derivation)?;
    let field = |id: &str| {
        source
            .fields
            .get(id)
            .filter(|field| field.id == id)
            .ok_or(PackageError::Derivation)
    };
    let root = protected
        .fields
        .get(&logical.field)
        .ok_or(PackageError::Derivation)?;
    let protected_names = baseline
        .physical_names
        .entities
        .get(&protected.id)
        .ok_or(PackageError::Derivation)?;
    let key = field(&logical.membership_key_field)?;
    let principal = field(&logical.principal_field)?;
    let active = field(&logical.active_field)?;
    if physical.field != logical.field
        || root.id != logical.field
        || protected_names.fields.get(&root.id) != Some(&root.physical_name)
        || source.id != logical.membership_entity
        || physical.membership_entity != source.id
        || physical.membership_table != names.table
        || physical.membership_table != source.physical_table
        || !source.membership_boundaries.is_empty()
        || source.id == protected.id
        || baseline.entities.values().any(|entity| {
            entity
                .read_paths
                .values()
                .any(|path| path.through == source.id || path.to == source.id)
        })
        || !matches!((&root.field_type, &key.field_type),
            (FieldTypeSource::Reference { target: root, .. }, FieldTypeSource::Reference { target: key, .. }) if root == key)
        || !matches!(
            principal.field_type,
            FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
        )
        || principal.encryption.is_some()
        || active.field_type != FieldTypeSource::Boolean
    {
        return Err(PackageError::Derivation);
    }
    if let Some(requirements) = &source.access_requirements {
        let mut errors = Vec::new();
        crate::access::check_profile_authority(
            requirements,
            &profile.required_scopes,
            &profile.required_purposes,
            "baselinePackage",
            &mut errors,
        );
        if !requirements.row_boundaries.is_empty() || !errors.is_empty() {
            return Err(PackageError::Derivation);
        }
    }
    for (field, column) in [
        (key, &physical.membership_key_column),
        (principal, &physical.principal_column),
        (active, &physical.active_column),
    ] {
        if &field.physical_name != column || names.fields.get(&field.id) != Some(column) {
            return Err(PackageError::Derivation);
        }
    }
    for (logical_field, physical_column) in [
        (&logical.valid_from_field, &physical.valid_from_column),
        (&logical.valid_until_field, &physical.valid_until_column),
    ] {
        match (logical_field, physical_column) {
            (None, None) => {}
            (Some(id), Some(column)) => {
                let validity_field = field(id)?;
                if validity_field.field_type != FieldTypeSource::Timestamp
                    || validity_field.encryption.is_some()
                    || &validity_field.physical_name != column
                    || names.fields.get(&validity_field.id) != Some(column)
                {
                    return Err(PackageError::Derivation);
                }
            }
            _ => return Err(PackageError::Derivation),
        }
    }
    Ok(())
}

/// Rebuild the rehearsal view over the same retained inventories that
/// successor planning uses. As in the migration baseline schema projection,
/// generate DDL from the historical entities, names, Actions and mandate grants.
#[cfg(feature = "tooling")]
fn project_archived_registry(
    mut model: Value,
    project: &RegistryProject,
    baseline: &CompiledRegistryMigrationBaseline,
) -> Result<CompiledRegistry> {
    fn member<T: for<'de> Deserialize<'de>>(model: &mut Value, key: &str) -> Result<T> {
        let value = model.get_mut(key).map_or(Value::Null, Value::take);
        serde_json::from_value(value).map_err(|error| generated_member_refusal(&error))
    }

    let module_closure: Vec<crate::model::CompiledModuleIdentity> =
        member(&mut model, "moduleClosure")?;
    let archived_locks = module_closure
        .iter()
        .map(|module| (module.id.as_str(), (&module.version, &module.digest)))
        .collect::<BTreeMap<_, _>>();
    if module_closure.len() != project.modules.len()
        || archived_locks.len() != module_closure.len()
        || project.modules.iter().any(|lock| {
            archived_locks.get(lock.id.as_str()) != Some(&(&lock.version, &lock.digest))
        })
    {
        return Err(PackageError::Derivation);
    }
    let ddl = baseline.generated_ddl();
    Ok(CompiledRegistry::new(
        baseline.registry_id.clone(),
        baseline.registry_version.clone(),
        member(&mut model, "defaultLanguage")?,
        member::<Option<_>>(&mut model, "display")?.unwrap_or_default(),
        member(&mut model, "timezone")?,
        member::<Option<_>>(&mut model, "reviewAuthorities")?.unwrap_or_default(),
        member(&mut model, "datasets")?,
        member(&mut model, "accessProfiles")?,
        project.package.clone(),
        member(&mut model, "manifestProjection")?,
        member(&mut model, "moduleOrder")?,
        module_closure,
        baseline.entities.clone(),
        baseline.statistical_datasets.clone(),
        baseline.external_views.clone(),
        baseline.physical_names.clone(),
        baseline.actions.clone(),
        baseline.routes.clone(),
        baseline.access.clone(),
        member(&mut model, "metadataInventory")?,
        baseline.queries.clone(),
        member(&mut model, "eventDeliveryInventory")?,
        baseline.recipients.clone(),
        ddl,
        // Rehearsal installs the projected schema without publishing artifacts.
        serde_json::from_value(Value::Object(Default::default()))
            .map_err(|_| PackageError::Derivation)?,
        Vec::new(),
        baseline.registry_revision.clone(),
    ))
}

/// Reconstruct the historical normalized module value for its exact lock.
/// The legacy grant appended its membership entries after any claim entries.
#[cfg(feature = "tooling")]
fn predecessor_module_digest(
    module: &RegistryModule,
    memberships: &PredecessorMemberships,
    assets: &[ModuleAssetSource],
    release: Option<&str>,
) -> Result<String> {
    let mut value = serde_json::to_value(module).map_err(|_| PackageError::Derivation)?;
    // v0.58 hashed the three-field declaration. Undo only the deserializer's
    // default in the digest projection, leaving the sealed source and model intact.
    if matches!(release.and_then(parse_compiler_release), Some([0, 58, _])) {
        for site in &memberships.unprofiled_declarations {
            let profiles = value
                .pointer_mut(site)
                .and_then(Value::as_object_mut)
                .and_then(|declaration| declaration.remove("profiles"));
            if !matches!(profiles, Some(Value::Array(items)) if items.is_empty()) {
                return Err(PackageError::Derivation);
            }
        }
    }
    // Releases before v0.61 hashed the condition forms the source holds.
    if release
        .and_then(parse_compiler_release)
        .is_none_or(|version| version < [0, 61, 0])
    {
        crate::sealed_predicates::restore_sealed_conditions(
            &mut value,
            &memberships.sealed_conditions,
        )
        .ok_or(PackageError::Derivation)?;
    }
    for (site, boundaries) in &memberships.historical {
        if boundaries.is_empty() {
            continue;
        }
        let (path, _) = site.rsplit_once('/').ok_or(PackageError::Derivation)?;
        let grant = value
            .pointer_mut(path)
            .and_then(Value::as_object_mut)
            .ok_or(PackageError::Derivation)?;
        let rows = grant
            .get_mut("rowBoundaries")
            .ok_or(PackageError::Derivation)?;
        let entries = rows.as_array_mut().ok_or(PackageError::Derivation)?;
        let claim_count = entries
            .len()
            .checked_sub(boundaries.len())
            .ok_or(PackageError::Derivation)?;
        entries.truncate(claim_count);
        if entries.is_empty() {
            *rows = Value::String("unrestricted".to_owned());
        }
        grant.insert(
            "membershipBoundaries".to_owned(),
            serde_json::to_value(boundaries).map_err(|_| PackageError::Derivation)?,
        );
    }
    Ok(module_source_digest(&module.id, value, assets))
}

#[cfg(feature = "tooling")]
fn validate_predecessor_module_locks(
    sources: &ParsedPackageSources,
    assets: &[ModuleAssetSource],
    release: Option<&str>,
) -> Result<()> {
    for (module, memberships) in sources.modules.iter().zip(&sources.module_memberships) {
        let lock = sources
            .project
            .modules
            .iter()
            .find(|lock| lock.id == module.id)
            .ok_or(PackageError::Derivation)?;
        let original_digest = predecessor_module_digest(module, memberships, assets, release)?;
        if lock.version != module.version || lock.digest.as_ref() != Some(&original_digest) {
            return Err(PackageError::Derivation);
        }
    }
    Ok(())
}

fn capture_compiler_inputs(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    mode: PackageSourceMode,
) -> Result<(ParsedPackageSources, Vec<ModuleAssetSource>)> {
    validate_source_inventory(&manifest.sources, &manifest.files)?;
    let fixture_journeys = loaded
        .get(&manifest.sources.fixture_journeys)
        .ok_or(PackageError::Derivation)?;
    if fixture_journeys.is_empty() || fixture_journeys.len() as u64 > MAX_PACKAGE_SOURCE_FILE_BYTES
    {
        return Err(PackageError::Derivation);
    }
    let sources = parse_package_sources(manifest, loaded, mode)?;
    let module_assets = captured_compiler_assets(manifest, loaded)?;
    let project_assets = module_assets
        .iter()
        .filter(|asset| asset.module.is_none())
        .map(|asset| PackageSourceFile {
            path: asset.path.clone(),
            bytes: asset.bytes.clone(),
        })
        .collect::<Vec<_>>();
    let module_sources = manifest
        .sources
        .modules
        .iter()
        .map(|source| PackageModuleSource {
            id: source.id.clone(),
            path: source.path.clone(),
            bytes: Vec::new(),
            assets: module_assets
                .iter()
                .filter(|asset| asset.module.as_deref() == Some(source.id.as_str()))
                .map(|asset| PackageSourceFile {
                    path: asset.path.clone(),
                    bytes: asset.bytes.clone(),
                })
                .collect(),
        })
        .collect::<Vec<_>>();
    validate_declared_package_assets(
        &sources.project,
        &sources.modules,
        &project_assets,
        &module_sources,
    )?;
    validate_captured_bindings(manifest, &sources.project, &sources.modules)?;
    Ok((sources, module_assets))
}

/// Compile the sources of one verified package closure. The caller
/// decides whether generated artifacts must also match byte for byte.
fn compile_package_sources(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    mode: PackageSourceMode,
) -> Result<(CompiledRegistry, bool)> {
    let (sources, assets) = capture_compiler_inputs(manifest, loaded, mode)?;
    if sources.has_historical_membership() {
        return Err(PackageError::Derivation);
    }
    let compiled =
        crate::compiler::compile_sealed_package(&sources.project, &sources.modules, &assets)
            .map_err(|_| PackageError::Derivation)?;
    if compiled.registry_id() != manifest.package_id {
        return Err(PackageError::Derivation);
    }
    Ok((
        compiled,
        crate::compiler::has_placeholder_identity(&sources.project),
    ))
}

fn rederive(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<(
    CompiledRegistry,
    Option<ValidatedReviewedMigrationPlan>,
    bool,
)> {
    validate_engine_features(manifest)?;
    let (compiled, placeholder_identity) =
        compile_package_sources(manifest, loaded, PackageSourceMode::Strict)?;
    let expected_artifacts = expected_artifact_bytes(manifest, &compiled)?;
    let packaged_artifacts = manifest
        .files
        .iter()
        .filter(|entry| {
            !matches!(
                entry.role,
                PackageFileRole::SourceProject
                    | PackageFileRole::SourceProjectPlannerScript
                    | PackageFileRole::SourceProjectEvidenceContract
                    | PackageFileRole::SourceModule
                    | PackageFileRole::SourceModuleAsset
                    | PackageFileRole::SourceModulePlannerScript
                    | PackageFileRole::FixtureJourneys
            ) && !reviewed_package_role(entry.role)
        })
        .map(|entry| entry.path.as_str())
        .collect::<BTreeSet<_>>();
    if expected_artifacts
        .keys()
        .map(String::as_str)
        .collect::<BTreeSet<_>>()
        != packaged_artifacts
    {
        return Err(PackageError::GeneratedArtifactsMismatch);
    }
    for (path, bytes) in expected_artifacts {
        if loaded.get(&path).map(Vec::as_slice) != Some(bytes.as_slice()) {
            return Err(PackageError::GeneratedArtifactsMismatch);
        }
    }
    validate_migration_plan(manifest, &compiled)?;
    let reviewed_migration_plan = rederive_reviewed_migration_plan(manifest, loaded, &compiled)?;
    if let Some(reviewed) = &reviewed_migration_plan {
        validate_migration_plan_bounds(&manifest.migration_plan, reviewed.statement_count())?;
    }
    Ok((compiled, reviewed_migration_plan, placeholder_identity))
}

fn captured_compiler_assets(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<Vec<ModuleAssetSource>> {
    let mut assets = Vec::new();
    for package_path in &manifest.sources.project_assets {
        let asset_path = project_asset_source_path(package_path)?;
        let bytes = loaded
            .get(package_path)
            .ok_or(PackageError::Derivation)?
            .clone();
        validate_project_asset(asset_path, &bytes)?;
        assets.push(ModuleAssetSource {
            module: None,
            path: asset_path.to_owned(),
            bytes,
        });
    }
    for module in &manifest.sources.modules {
        for asset_path in &module.assets {
            let package_path = package_module_asset_path(&module.id, asset_path)?;
            let bytes = loaded
                .get(&package_path)
                .ok_or(PackageError::Derivation)?
                .clone();
            validate_module_asset(asset_path, &bytes)?;
            assets.push(ModuleAssetSource {
                module: Some(module.id.clone()),
                path: asset_path.clone(),
                bytes,
            });
        }
    }
    Ok(assets)
}

fn reviewed_artifact_files(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
) -> Result<BTreeMap<String, Vec<u8>>> {
    manifest
        .files
        .iter()
        .filter(|entry| reviewed_package_role(entry.role))
        .map(|entry| {
            loaded
                .get(&entry.path)
                .cloned()
                .map(|bytes| (entry.path.clone(), bytes))
                .ok_or(PackageError::Closure)
        })
        .collect()
}

#[cfg(feature = "tooling")]
fn rederive_reviewed_migration_plan(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    compiled: &CompiledRegistry,
) -> Result<Option<ValidatedReviewedMigrationPlan>> {
    let files = reviewed_artifact_files(manifest, loaded)?;
    if manifest.migration_plan.reviewed_descriptors.is_empty() {
        return if files.is_empty() {
            Ok(None)
        } else {
            Err(PackageError::MigrationPlan)
        };
    }
    let baseline = manifest
        .migration_plan
        .prior_baseline
        .as_ref()
        .ok_or(PackageError::MigrationPlan)?;
    let prior_package_digest = manifest
        .migration_plan
        .from_package_digest
        .as_deref()
        .ok_or(PackageError::MigrationPlan)?;
    let prior_schema_fingerprint = manifest
        .migration_plan
        .prior_schema_fingerprint
        .as_deref()
        .ok_or(PackageError::MigrationPlan)?;
    validate_reviewed_migration_plan(
        &manifest.migration_plan.reviewed_descriptors,
        &files,
        &ReviewedPlanBindings {
            prior_package_digest,
            prior_schema_fingerprint,
            final_schema_fingerprint: &manifest.schema_fingerprint,
            changes: &manifest.migration_plan.changes,
            prior_entities: &baseline.entities,
            candidate_entities: compiled.entities(),
            prior_physical_names: &baseline.physical_names,
            candidate_physical_names: compiled.physical_names(),
        },
    )
    .map(Some)
    .map_err(|_| PackageError::MigrationPlan)
}

#[cfg(not(feature = "tooling"))]
fn rederive_reviewed_migration_plan(
    manifest: &PackageManifest,
    loaded: &BTreeMap<String, Vec<u8>>,
    _compiled: &CompiledRegistry,
) -> Result<Option<ValidatedReviewedMigrationPlan>> {
    let files = reviewed_artifact_files(manifest, loaded)?;
    if manifest.migration_plan.reviewed_descriptors.is_empty() && files.is_empty() {
        Ok(None)
    } else if manifest.migration_plan.reviewed_descriptors.is_empty() != files.is_empty() {
        Err(PackageError::MigrationPlan)
    } else {
        // The runtime graph intentionally carries no PostgreSQL parser. The
        // tooling path that constructs and applies reviewed packages performs
        // the AST and evidence validation and exposes the resolved packet.
        Ok(None)
    }
}

fn validate_source_inventory(sources: &CapturedSources, files: &[PackageFile]) -> Result<()> {
    validate_relative(&sources.project)?;
    let project_entries = files
        .iter()
        .filter(|entry| entry.role == PackageFileRole::SourceProject)
        .collect::<Vec<_>>();
    if project_entries.len() != 1 || project_entries[0].path != sources.project {
        return Err(PackageError::Derivation);
    }
    let mut project_asset_paths = BTreeSet::new();
    let mut prior_project_asset = None;
    for asset in &sources.project_assets {
        project_asset_source_path(asset)?;
        if prior_project_asset.is_some_and(|prior: &str| prior >= asset.as_str())
            || !project_asset_paths.insert(asset.clone())
        {
            return Err(PackageError::Derivation);
        }
        prior_project_asset = Some(asset.as_str());
    }
    let file_project_asset_paths = files
        .iter()
        .filter(|entry| {
            matches!(
                entry.role,
                PackageFileRole::SourceProjectPlannerScript
                    | PackageFileRole::SourceProjectEvidenceContract
            )
        })
        .map(|entry| entry.path.clone())
        .collect::<BTreeSet<_>>();
    if project_asset_paths != file_project_asset_paths {
        return Err(PackageError::Derivation);
    }
    if sources.fixture_journeys != FIXTURE_JOURNEYS_PATH {
        return Err(PackageError::Derivation);
    }
    let fixture_journey_entries = files
        .iter()
        .filter(|entry| entry.role == PackageFileRole::FixtureJourneys)
        .collect::<Vec<_>>();
    if fixture_journey_entries.len() != 1
        || fixture_journey_entries[0].path != sources.fixture_journeys
    {
        return Err(PackageError::Derivation);
    }
    let mut prior_id = None;
    let mut module_paths = BTreeSet::new();
    let mut asset_paths = BTreeSet::new();
    for module in &sources.modules {
        validate_relative(&module.path)?;
        if module.id.is_empty()
            || prior_id.is_some_and(|id: &str| id >= module.id.as_str())
            || !module_paths.insert(module.path.as_str())
        {
            return Err(PackageError::Derivation);
        }
        let mut prior_asset = None;
        for asset in &module.assets {
            let package_path = package_module_asset_path(&module.id, asset)?;
            if prior_asset.is_some_and(|prior: &str| prior >= asset.as_str())
                || !asset_paths.insert(package_path)
            {
                return Err(PackageError::Derivation);
            }
            prior_asset = Some(asset.as_str());
        }
        prior_id = Some(module.id.as_str());
    }
    let declared_paths = sources
        .modules
        .iter()
        .map(|module| module.path.as_str())
        .collect::<BTreeSet<_>>();
    let file_paths = files
        .iter()
        .filter(|entry| entry.role == PackageFileRole::SourceModule)
        .map(|entry| entry.path.as_str())
        .collect::<BTreeSet<_>>();
    if declared_paths != file_paths {
        return Err(PackageError::Derivation);
    }
    let file_asset_paths = files
        .iter()
        .filter(|entry| {
            matches!(
                entry.role,
                PackageFileRole::SourceModuleAsset | PackageFileRole::SourceModulePlannerScript
            )
        })
        .map(|entry| entry.path.clone())
        .collect::<BTreeSet<_>>();
    if asset_paths != file_asset_paths {
        return Err(PackageError::Derivation);
    }
    for module in &sources.modules {
        for asset in &module.assets {
            let package_path = package_module_asset_path(&module.id, asset)?;
            let expected_role = package_module_asset_role(asset)?;
            if files
                .iter()
                .filter(|entry| entry.path == package_path && entry.role == expected_role)
                .count()
                != 1
            {
                return Err(PackageError::Derivation);
            }
        }
    }
    for entry in files {
        if matches!(
            entry.role,
            PackageFileRole::SourceProject
                | PackageFileRole::SourceProjectPlannerScript
                | PackageFileRole::SourceProjectEvidenceContract
                | PackageFileRole::SourceModule
                | PackageFileRole::SourceModuleAsset
                | PackageFileRole::SourceModulePlannerScript
                | PackageFileRole::FixtureJourneys
        ) {
            continue;
        }
        if package_role_for_path(&entry.path)? != entry.role {
            return Err(PackageError::Derivation);
        }
    }
    Ok(())
}

fn validate_captured_bindings(
    manifest: &PackageManifest,
    project: &RegistryProject,
    modules: &[RegistryModule],
) -> Result<()> {
    let identity = project.package.as_ref().ok_or(PackageError::Derivation)?;
    if project.project.id.as_str() != manifest.package_id
        || identity.source_revision != manifest.compiler.source_revision
    {
        return Err(PackageError::Derivation);
    }
    let source_ids = manifest
        .sources
        .modules
        .iter()
        .map(|module| module.id.as_str())
        .collect::<Vec<_>>();
    let module_ids = modules
        .iter()
        .map(|module| module.id.as_str())
        .collect::<Vec<_>>();
    let lock_ids = project
        .modules
        .iter()
        .map(|module| module.id.as_str())
        .collect::<BTreeSet<_>>();
    if source_ids != module_ids || source_ids.into_iter().collect::<BTreeSet<_>>() != lock_ids {
        return Err(PackageError::Derivation);
    }
    Ok(())
}

fn validate_migration_plan(manifest: &PackageManifest, compiled: &CompiledRegistry) -> Result<()> {
    validate_migration_plan_bounds(&manifest.migration_plan, 0)?;
    let mut prior_descriptor = None;
    for descriptor in &manifest.migration_plan.reviewed_descriptors {
        validate_relative(descriptor)?;
        if prior_descriptor.is_some_and(|prior: &str| prior >= descriptor.as_str()) {
            return Err(PackageError::MigrationPlan);
        }
        prior_descriptor = Some(descriptor.as_str());
    }
    if let Some(baseline) = &manifest.migration_plan.prior_baseline {
        validate_migration_baseline(baseline)?;
    }
    let expected = expected_migration_plan(manifest, compiled)?;
    if manifest.migration_plan != expected {
        return Err(PackageError::MigrationPlan);
    }
    Ok(())
}

fn validate_migration_plan_bounds(
    plan: &MigrationPlan,
    reviewed_statement_count: usize,
) -> Result<()> {
    if plan.statements.len() > MAX_MIGRATION_STATEMENTS {
        return Err(PackageError::Bounds);
    }
    if plan.changes.len() > MAX_MIGRATION_STATEMENTS {
        return Err(PackageError::Bounds);
    }
    if plan.reviewed_descriptors.len() > MAX_MIGRATION_STATEMENTS {
        return Err(PackageError::Bounds);
    }
    if plan
        .statements
        .len()
        .checked_add(reviewed_statement_count)
        .is_none_or(|count| count > MAX_MIGRATION_STATEMENTS)
    {
        return Err(PackageError::Bounds);
    }
    Ok(())
}

fn expected_migration_plan(
    manifest: &PackageManifest,
    compiled: &CompiledRegistry,
) -> Result<MigrationPlan> {
    match manifest.migration_plan.from_package_digest.as_deref() {
        None => {
            if manifest.migration_plan.prior_baseline.is_some()
                || !manifest.migration_plan.changes.is_empty()
                || !manifest.migration_plan.reviewed_descriptors.is_empty()
                || manifest.migration_plan.prior_schema_fingerprint.is_some()
            {
                return Err(PackageError::MigrationPlan);
            }
            Ok(initial_migration_plan(compiled))
        }
        Some(from_package_digest) => {
            let baseline = manifest
                .migration_plan
                .prior_baseline
                .as_ref()
                .ok_or(PackageError::MigrationPlan)?;
            if baseline.package_digest != from_package_digest {
                return Err(PackageError::MigrationPlan);
            }
            let change_set =
                compiled_registry_change_set_from_baseline(baseline, compiled, from_package_digest);
            if manifest.migration_plan.reviewed_descriptors.is_empty() {
                if manifest.migration_plan.prior_schema_fingerprint.is_some() {
                    return Err(PackageError::MigrationPlan);
                }
                change_set_to_applicable_migration_plan(&change_set)
            } else {
                let prior_schema_fingerprint = manifest
                    .migration_plan
                    .prior_schema_fingerprint
                    .clone()
                    .filter(|fingerprint| valid_digest(fingerprint))
                    .ok_or(PackageError::MigrationPlan)?;
                reviewed_successor_migration_plan(
                    baseline,
                    compiled,
                    &change_set,
                    manifest.migration_plan.reviewed_descriptors.clone(),
                    prior_schema_fingerprint,
                )
            }
        }
    }
}

fn validate_migration_baseline(baseline: &CompiledRegistryMigrationBaseline) -> Result<()> {
    if (baseline.engine_features != current_engine_features()
        && baseline.engine_features != legacy_engine_features())
        || baseline
            .generated_ddl_sha256
            .as_deref()
            .is_some_and(|stated| !valid_digest(stated))
    {
        return Err(PackageError::MigrationPlan);
    }
    let bytes = canonicalize_json(
        &serde_json::to_value(baseline).map_err(|_| PackageError::MigrationPlan)?,
    )
    .map_err(|_| PackageError::MigrationPlan)?;
    if bytes.len() > MAX_MIGRATION_BASELINE_BYTES {
        return Err(PackageError::Bounds);
    }
    Ok(())
}

fn parse_canonical<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Result<T> {
    let value = parse_json_strict(bytes).map_err(|_| PackageError::CanonicalJson)?;
    let canonical = canonicalize_json(&value).map_err(|_| PackageError::CanonicalJson)?;
    if canonical != bytes {
        return Err(PackageError::CanonicalJson);
    }
    serde_json::from_value(value).map_err(|_| PackageError::CanonicalJson)
}

fn validate_relative(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_PATH_BYTES
        || value.contains('\\')
        || value.ends_with('/')
    {
        return Err(PackageError::UnsafePath);
    }
    let path = Path::new(value);
    let components = path.components().collect::<Vec<_>>();
    let canonical = components
        .iter()
        .filter_map(|component| match component {
            Component::Normal(component) => component.to_str(),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if path.is_absolute()
        || components.len() > MAX_PATH_COMPONENTS
        || components
            .iter()
            .any(|component| !matches!(component, Component::Normal(_)))
        || path.to_str() != Some(value)
        || canonical != value
    {
        return Err(PackageError::UnsafePath);
    }
    Ok(())
}

fn reject_relative_symlinks(root: &Path, relative: &Path) -> Result<()> {
    let mut checked = root.to_path_buf();
    for component in relative.components() {
        let Component::Normal(component) = component else {
            return Err(PackageError::UnsafePath);
        };
        checked.push(component);
        let metadata = fs::symlink_metadata(&checked).map_err(|_| PackageError::Read)?;
        if metadata.file_type().is_symlink() {
            return Err(PackageError::UnsafePath);
        }
    }
    Ok(())
}

fn reject_symlink_components(path: &Path) -> Result<()> {
    let mut checked = PathBuf::new();
    for component in path.components() {
        checked.push(component.as_os_str());
        if matches!(component, Component::RootDir | Component::Prefix(_)) {
            continue;
        }
        match fs::symlink_metadata(&checked) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                return Err(PackageError::UnsafePath);
            }
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => break,
            Err(_) => return Err(PackageError::Read),
        }
    }
    Ok(())
}

fn enumerate_files(root: &Path, production: bool) -> Result<BTreeSet<String>> {
    let mut result = BTreeSet::new();
    let mut pending = vec![(root.to_path_buf(), String::new())];
    let mut entry_count = 0_usize;
    while let Some((directory, prefix)) = pending.pop() {
        for entry in fs::read_dir(directory).map_err(|_| PackageError::Read)? {
            let entry = entry.map_err(|_| PackageError::Read)?;
            entry_count = entry_count.checked_add(1).ok_or(PackageError::Bounds)?;
            if entry_count > MAX_PACKAGE_FILES * 2 {
                return Err(PackageError::Bounds);
            }
            let name = entry
                .file_name()
                .into_string()
                .map_err(|_| PackageError::UnsafePath)?;
            let relative = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            validate_relative(&relative)?;
            let file_type = entry.file_type().map_err(|_| PackageError::Read)?;
            if production {
                ensure_safe_permissions(&entry.path())?;
            }
            if file_type.is_symlink() {
                return Err(PackageError::UnsafePath);
            }
            if file_type.is_dir() {
                pending.push((entry.path(), relative));
            } else if file_type.is_file() {
                result.insert(relative);
            } else {
                return Err(PackageError::Closure);
            }
            if result.len() > MAX_PACKAGE_FILES + 1 {
                return Err(PackageError::Bounds);
            }
        }
    }
    Ok(result)
}

fn read_bounded_regular(path: &Path, bound: u64, production: bool) -> Result<Vec<u8>> {
    let before = fs::symlink_metadata(path).map_err(|_| PackageError::Read)?;
    if before.file_type().is_symlink() || !before.is_file() {
        return Err(PackageError::Closure);
    }
    if before.len() > bound {
        return Err(PackageError::Bounds);
    }
    if production {
        ensure_safe_permissions(path)?;
    }
    let file = fs::File::open(path).map_err(|_| PackageError::Read)?;
    let opened = file.metadata().map_err(|_| PackageError::Read)?;
    let after = fs::symlink_metadata(path).map_err(|_| PackageError::Read)?;
    if after.file_type().is_symlink() || !same_file(&before, &opened) || !same_file(&opened, &after)
    {
        return Err(PackageError::UnsafePath);
    }
    let capacity = usize::try_from(opened.len()).map_err(|_| PackageError::Bounds)?;
    let mut bytes = Vec::with_capacity(capacity);
    file.take(bound.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|_| PackageError::Read)?;
    if bytes.len() as u64 > bound {
        return Err(PackageError::Bounds);
    }
    if bytes.len() as u64 != opened.len() {
        return Err(PackageError::Integrity);
    }
    Ok(bytes)
}

#[cfg(unix)]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;

    left.dev() == right.dev() && left.ino() == right.ino()
}

#[cfg(not(unix))]
fn same_file(left: &fs::Metadata, right: &fs::Metadata) -> bool {
    left.len() == right.len()
        && left.modified().ok() == right.modified().ok()
        && left.created().ok() == right.created().ok()
}

#[cfg(unix)]
fn ensure_safe_permissions(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let metadata = fs::symlink_metadata(path).map_err(|_| PackageError::Read)?;
    if metadata.permissions().mode() & 0o022 != 0 {
        return Err(PackageError::Permissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn ensure_safe_permissions(_path: &Path) -> Result<()> {
    Ok(())
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut result = String::with_capacity(71);
    result.push_str("sha256:");
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut result, "{byte:02x}").expect("writing to a String cannot fail");
    }
    result
}

#[cfg(test)]
mod spatial_projection_migration_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;

    const PACKAGE_DIGEST: &str =
        "sha256:0000000000000000000000000000000000000000000000000000000000000000";

    #[test]
    fn polygon_contract_changes_replace_projection_dependencies_in_order() {
        let previous = compiled_spatial_registry(
            r#""type":"crs84-polygon","precision":6,"maximumPositions":8"#,
        );
        for (contract, field_type) in [
            (
                "precision",
                r#""type":"crs84-polygon","precision":7,"maximumPositions":8"#,
            ),
            (
                "bbox",
                r#""type":"crs84-polygon","precision":6,"maximumPositions":8,"bbox":{"west":"100","south":"10","east":"110","north":"20"}"#,
            ),
            (
                "maximumPositions",
                r#""type":"crs84-polygon","precision":6,"maximumPositions":12"#,
            ),
        ] {
            let candidate = compiled_spatial_registry(field_type);
            assert_ne!(
                spatial_projection_statements(&previous.entities()["area"], "geometry").add_column,
                spatial_projection_statements(&candidate.entities()["area"], "geometry").add_column,
                "the generated projection must bind the authored {contract} contract"
            );

            let plan = reviewed_plan(&previous, &candidate);
            assert_projection_replacement(&plan, &candidate);
        }
    }

    #[test]
    fn adding_the_first_polygon_installs_its_validator_before_the_projection() {
        let previous = compiled_spatial_registry(r#""type":"crs84-point","precision":6"#);
        let candidate = compiled_spatial_registry_with_fields(
            r#"{"id":"geometry","type":"crs84-point","precision":6,"classification":"internal"},{"id":"boundary","type":"crs84-polygon","precision":6,"maximumPositions":12,"classification":"internal"}"#,
        );

        let baseline = CompiledRegistryMigrationBaseline::from_compiled(PACKAGE_DIGEST, &previous);
        let changes =
            compiled_registry_change_set_from_baseline(&baseline, &candidate, PACKAGE_DIGEST);
        assert!(changes.changes.iter().any(|change| {
            change.code == CompiledRegistryChangeCode::FieldAddedOptional
                && change.target.record_type_id.as_deref() == Some("area")
                && change.target.member_id.as_deref() == Some("boundary")
        }));
        let plan = additive_migration_plan(&baseline, &candidate, PACKAGE_DIGEST, changes.changes);
        assert!(
            statement_index(&plan, &spatial_polygon_contract_statement().id)
                < statement_index(&plan, "entity.area.field.boundary.spatial-column.add"),
            "the polygon validator is installed before its generated column"
        );
        assert!(
            statement(&plan, "entity.area.field.boundary.spatial-column.add")
                .sql
                .contains("geometry(MultiPolygon,4326)")
        );
        assert!(!plan.statements.iter().any(|statement| {
            statement.id == "entity.area.field.geometry.spatial-column.drop"
                || statement.id == "entity.area.field.geometry.spatial-column.add"
        }));
    }

    #[test]
    fn removing_the_last_polygon_drops_its_validator_after_the_projection() {
        let previous = compiled_spatial_registry_with_fields(
            r#"{"id":"geometry","type":"crs84-point","precision":6,"classification":"internal"},{"id":"boundary","type":"crs84-polygon","precision":6,"maximumPositions":12,"classification":"internal"}"#,
        );
        let candidate = compiled_spatial_registry(r#""type":"crs84-point","precision":6"#);

        let plan = reviewed_plan_for_change(
            &previous,
            &candidate,
            CompiledRegistryChangeCode::FieldRemoved,
            "boundary",
        );
        let projection_drop =
            statement_index(&plan, "entity.area.field.boundary.spatial-column.drop");
        let validator_drop = statement_index(&plan, &drop_spatial_polygon_contract_statement().id);
        assert!(projection_drop < validator_drop);
        assert!(!plan.statements.iter().any(|statement| {
            statement.id == "entity.area.field.geometry.spatial-column.drop"
                || statement.id == "entity.area.field.geometry.spatial-column.add"
        }));
    }

    fn compiled_spatial_registry(field_type: &str) -> CompiledRegistry {
        compiled_spatial_registry_with_fields(&format!(
            r#"{{"id":"geometry",{field_type},"classification":"internal"}}"#
        ))
    }

    fn compiled_spatial_registry_with_fields(fields: &str) -> CompiledRegistry {
        let source = format!(
            r#"{{
              "apiVersion":"id.registrystack.org/formats/breg/project/v1",
              "kind":"BRegProject",
              "project":{{"id":"spatial-projection-migration","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://spatial.example.test"}},
              "datasets":{{"registry": {{}}}},
              "recordTypes":{{"area":{{"primaryDataset":"registry","route":"areas","mutationMode":"mutable",
                "fields":[{fields}],
                "geojson":{{"geometryField":"geometry"}}
              }}}},
              "accessProfiles":{{"map-reader":{{"principalClaim":"principal","requiredScopes":"unrestricted",
                "permissions":{{"records":[{{
                  "recordType":"area","operations":["get","list"],
                  "rowBoundaries":"unrestricted","readableFields":["geometry"],
                  "spatialQueries":{{"bbox":{{"maximumLongitudeSpanDegrees":1,"maximumLatitudeSpanDegrees":1}}}}
                }}]}}
              }}}}
            }}"#
        );
        let project = parse_project_json(source.as_bytes()).expect("spatial project parses");
        compile_project(&project, &[], CompileProfile::Authoring).expect("spatial project compiles")
    }

    fn reviewed_plan(previous: &CompiledRegistry, candidate: &CompiledRegistry) -> MigrationPlan {
        reviewed_plan_for_change(
            previous,
            candidate,
            CompiledRegistryChangeCode::FieldTypeChanged,
            "geometry",
        )
    }

    fn reviewed_plan_for_change(
        previous: &CompiledRegistry,
        candidate: &CompiledRegistry,
        expected_code: CompiledRegistryChangeCode,
        expected_member: &str,
    ) -> MigrationPlan {
        let baseline = CompiledRegistryMigrationBaseline::from_compiled(PACKAGE_DIGEST, previous);
        let changes =
            compiled_registry_change_set_from_baseline(&baseline, candidate, PACKAGE_DIGEST);
        assert!(changes.changes.iter().any(|change| {
            change.code == expected_code
                && change.target.record_type_id.as_deref() == Some("area")
                && change.target.member_id.as_deref() == Some(expected_member)
        }));
        reviewed_successor_migration_plan(
            &baseline,
            candidate,
            &changes,
            vec!["migrations/spatial/descriptor.json".to_owned()],
            PACKAGE_DIGEST.to_owned(),
        )
        .expect("reviewed successor plan builds")
    }

    fn assert_projection_replacement(plan: &MigrationPlan, candidate: &CompiledRegistry) {
        let view_drop = statement_index(plan, "entity.area.spatial-candidates-view.drop");
        let policy_drop = plan
            .statements
            .iter()
            .position(|statement| {
                statement.kind == DdlStatementKind::Policy
                    && statement.id.starts_with("entity.area.policy.")
                    && statement.id.ends_with(".drop")
            })
            .expect("the old bbox policy is dropped");
        let index_drop = statement_index(plan, "entity.area.field.geometry.spatial-index.drop");
        let column_drop = statement_index(plan, "entity.area.field.geometry.spatial-column.drop");
        let column_add = statement_index(plan, "entity.area.field.geometry.spatial-column.add");
        let index_add = statement_index(plan, "entity.area.field.geometry.spatial-index.create");
        let view_add = statement_index(plan, "entity.area.spatial-candidates-view");

        assert!(view_drop < policy_drop);
        assert!(policy_drop < index_drop);
        assert!(index_drop < column_drop);
        assert!(column_drop < column_add);
        assert!(column_add < index_add);
        assert!(index_add < view_add);

        let add = statement(plan, "entity.area.field.geometry.spatial-column.add");
        assert_eq!(
            add,
            &spatial_projection_statements(&candidate.entities()["area"], "geometry").add_column
        );
        assert_eq!(
            plan.statements
                .iter()
                .filter(|statement| statement.id == "entity.area.field.geometry.spatial-column.add")
                .count(),
            1
        );
    }

    fn statement_index(plan: &MigrationPlan, id: &str) -> usize {
        plan.statements
            .iter()
            .position(|statement| statement.id == id)
            .unwrap_or_else(|| panic!("migration statement `{id}` is present"))
    }

    fn statement<'a>(plan: &'a MigrationPlan, id: &str) -> &'a DdlStatement {
        &plan.statements[statement_index(plan, id)]
    }
}

#[cfg(test)]
mod entity_authority_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::{
        parse_project_yaml, BatchSource, Classification, FieldTypeSource,
        HierarchyDeclarationSource, MembershipDeclarationSource,
    };
    use crate::model::{
        CompiledConsentRequirement, CompiledDerivedField, CompiledLogicalField, CompiledReadPath,
        CompiledSelectorProfile,
    };

    fn contact() -> CompiledEntity {
        let project = parse_project_yaml(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/breg/examples/minimal/registry.yaml"
        )))
        .unwrap();
        compile_project(&project, &[], CompileProfile::Authoring)
            .unwrap()
            .entities()["contact"]
            .clone()
    }

    fn derived_field(classification: Classification) -> CompiledDerivedField {
        CompiledDerivedField {
            logical: CompiledLogicalField {
                id: "eligible".to_owned(),
                api_name: "eligible".to_owned(),
                sql_name: "eligible".to_owned(),
                field_type: FieldTypeSource::Boolean,
                classification,
                encryption: None,
            },
            display: Default::default(),
            derivation_id: "summary".to_owned(),
        }
    }

    fn codes(
        previous: &CompiledEntity,
        candidate: &CompiledEntity,
    ) -> Vec<CompiledRegistryChangeCode> {
        let mut changes = Vec::new();
        compare_entity_authority("contact", previous, candidate, &mut changes);
        assert!(changes
            .iter()
            .all(|change| change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange));
        changes.into_iter().map(|change| change.code).collect()
    }

    /// Each authored member the change set used to skip lists its own access
    /// or disclosure change, so `diff` and reviewed coverage see it.
    #[test]
    fn each_compared_entity_member_names_its_change() {
        use CompiledRegistryChangeCode as Code;
        let previous = contact();
        assert_eq!(codes(&previous, &previous), Vec::new());
        type Mutation = (Code, fn(&mut CompiledEntity));
        let mutations: [Mutation; 10] = [
            (Code::EntityDatasetChanged, |entity| {
                entity.primary_dataset = Some("archive".to_owned());
            }),
            (Code::EntityBatchChanged, |entity| {
                entity.batch = Some(BatchSource {
                    maximum_items: 7,
                    maximum_bytes: 70_000,
                });
            }),
            (Code::EntityMembershipChanged, |entity| {
                entity.membership = Some(MembershipDeclarationSource {
                    key: "jurisdiction".to_owned(),
                    principal: "name".to_owned(),
                    active: "email".to_owned(),
                    profiles: Default::default(),
                    validity: None,
                });
            }),
            (Code::EntityHierarchyAdded, |entity| {
                entity.hierarchy = Some(HierarchyDeclarationSource {
                    parent: "parent-node".to_owned(),
                });
            }),
            (Code::EntityHierarchyChanged, |entity| {
                entity.hierarchy = Some(HierarchyDeclarationSource {
                    parent: "name".to_owned(),
                });
            }),
            (Code::EntityHierarchyRemoved, |entity| {
                entity.hierarchy = None;
            }),
            (Code::EntityConsentRequirementsChanged, |entity| {
                entity.consent_requirements.insert(
                    "directory-editor".to_owned(),
                    vec![CompiledConsentRequirement {
                        record: "consent".to_owned(),
                        on: "id".to_owned(),
                    }],
                );
            }),
            (Code::EntityLookupsChanged, |entity| {
                entity.selector_profiles.insert(
                    "by-name".to_owned(),
                    CompiledSelectorProfile {
                        id: "by-name".to_owned(),
                        fields: vec!["name".to_owned()],
                    },
                );
            }),
            (Code::EntityReadPathsChanged, |entity| {
                entity.read_paths.insert(
                    "offices".to_owned(),
                    CompiledReadPath {
                        id: "offices".to_owned(),
                        through: "office".to_owned(),
                        to: "office".to_owned(),
                        route: "offices".to_owned(),
                        source_ref: "id".to_owned(),
                        target_ref: "contact".to_owned(),
                    },
                );
            }),
            (Code::DerivedFieldChanged, |entity| {
                entity.derived_fields.insert(
                    "eligible".to_owned(),
                    derived_field(Classification::Internal),
                );
            }),
        ];
        let mut renamed = previous.clone();
        renamed.stored_fields[0].logical.api_name = "renamed".to_owned();
        assert_eq!(codes(&previous, &renamed), [Code::FieldApiNameChanged]);
        for (code, mutate) in mutations {
            let mut candidate = previous.clone();
            mutate(&mut candidate);
            let mut previous = previous.clone();
            if code == Code::DerivedFieldChanged {
                // A derived field is compared where both sides keep it.
                previous.derived_fields.insert(
                    "eligible".to_owned(),
                    derived_field(Classification::Restricted),
                );
            }
            if matches!(
                code,
                Code::EntityHierarchyChanged | Code::EntityHierarchyRemoved
            ) {
                previous.hierarchy = Some(HierarchyDeclarationSource {
                    parent: "parent-node".to_owned(),
                });
            }
            assert_eq!(codes(&previous, &candidate), [code], "{code:?}");
        }
    }
}
