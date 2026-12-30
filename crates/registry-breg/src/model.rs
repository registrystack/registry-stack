// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_hooks::HookHandlerKind;
use serde::{de::Error as _, Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::artifacts::GeneratedArtifacts;
use crate::contract::{
    AccessLogSource, AccessProfileSource, BatchSource, Classification, ConstraintSource,
    EventConditionSource, FieldTypeSource, HookAuthenticationProfile, HookDeadLetterMode,
    HookSource, ManifestProjectionCatalogSource, ManifestProjectionDataServiceSource,
    ManifestProjectionDatasetSource, ManifestProjectionDistributionSource,
    ManifestProjectionEntitySource, ManifestProjectionPublicServiceSource,
    ManifestProjectionVocabularySource, MutationMode, NormalizationStep, Operation,
    PackageIdentitySource, ProvenanceFieldSource, RandomIdentifierAlphabet, RecipientGroupSource,
    RecipientOrganizationSource, RowBoundarySource, TemporalSource, ValidTimeRole,
};
use crate::diagnostics::Diagnostic;
use crate::generated_ddl::DdlInventory;
use crate::physical_names::PhysicalNameInventory;

fn is_false(value: &bool) -> bool {
    !*value
}

#[cfg(feature = "runtime")]
pub(crate) const MAX_TARGET_CONTEXT_FIELDS: usize = 128;
pub(crate) const GENERATED_IDENTIFIER_CONSTRAINT_PREFIX: &str = "generated:";

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledField {
    pub id: String,
    pub field_type: FieldTypeSource,
    pub required: bool,
    pub classification: Classification,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_time_role: Option<ValidTimeRole>,
    pub physical_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Storage is an encrypted envelope column instead of the plaintext type.
    /// `physical_name` points at the envelope column.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<CompiledFieldEncryption>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate: Option<CompiledGeneratedIdentifier>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    pub display: crate::contract::DisplaySource,
    pub relationship: Option<crate::contract::RelationshipSource>,
}

impl CompiledField {
    /// Authored conditional field rules attached to this field as `(kind, expr)` pairs.
    pub fn field_rules(
        &self,
    ) -> impl Iterator<Item = (&'static str, &registry_platform_predicate::PredicateExpr)> {
        [
            self.required_when
                .as_ref()
                .map(|expr| ("required-when", expr)),
            self.allowed_when
                .as_ref()
                .map(|expr| ("allowed-when", expr)),
        ]
        .into_iter()
        .flatten()
    }
}

/// The compiled storage shape of an encrypted field.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledFieldEncryption {
    /// The blind-index sibling column, present only when the author declared
    /// a lookup for the field.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blind_index: Option<CompiledBlindIndex>,
}

/// The compiled blind-index sibling of an encrypted column.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledBlindIndex {
    pub physical_name: String,
    pub normalization: Vec<NormalizationStep>,
    pub unique: bool,
}

/// Server-owned business identifier generation attached to one stored string
/// field. This does not replace the canonical record UUID.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledGeneratedIdentifier {
    pub strategy: CompiledGeneratedIdentifierStrategy,
    pub prefix: String,
    /// The fields that partition a sequence; always empty for a random code.
    pub scope: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum CompiledGeneratedIdentifierStrategy {
    Sequence {
        minimum_digits: u32,
    },
    Random {
        length: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        alphabet: Option<RandomIdentifierAlphabet>,
    },
}

/// Binary slot policy, separate from scalar fields and physical SQL columns.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAttachmentSlot {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub document_types: Vec<crate::contract::AttachmentDocumentTypeSource>,
    pub maximum_bytes: u32,
    pub content_types: Vec<String>,
    pub classification: Classification,
}

impl CompiledAttachmentSlot {
    /// The authored conditions with their contract rule kinds.
    pub fn rules(
        &self,
    ) -> impl Iterator<Item = (&'static str, &registry_platform_predicate::PredicateExpr)> {
        [
            ("required-when", self.required_when.as_ref()),
            ("allowed-when", self.allowed_when.as_ref()),
        ]
        .into_iter()
        .filter_map(|(kind, expr)| expr.map(|expr| (kind, expr)))
    }

    /// Whether the slot accepts this stated document type: one of its declared
    /// types, or none when it declares none.
    pub fn accepts_document_type(&self, document_type: Option<&str>) -> bool {
        match document_type {
            Some(id) => self.document_types.iter().any(|declared| declared.id == id),
            None => self.document_types.is_empty(),
        }
    }
}

/// A record type's write-once file slot. The first file written to it is
/// the only file it ever holds.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRecordAttachmentSlot {
    pub id: String,
    pub maximum_bytes: u32,
    pub content_types: Vec<String>,
    pub classification: Classification,
}

/// One file an immediate Action request carries, and the record slot its
/// create effect writes it into.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionAttachment {
    pub effect_id: String,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub slot_id: String,
    pub maximum_bytes: u32,
    pub content_types: Vec<String>,
}

/// One Proposal file that an applied effect references from a record slot.
/// The bounds are the record slot's. Apply checks the frozen file against
/// them again.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAttachmentPromotion {
    pub effect_id: String,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub slot_id: String,
    pub from_attachment: String,
    pub maximum_bytes: u32,
    pub content_types: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledLogicalField {
    pub id: String,
    pub api_name: String,
    pub sql_name: String,
    pub field_type: FieldTypeSource,
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encryption: Option<CompiledFieldEncryption>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledStoredField {
    #[serde(flatten)]
    pub logical: CompiledLogicalField,
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub valid_time_role: Option<ValidTimeRole>,
    pub physical_name: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledDerivedField {
    #[serde(flatten)]
    pub logical: CompiledLogicalField,
    #[serde(default, skip_serializing_if = "display_is_empty")]
    pub display: crate::contract::DisplaySource,
    pub derivation_id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledDerivedRelation {
    pub id: String,
    pub sql_path: String,
    pub key_field: String,
    /// Retained in the compiled model and package digest domain.
    pub execution: DerivedExecution,
    pub sql_sha256: String,
    pub sql_bytes: Vec<u8>,
    pub fields: Vec<String>,
    /// Entity ids whose `registry_source` relations this SQL reads.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub source_entities: BTreeSet<String>,
    /// Whether this SQL calls `registry_context.evaluation_date()`.
    #[serde(default)]
    pub uses_evaluation_date: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DerivedExecution {
    Live,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledStatisticalDataset {
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "crate::contract::PresentationSource::is_empty"
    )]
    pub display: crate::contract::PresentationSource,
    #[serde(skip)]
    pub(crate) historical_statistics: bool,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) measure_display: BTreeMap<String, crate::contract::PresentationSource>,
    pub unit_entity_id: String,
    /// A model sealed by v0.60.x can hold a string function here. The compiler
    /// refuses one in an authored population.
    #[serde(
        deserialize_with = "registry_platform_predicate::ast::deserialize_with_string_functions"
    )]
    pub population: registry_platform_predicate::PredicateExpr,
    pub period: CompiledStatisticalPeriod,
    pub dimensions: Vec<CompiledStatisticalDimension>,
    /// The declared measures, or the one `count` measure when none is declared.
    pub measures: Vec<crate::statistics::Measure>,
    pub disclosure: crate::statistics::DisclosureMethod,
    /// The dominance percentage and integer sums of a dataset that releases
    /// sums under minimum-count-and-rounding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sum_disclosure: Option<crate::statistics::SumDisclosure>,
    /// Authentication requirements for every dataset grant, including
    /// release readers which need no entity permission.
    pub access_profiles: BTreeMap<String, AccessProfileSource>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub live_profiles: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub releases: Option<CompiledStatisticalReleases>,
    /// The profile `read-exact` computes under, and the profiles that read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_reads: Option<CompiledStatisticalExactReads>,
    pub dependency_entities: BTreeSet<String>,
    pub referenced_fields: BTreeSet<String>,
    pub evaluation_date_dependent: bool,
    pub definition_digest: String,
    /// Observers of the dataset's release lifecycle event. They are outside
    /// the definition digest: a hook changes who is told, never what a
    /// release means.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<CompiledReleaseHook>,
}

/// One compiled observer of a statistical release lifecycle event. It always
/// delivers to a bound destination.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledReleaseHook {
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "crate::contract::PresentationSource::is_empty"
    )]
    pub display: crate::contract::PresentationSource,
    pub transitions: BTreeSet<crate::contract::ReleaseEventTransition>,
    pub destination_id: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum CompiledStatisticalPeriod {
    Flow {
        field: String,
        granularity: crate::statistics::PeriodGranularity,
        first_period: String,
    },
    Stock {
        granularity: crate::statistics::PeriodGranularity,
        first_period: String,
        validity: CompiledStatisticalValidity,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum CompiledStatisticalValidity {
    Temporal {
        from: String,
        until: String,
        /// `until` is the inclusive last day rather than the exclusive end.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        last_day: bool,
    },
    Fields {
        from: String,
        until: Option<String>,
        /// `until` is the unit's `lastDayField`, so it is the inclusive last
        /// day rather than the exclusive end.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        last_day: bool,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledStatisticalDimension {
    pub field: String,
    pub domain: CompiledStatisticalDimensionDomain,
    pub codes: Vec<String>,
    pub include_unknown: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    deny_unknown_fields,
    tag = "kind",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum CompiledStatisticalDimensionDomain {
    Boolean,
    Vocabulary { vocabulary: String },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledStatisticalReleases {
    pub publisher: String,
    pub readers: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledStatisticalExactReads {
    /// The profile whose caller-independent visibility an exact read computes under.
    pub access_profile: String,
    /// The profiles that hold `read-exact`.
    pub readers: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledSourceRelation {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub sql_name: String,
    pub stored_fields: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledSelectorProfile {
    pub id: String,
    pub fields: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledReadPath {
    pub id: String,
    pub through: String,
    pub to: String,
    pub route: String,
    pub source_ref: String,
    pub target_ref: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledChangeControl {
    pub required_for: BTreeSet<Operation>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledCurrentDateRelation {
    OnOrAfter,
    OnOrBefore,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledCommitEvidence {
    pub capability: crate::action_evidence_contracts::CompiledEvidenceCapability,
    pub subjects: BTreeMap<String, CompiledCommitEvidenceSubject>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub when_output_types: BTreeMap<String, registry_platform_predicate::NeutralType>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub when_input_ids: BTreeSet<String>,
}

impl CompiledCommitEvidence {
    /// The inputs the `when` predicate of `guards` references.
    pub(crate) fn requirement_inputs(guards: &[Self]) -> BTreeSet<&str> {
        guards
            .iter()
            .flat_map(|guard| guard.when_input_ids.iter().map(String::as_str))
            .collect()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledCommitEvidenceSubject {
    pub profile: String,
    pub selectors: BTreeMap<String, CompiledCommitEvidenceSelector>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "type")]
pub enum CompiledCommitEvidenceSelector {
    Input { input: String },
    TargetField { input: String, field: String },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledCommitEvidenceRequirement {
    pub output: String,
    pub expected: CompiledCommitEvidenceExpected,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "kind")]
pub enum CompiledCommitEvidenceExpected {
    Literal { value: serde_json::Value },
    FromInput { input: String },
    AtLeast { value: i64 },
    AtMost { value: i64 },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanWrite {
    #[serde(rename = "targetRecordType")]
    pub target_entity_id: String,
    pub target_from_input: Option<String>,
    pub operation: Operation,
    pub fields: BTreeSet<String>,
    pub field_types: BTreeMap<String, FieldTypeSource>,
    pub required_fields: BTreeSet<String>,
    pub reference_sources: BTreeMap<String, CompiledPlanReferenceSources>,
}

impl CompiledPlanWrite {
    pub(crate) fn allows_empty_mutations(&self) -> bool {
        // The compiler accepts an empty Create ceiling only for a target
        // with a server-generated field and no required authored fields.
        self.operation == Operation::Create
            && self.fields.is_empty()
            && self.required_fields.is_empty()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanReferenceSources {
    pub inputs: BTreeSet<String>,
    pub create_entities: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanFunctionLimits {
    pub maximum_source_bytes: u32,
    pub maximum_operations: u64,
    pub maximum_call_depth: u16,
    pub maximum_expression_depth: u16,
    pub maximum_string_bytes: u32,
    pub maximum_array_items: u16,
    pub maximum_map_entries: u16,
    pub maximum_modules: u16,
    pub maximum_output_bytes: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionInventory {
    pub actions: Vec<CompiledAction>,
    pub routes: Vec<CompiledActionRoute>,
    pub access: Vec<CompiledActionAccessEntry>,
}

impl CompiledActionInventory {
    pub fn is_empty(&self) -> bool {
        self.actions.is_empty() && self.routes.is_empty() && self.access.is_empty()
    }

    /// Actions with a compiled public route and matching access entry.
    /// Governed internal Actions remain in `actions` for inspection and
    /// trusted execution, but are not callable client contracts.
    pub fn public_actions(&self) -> impl Iterator<Item = &CompiledAction> {
        self.actions.iter().filter(|action| {
            self.routes.iter().any(|route| {
                route.action_id == action.id
                    && self
                        .access
                        .iter()
                        .any(|access| access.route_id == route.id && access.action_id == action.id)
            })
        })
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAction {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<crate::action_evidence_contracts::CompiledEvidenceCapability>,
    pub commit_evidence: Vec<CompiledCommitEvidence>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<crate::contract::ApprovalGuardSource>,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<CompiledPlanFunction>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    pub route: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition_route: Option<String>,
    pub inputs: Vec<CompiledActionInput>,
    pub effects: Vec<CompiledPlanEffect>,
    /// Files the request carries, keyed by their name in the request.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attachments: BTreeMap<String, CompiledActionAttachment>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<CompiledCommitGuard>,
    pub target_uses: Vec<CompiledActionTargetUse>,
    pub permissions: Vec<CompiledActionPermission>,
    pub result_effects: BTreeSet<String>,
    pub maximum_targets: u16,
    pub maximum_field_mutations: u16,
    pub maximum_snapshot_bytes: u32,
    /// Who the action creates consent rows for; absent on every action that
    /// creates none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_issuer: Option<crate::contract::ConsentIssuerSource>,
    pub api_name: String,
    pub display: crate::contract::DisplaySource,
    /// Presentation-only purpose and group; excluded from every execution
    /// identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grouping: Option<CompiledGrouping>,
    pub execution: CompiledActionExecution,
    /// How an immediate Action guards its patches. Absent on every Action
    /// that asks the caller for a condition.
    #[serde(
        default,
        skip_serializing_if = "crate::contract::ActionConcurrency::is_condition_required"
    )]
    pub concurrency: crate::contract::ActionConcurrency,
    pub definition_revision: String,
}

impl CompiledAction {
    /// Remove the texts people see. They change no rule and grant nothing.
    pub(crate) fn clear_presentation(&mut self) {
        self.display = Default::default();
        self.grouping = None;
        for input in &mut self.inputs {
            input.display = Default::default();
        }
        if let Some(handler) = &mut self.handler {
            for label in handler.refusals.values_mut() {
                label.clear();
            }
        }
        for guard in &mut self.requires {
            guard.label = None;
        }
        let CompiledActionExecution::Proposal { proposal } = &mut self.execution else {
            return;
        };
        for form in proposal.additional_forms.values_mut() {
            for input in &mut form.inputs {
                input.display = Default::default();
            }
        }
        for permission in &mut proposal.permissions {
            for attestation in &mut permission.attests {
                attestation.source_label.clear();
            }
        }
        for hook in &mut proposal.hooks {
            hook.display = Default::default();
        }
        for slot in proposal.attachments.values_mut() {
            slot.label = None;
            slot.description = None;
            for document_type in &mut slot.document_types {
                document_type.label.clear();
            }
        }
        if let Some(guards) = &mut proposal.submit_guards {
            for guard in &mut guards.identity {
                guard.label.clear();
            }
        }
    }

    pub(crate) fn supports_receipt_lookup(&self, kind: ActionRouteKind) -> bool {
        kind == ActionRouteKind::Invoke
            && !self.execution.is_proposal()
            && self.attachments.is_empty()
    }
}

/// Whether `action` is offered to `profile` for immediate Invoke or Proposal Start.
pub(crate) fn action_offered_to_profile(action: &CompiledAction, profile: &str) -> bool {
    match &action.execution {
        CompiledActionExecution::Immediate => action.permissions.iter().any(|grant| {
            grant.profile_id == profile
                && grant
                    .operations
                    .contains(&crate::contract::Operation::Invoke)
        }),
        CompiledActionExecution::Proposal { .. } => action.permissions.iter().any(|grant| {
            grant.profile_id == profile
                && grant
                    .operations
                    .contains(&crate::contract::Operation::Start)
        }),
    }
}

/// Whether `action` binds an existing target input referencing `entity_id`.
pub(crate) fn action_targets_entity(action: &CompiledAction, entity_id: &str) -> bool {
    action.target_uses.iter().any(|use_site| {
        use_site.entity_id == entity_id
            && matches!(use_site.source, CompiledActionTargetUseSource::Input { .. })
    })
}

/// The reference input that a Record of `entity_id` fills when a read reports
/// `action` beside it: the first guarded one, else the first declared. `GET`
/// and `List` both start here, so they judge the same guards.
pub(crate) fn record_target_input<'a>(
    action: &'a CompiledAction,
    entity_id: &str,
) -> Option<&'a str> {
    let references = |input_id: &str| {
        action.inputs.iter().any(|input| {
            input.id == input_id
                && matches!(
                    &input.field_type,
                    crate::contract::FieldTypeSource::Reference { target, .. } if target == entity_id
                )
        })
    };
    action
        .requires
        .iter()
        .find(|guard| guard.entity_id == entity_id)
        .map(|guard| guard.input.as_str())
        .filter(|input_id| references(input_id))
        .or_else(|| {
            action
                .inputs
                .iter()
                .map(|input| input.id.as_str())
                .find(|input_id| references(input_id))
        })
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case", deny_unknown_fields)]
// This is a bounded, package-loaded policy, not a per-record allocation.
#[allow(clippy::large_enum_variant)]
pub enum CompiledActionExecution {
    Immediate,
    Proposal { proposal: CompiledProposalPolicy },
}
impl CompiledActionExecution {
    pub fn is_proposal(&self) -> bool {
        matches!(self, Self::Proposal { .. })
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAdditionalForm {
    pub maximum_count: u8,
    pub inputs: Vec<CompiledActionInput>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalPolicy {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hooks: Vec<CompiledProposalHook>,
    pub review: CompiledProposalReview,
    pub application: CompiledProposalApplication,
    #[serde(
        default,
        skip_serializing_if = "crate::contract::IdentifierAllocation::is_submit"
    )]
    pub allocate_identifiers: crate::contract::IdentifierAllocation,
    pub retention: CompiledProposalRetentionMode,
    pub review_context: Option<crate::contract::ProposalReviewContextSource>,
    pub attachments: BTreeMap<String, CompiledAttachmentSlot>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additions: Option<crate::contract::AdditionSlotSource>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub additional_forms: BTreeMap<String, CompiledAdditionalForm>,
    /// Proposal files that applied effects reference from record slots, in
    /// effect order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub promotions: Vec<CompiledAttachmentPromotion>,
    pub permissions: Vec<CompiledProposalPermission>,
    /// Where the Proposal's subject comes from. Bound once, at the first Submit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ProposalSubjectSource>,
    /// Submit-time conditions declared by this Action. Absent on every
    /// unguarded Action so predecessor package bytes retain their shape.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_guards: Option<CompiledSubmitGuards>,
    /// The Proposal's message thread, when the Action declares one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<CompiledProposalMessages>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub system_apply_grant: Option<CompiledSystemApplyGrant>,
}

impl CompiledProposalPolicy {
    /// Whether open Proposals can be recovered when an activation blocks
    /// them: one grant inspects through Get, and one grant can both obtain the
    /// lifecycle condition (Get or List) and Cancel, so a single profile holds
    /// the precondition it needs to cancel.
    pub fn has_recovery_grant(&self) -> bool {
        self.recovery_grants()
            .iter()
            .all(|grants| !grants.is_empty())
    }

    /// The grants that inspect, then the grants that cancel.
    fn recovery_grants(&self) -> [Vec<&CompiledProposalPermission>; 2] {
        let holding = |holds: fn(&BTreeSet<ProposalOperation>) -> bool| {
            self.permissions
                .iter()
                .filter(|grant| holds(&grant.operations))
                .collect()
        };
        [
            holding(|operations| operations.contains(&ProposalOperation::Get)),
            holding(|operations| {
                operations.contains(&ProposalOperation::Cancel)
                    && (operations.contains(&ProposalOperation::Get)
                        || operations.contains(&ProposalOperation::List))
            }),
        ]
    }

    /// The Record types that keep a Proposal storing `record_types` as input
    /// targets from recovery, each with the profiles whose grant leaves it
    /// out. Get and Cancel inspect every stored input target under the
    /// caller's own grant, so one grant must name them all. Empty when the
    /// Proposal can be recovered.
    pub fn unrecoverable_record_types(
        &self,
        record_types: &BTreeSet<String>,
    ) -> BTreeMap<String, BTreeSet<String>> {
        let names = |grant: &CompiledProposalPermission, record_type: &str| {
            grant
                .targets
                .iter()
                .any(|target| target.entity_id == record_type)
        };
        let mut missing = BTreeMap::<String, BTreeSet<String>>::new();
        for grants in self.recovery_grants() {
            if grants
                .iter()
                .any(|grant| record_types.iter().all(|id| names(grant, id)))
            {
                continue;
            }
            for grant in grants {
                for id in record_types.iter().filter(|id| !names(grant, id)) {
                    missing
                        .entry(id.clone())
                        .or_default()
                        .insert(grant.profile_id.clone());
                }
            }
        }
        missing
    }
}

/// The bounds of one Proposal's message thread.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalMessages {
    pub maximum_count: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledSubmitGuards {
    pub identity: Vec<CompiledIdentitySubmitGuard>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledIdentitySubmitGuard {
    pub id: String,
    pub label: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalAttestation {
    pub guard: String,
    pub source_label: String,
}

/// Static package-approved scope for the built-in executor. This definition
/// alone is inert; application intersects it with a frozen submission scope.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledSystemApplyGrant {
    pub revision: String,
    pub action_id: String,
    pub action_revision: String,
    pub targets: Vec<CompiledSystemApplyTarget>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledSystemApplyTarget {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub operation: Operation,
    pub fields: BTreeSet<String>,
    pub read_fields: BTreeSet<String>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CompiledProposalReview {
    None,
    Required {
        authority: String,
        source: String,
        policy: registry_review_protocol::PolicySelection,
    },
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "mode",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum CompiledProposalApplication {
    Manual,
    Automatic { maximum_attempts: u16 },
}
impl Default for CompiledProposalApplication {
    fn default() -> Self {
        Self::Automatic {
            maximum_attempts: 3,
        }
    }
}

impl CompiledProposalApplication {
    pub fn is_automatic(&self) -> bool {
        matches!(self, Self::Automatic { .. })
    }
    pub fn maximum_attempts(&self) -> u16 {
        match self {
            Self::Manual => 1,
            Self::Automatic {
                maximum_attempts, ..
            } => *maximum_attempts,
        }
    }
}
pub use crate::contract::{ProposalOperation, ProposalParty, ProposalSubjectSource};
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledProposalRetentionMode {
    Retain,
    OperatorErase,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalPermission {
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_owner: Option<crate::contract::ProposalOwnerVerificationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<crate::contract::ActingForSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_authority: Option<String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub readable_review_progress: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_access_reason: bool,
    pub default: bool,
    pub actor_kind: Option<crate::contract::ActorKindSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant: Option<crate::contract::TaskGrantSource>,
    pub requester_clients: BTreeSet<String>,
    pub principal_claim: Option<String>,
    pub required_scopes: BTreeSet<String>,
    pub required_purposes: BTreeSet<String>,
    pub operations: BTreeSet<ProposalOperation>,
    /// Packages built before `party` replaced `ownership` stored a caller
    /// owned grant as `"ownership": "caller"` and any other as `null`. They
    /// still load as predecessors, with the same meaning.
    #[serde(
        default,
        alias = "ownership",
        deserialize_with = "compiled_party",
        skip_serializing_if = "Option::is_none"
    )]
    pub party: Option<ProposalParty>,
    /// The grant's Submit may name someone other than the submitter as the
    /// Proposal's subject.
    #[serde(default, skip_serializing_if = "is_false")]
    pub submits_for_anyone: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attests: Vec<CompiledProposalAttestation>,
    pub targets: Vec<CompiledProposalTargetPermission>,
    pub readable_context_fields: BTreeSet<String>,
    #[serde(default)]
    pub readable_inputs: BTreeSet<String>,
    pub readable_attachments: BTreeSet<String>,
    pub writable_attachments: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub readable_forms: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub writable_forms: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_inputs: Option<BTreeSet<String>>,
}
fn compiled_party<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<ProposalParty>, D::Error> {
    match Option::<String>::deserialize(deserializer)?.as_deref() {
        None => Ok(None),
        Some("owner" | "caller") => Ok(Some(ProposalParty::Owner)),
        Some("subject") => Ok(Some(ProposalParty::Subject)),
        Some(other) => Err(serde::de::Error::unknown_variant(
            other,
            &["owner", "subject"],
        )),
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalTargetPermission {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub row_boundaries: Vec<RowBoundarySource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub membership_boundaries: Vec<CompiledMembershipBoundary>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledCommitGuard {
    pub input: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Authored text for the refusal that names `reason`. Presentation only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub revision_unchanged: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<registry_platform_predicate::PredicateExpr>,
    /// Declared field types for every field referenced by `when`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub field_types: BTreeMap<String, FieldTypeSource>,
}

/// The guards without their authored labels. A label is presentation copy, so
/// a frozen Proposal binds and compares the guards without it.
pub(crate) fn without_labels(guards: &[CompiledCommitGuard]) -> Vec<CompiledCommitGuard> {
    guards
        .iter()
        .map(|guard| CompiledCommitGuard {
            label: None,
            ..guard.clone()
        })
        .collect()
}

impl CompiledCommitGuard {
    /// All record field IDs read by this guard's predicate.
    pub fn referenced_fields(&self) -> BTreeSet<String> {
        self.when
            .as_ref()
            .map(registry_platform_predicate::PredicateExpr::subjects)
            .unwrap_or_default()
    }

    /// All `{input: <id>}` names read by this guard's predicate.
    pub fn referenced_inputs(&self) -> BTreeSet<String> {
        self.when
            .as_ref()
            .map(registry_platform_predicate::PredicateExpr::inputs)
            .unwrap_or_default()
    }

    /// Whether this guard references `{today: ...}`.
    pub fn uses_today(&self) -> bool {
        self.when
            .as_ref()
            .is_some_and(registry_platform_predicate::PredicateExpr::uses_today)
    }
}

/// The runtime recorded in a compiled Action Plan.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledPlanFunctionKind {
    Rhai,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanFunction {
    pub kind: CompiledPlanFunctionKind,
    pub source_module: Option<String>,
    #[serde(skip)]
    pub script_path: String,
    pub abi: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhai_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub script_sha256: Option<String>,
    /// The reviewed Rhai source calls the host-provided `today()` helper.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub uses_today: bool,
    #[serde(skip)]
    pub script_bytes: Vec<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limits: Option<CompiledPlanFunctionLimits>,
    pub writes: Vec<CompiledPlanFunctionWrite>,
    pub refusals: BTreeMap<String, String>,
    pub id: String,
    pub entrypoint: String,
    pub capabilities: BTreeSet<String>,
    pub bound_inputs: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanFunctionWrite {
    pub id: String,
    #[serde(flatten)]
    pub ceiling: CompiledPlanWrite,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionInput {
    pub id: String,
    pub api_name: String,
    pub field_type: FieldTypeSource,
    /// Native PostgreSQL ARE expression a submitted string value must match.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    pub required: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub derived_allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    pub classification: Classification,
    #[serde(default)]
    pub display: crate::contract::DisplaySource,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanEffect {
    pub id: String,
    pub target: CompiledPlanTarget,
    pub operation: Operation,
    pub mutations: Vec<CompiledPlanMutation>,
    pub depends_on: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledPlanTarget {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub binding: CompiledPlanTargetBinding,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "kind")]
pub enum CompiledPlanTargetBinding {
    Create,
    Existing { input: String },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "kind")]
pub enum CompiledPlanMutation {
    Set {
        field: String,
        value: CompiledPlanValue,
    },
    Clear {
        field: String,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "kind")]
pub enum CompiledPlanValue {
    FromSystem {
        source: crate::contract::SystemValueSource,
    },
    FromInputOrClear {
        input: String,
    },
    Literal {
        value: serde_json::Value,
    },
    FromInput {
        input: String,
    },
    FromEffect {
        effect: String,
        target_entity_id: String,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionRouteKind {
    Availability,
    Invoke,
    TargetConditions,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionRoute {
    pub id: String,
    pub action_id: String,
    pub kind: ActionRouteKind,
    pub method: HttpMethod,
    pub path: String,
    pub operation: Operation,
    pub access_profiles: Vec<String>,
    /// Absent when callers must explicitly select among multiple eligible profiles.
    pub default_access_profile: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionAccessEntry {
    pub route_id: String,
    pub action_id: String,
    pub operation: Operation,
    pub profile_ids: BTreeSet<String>,
    pub default_profile_id: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionPermission {
    pub profile_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<crate::contract::ActingForSource>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_access_reason: bool,
    pub default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_kind: Option<crate::contract::ActorKindSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant: Option<crate::contract::TaskGrantSource>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub requester_clients: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub principal_claim: Option<String>,
    pub required_scopes: BTreeSet<String>,
    pub required_purposes: BTreeSet<String>,
    pub operations: BTreeSet<Operation>,
    pub targets: Vec<CompiledActionTargetPermission>,
    pub results: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionTargetPermission {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    /// The action target operation this permission entry governs.
    pub operation: Operation,
    /// The effect or input that identifies this action target use.
    pub source: CompiledActionTargetUseSource,
    pub row_boundaries: Vec<RowBoundarySource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub membership_boundaries: Vec<CompiledMembershipBoundary>,
}

impl CompiledProposalPermission {
    pub(crate) fn acting_for_targets(
        &self,
    ) -> impl Iterator<Item = (&str, &[CompiledMembershipBoundary])> {
        self.targets.iter().map(|target| {
            (
                target.entity_id.as_str(),
                target.membership_boundaries.as_slice(),
            )
        })
    }
}

impl CompiledActionPermission {
    pub(crate) fn acting_for_targets(
        &self,
    ) -> impl Iterator<Item = (&str, &[CompiledMembershipBoundary])> {
        self.entity_target_locks().map(|target| {
            (
                target.entity_id.as_str(),
                target.membership_boundaries.as_slice(),
            )
        })
    }

    /// Whether a Record hook can use this grant without inventing caller
    /// context. The principal claim remains mandatory profile metadata, while
    /// the hook's authored principal binding selects the profile directly.
    #[cfg(feature = "runtime")]
    pub(crate) fn is_caller_independent_hook_authority(&self) -> bool {
        self.principal_claim
            .as_ref()
            .is_some_and(|claim| !claim.is_empty())
            && self.actor_kind.is_none()
            && self.task_grant.is_none()
            && self.requester_clients.is_empty()
            && self.required_scopes.is_empty()
            && self.required_purposes.is_empty()
    }

    /// Returns each entity-level authority lock once. Permission targets are
    /// discriminated by action use for authoring and explanation, but runtime
    /// row authority remains one lock per entity.
    pub(crate) fn entity_target_locks(
        &self,
    ) -> impl Iterator<Item = &CompiledActionTargetPermission> {
        self.targets
            .iter()
            .enumerate()
            .filter(|(index, target)| {
                !self.targets[..*index]
                    .iter()
                    .any(|prior| prior.entity_id == target.entity_id)
            })
            .map(|(_, target)| target)
    }
}

#[cfg(all(test, feature = "runtime"))]
mod hook_authority_tests {
    use super::*;

    fn caller_independent_grant() -> CompiledActionPermission {
        CompiledActionPermission {
            profile_id: "hook-worker".to_owned(),
            acting_for: None,
            require_access_reason: false,
            default: false,
            actor_kind: None,
            task_grant: None,
            requester_clients: BTreeSet::new(),
            principal_claim: Some("registry_principal".to_owned()),
            required_scopes: BTreeSet::new(),
            required_purposes: BTreeSet::new(),
            operations: BTreeSet::from([Operation::Invoke]),
            targets: Vec::new(),
            results: BTreeSet::from(["followup".to_owned()]),
        }
    }

    #[test]
    fn hook_apply_predicate_refuses_actor_purpose_and_requester_context() {
        let grant = caller_independent_grant();
        assert!(grant.is_caller_independent_hook_authority());

        let mut actor = grant.clone();
        actor.actor_kind = Some(crate::contract::ActorKindSource::Service);
        let mut purpose = grant.clone();
        purpose.required_purposes.insert("hook-response".to_owned());
        let mut requester = grant;
        requester.requester_clients.insert("hook-client".to_owned());

        for (case, grant) in [
            ("actor kind", actor),
            ("purpose", purpose),
            ("requester client", requester),
        ] {
            assert!(
                !grant.is_caller_independent_hook_authority(),
                "{case} requires caller context"
            );
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledActionTargetUse {
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub operation: Operation,
    pub fields: BTreeSet<String>,
    pub source: CompiledActionTargetUseSource,
    pub condition_required: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case", tag = "kind")]
pub enum CompiledActionTargetUseSource {
    Effect { effect: String },
    Input { input: String },
}

/// Resolved stored columns and decision sets of one consent-record entity.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledConsentRecord {
    pub subject_column: String,
    pub recipient_column: String,
    pub purpose_column: String,
    pub scope_column: String,
    /// The logical decision field, bound by the recipient feed's decision set.
    pub decision_field: String,
    pub decision_column: String,
    pub from_column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_column: Option<String>,
    pub gives: BTreeSet<String>,
    pub revokes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub refusals: BTreeSet<String>,
    /// The longest a give lasts, in whole days of 24 hours.
    pub maximum_duration_days: u32,
}

impl CompiledConsentRecord {
    /// The decisions a recipient may see: every give and every revoke that is
    /// not a refusal.
    pub fn feed_decisions(&self) -> BTreeSet<String> {
        self.gives
            .iter()
            .chain(self.revokes.difference(&self.refusals))
            .cloned()
            .collect()
    }
}

/// One consent check of one gated profile.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledConsentRequirement {
    /// The consent-record entity.
    pub record: String,
    /// The protected entity's field the consent subject references; `id` is
    /// the row's own identity.
    pub on: String,
}

/// Declared consent recipients and the recipient set of each client.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRecipients {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub organizations: Vec<RecipientOrganizationSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<RecipientGroupSource>,
}

impl CompiledRecipients {
    pub fn is_empty(&self) -> bool {
        self.organizations.is_empty() && self.groups.is_empty()
    }

    /// Every client an organization acts through.
    pub fn clients(&self) -> impl Iterator<Item = &str> {
        self.organizations
            .iter()
            .flat_map(|organization| organization.clients.iter().map(String::as_str))
    }

    /// The organization a client acts for plus every group containing it.
    /// Empty for a client no organization lists, so every consent check of
    /// that caller fails closed.
    pub fn recipient_set(&self, client: &str) -> BTreeSet<String> {
        let Some(organization) = self
            .organizations
            .iter()
            .find(|organization| organization.clients.iter().any(|id| id == client))
        else {
            return BTreeSet::new();
        };
        std::iter::once(organization.id.clone())
            .chain(
                self.groups
                    .iter()
                    .filter(|group| group.members.contains(&organization.id))
                    .map(|group| group.id.clone()),
            )
            .collect()
    }
}

/// Resolved stored-column inputs for one current membership or `within` predicate.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledMembershipBoundary {
    pub field: String,
    #[serde(rename = "membershipRecordType")]
    pub membership_entity: String,
    pub membership_table: String,
    pub membership_key_column: String,
    pub principal_column: String,
    pub active_column: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_column: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_hierarchy: Option<String>,
    /// The parent field of that hierarchy. No query reads it here. It makes a
    /// changed tree a changed rule for work that spans an activation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy_parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_table: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl CompiledMembershipBoundary {
    pub fn is_within(&self) -> bool {
        self.within_hierarchy.is_some()
    }

    pub fn target_fields(&self) -> Vec<&str> {
        if !self.fields.is_empty() {
            self.fields.iter().map(String::as_str).collect()
        } else {
            vec![self.field.as_str()]
        }
    }
}

/// Member-id prefix of the compiler-owned index on a reference column in
/// [`CompiledEntity::indexes`]. Authored index ids cannot contain `:`.
pub const REFERENCE_INDEX_PREFIX: &str = "reference:";

/// Member-id prefix of the compiler-owned index on the fields of a profile's
/// row boundary, followed by the record id, in [`CompiledEntity::indexes`].
/// Authored index ids cannot contain `:`.
pub const ROW_BOUNDARY_INDEX_PREFIX: &str = "row-boundary:";

/// Whether an index member is compiler-owned: it comes and goes with the
/// model, so adding or removing it needs no reviewed SQL.
#[cfg(feature = "runtime")]
pub(crate) fn compiler_owned_index(member_id: &str) -> bool {
    member_id.starts_with(REFERENCE_INDEX_PREFIX)
        || member_id.starts_with(ROW_BOUNDARY_INDEX_PREFIX)
}

/// Member-id prefix of a compiler-owned current-link index used by targeted
/// external projection refresh. Authored index ids cannot contain `:`.
pub const EXTERNAL_LINK_INDEX_PREFIX: &str = "external-link:";

/// Whether an index or a whole-table unique constraint leads with `field`,
/// so an equality match or an ordered scan on it can use a btree index. A
/// partial unique index covers only the rows its predicate admits.
pub(crate) fn leading_field_indexed(
    field: &str,
    indexes: &BTreeMap<String, Vec<String>>,
    constraints: &BTreeMap<String, crate::contract::ConstraintSource>,
) -> bool {
    indexes
        .values()
        .any(|fields| fields.first().is_some_and(|first| first == field))
        || constraints.values().any(|constraint| {
            matches!(
                constraint,
                crate::contract::ConstraintSource::Unique { fields, active_only: false, when: None, .. }
                    if fields.first().is_some_and(|first| first == field)
            )
        })
}

/// Whether a list read path can use an index leading with `field`. Beyond
/// [`leading_field_indexed`], a unique constraint scoped to exactly
/// `activeOnly: true` counts on an entity without a change request,
/// because every select policy there already requires
/// `record_lifecycle = 'active'`. A change request's select policy also
/// admits tombstoned rows, and a reference index needs whole-table coverage
/// for foreign-key checks, so neither may use this.
pub(crate) fn leading_field_indexed_for_list_finding(
    field: &str,
    indexes: &BTreeMap<String, Vec<String>>,
    constraints: &BTreeMap<String, crate::contract::ConstraintSource>,
) -> bool {
    leading_field_indexed(field, indexes, constraints) || constraints.values().any(|constraint| {
        matches!(
            constraint,
            crate::contract::ConstraintSource::Unique { fields, active_only: true, when: None, .. }
                if fields.first().is_some_and(|first| first == field)
        )
    })
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEntity {
    pub id: String,
    /// The module that declared this entity. Absent means the project root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_dataset: Option<String>,
    pub route: String,
    pub mutation_mode: MutationMode,
    pub tombstone: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub batch: Option<BatchSource>,
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_requirements: Option<crate::contract::AccessRequirementsSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<crate::contract::MembershipDeclarationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<crate::contract::HierarchyDeclarationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<AccessLogSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geojson: Option<CompiledGeoJsonBinding>,
    pub physical_table: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporal: Option<CompiledTemporal>,
    pub canonical_id: CompiledLogicalField,
    pub stored_fields: Vec<CompiledStoredField>,
    pub derived_fields: BTreeMap<String, CompiledDerivedField>,
    pub derived_relations: BTreeMap<String, CompiledDerivedRelation>,
    pub source_relation: CompiledSourceRelation,
    #[serde(rename = "lookups")]
    pub selector_profiles: BTreeMap<String, CompiledSelectorProfile>,
    /// Write-once file slots keyed by slot id.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attachments: BTreeMap<String, CompiledRecordAttachmentSlot>,
    /// Root-enabled autonomous timers keyed by their stable identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub timers: BTreeMap<String, CompiledTimer>,
    pub read_paths: BTreeMap<String, CompiledReadPath>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub relationships: BTreeMap<String, CompiledRelationship>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub change_control: Option<CompiledChangeControl>,
    pub fields: BTreeMap<String, CompiledField>,
    #[serde(deserialize_with = "deserialize_compiled_constraints")]
    pub constraints: BTreeMap<String, ConstraintSource>,
    pub indexes: BTreeMap<String, Vec<String>>,
    pub access_profiles: BTreeMap<String, AccessProfileSource>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub membership_boundaries: BTreeMap<String, Vec<CompiledMembershipBoundary>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_record: Option<CompiledConsentRecord>,
    /// The consent checks of each gated profile, ANDed.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub consent_requirements: BTreeMap<String, Vec<CompiledConsentRequirement>>,
    #[serde(with = "crate::contract::presentation::compiled_hooks")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BTreeMap<String, crate::contract::presentation::CompiledDisplay<HookSource>>"
        )
    )]
    pub hooks: BTreeMap<String, HookSource>,
    /// Rules that withhold the record, its history or named fields from the
    /// profiles they do not exempt, in authored order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disclosure_conditions: Vec<CompiledDisclosureCondition>,
    /// Which module contributed each id in this entity's id-keyed
    /// collections. An id absent from a map was contributed by the project
    /// root. Two modules can never declare the same id (every level is a
    /// compile error), so this is exactly one contributing module per id,
    /// never a list.
    #[serde(default, skip_serializing_if = "CompiledEntityModuleOrigins::is_empty")]
    pub module_origins: CompiledEntityModuleOrigins,
    pub api_name: String,
    pub display: crate::contract::DisplaySource,
    /// Presentation-only purpose and group; excluded from every execution
    /// identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grouping: Option<CompiledGrouping>,
    /// The resolved event record descriptor; excluded from every execution
    /// identity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_record: Option<CompiledEventRecord>,
    /// The stored fields an external view links from. A value written to one
    /// is a link key sent to a source, so it must satisfy the same rule as at
    /// send time.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub external_link_fields: BTreeSet<String>,
    pub definition_revision: String,
}

impl CompiledEntity {
    /// Remove the texts people see. They change no rule and grant nothing.
    pub(crate) fn clear_presentation(&mut self) {
        self.display = Default::default();
        self.grouping = None;
        if let Some(event) = &mut self.event_record {
            event.label.clear();
            for role in event.subjects.iter_mut().chain(&mut event.sources) {
                role.label = None;
            }
        }
        for field in self.fields.values_mut() {
            field.display = Default::default();
        }
        for field in self.derived_fields.values_mut() {
            field.display = Default::default();
        }
        for hook in self.hooks.values_mut() {
            hook.label = None;
            hook.description = None;
        }
    }
}

fn deserialize_compiled_constraints<'de, D>(
    deserializer: D,
) -> Result<BTreeMap<String, ConstraintSource>, D::Error>
where
    D: Deserializer<'de>,
{
    BTreeMap::<String, Value>::deserialize(deserializer)?
        .into_iter()
        .map(|(key, mut value)| {
            let Some(field) = key.strip_prefix(GENERATED_IDENTIFIER_CONSTRAINT_PREFIX) else {
                return serde_json::from_value(value)
                    .map(|constraint| (key, constraint))
                    .map_err(D::Error::custom);
            };
            if value.get("when").is_some() {
                return Err(D::Error::custom("invalid generated identifier constraint"));
            }
            let id = value
                .get_mut("id")
                .filter(|id| id.as_str() == Some(key.as_str()))
                .ok_or_else(|| D::Error::custom("generated constraint ID must match its key"))?;
            // The authored decoder checks the field's LocalId. Restore the exact
            // compiler-owned ID after checking the generated constraint's shape.
            *id = Value::String(field.to_owned());
            let mut constraint = serde_json::from_value(value).map_err(D::Error::custom)?;
            match &mut constraint {
                ConstraintSource::Unique {
                    id,
                    fields,
                    active_only: false,
                    when: None,
                } if fields.last().is_some_and(|last| last == field) => {
                    *id = Some(key.clone());
                }
                _ => return Err(D::Error::custom("invalid generated identifier constraint")),
            }
            Ok((key, constraint))
        })
        .collect()
}

/// One compiled disclosure condition. Its literals are type-checked against
/// the record type's fields.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledDisclosureCondition {
    pub id: String,
    /// Unified predicate over the record's current values.
    pub when: registry_platform_predicate::PredicateExpr,
    pub withhold: DisclosureWithhold,
    /// The access profiles the condition never applies to.
    pub exempt_profiles: BTreeSet<String>,
}

/// What a matching condition withholds.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosureWithhold {
    /// The whole record behaves as absent.
    Record,
    /// Every revision and snapshot of the record behaves as absent.
    History,
    /// The named field identifiers are omitted from reads and history.
    Fields(BTreeSet<String>),
}

/// The authored purpose and group of a Record or Action.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledGrouping {
    pub purpose: Option<crate::contract::DisplayPurpose>,
    pub group: Option<String>,
}

/// The descriptor version this compiler emits.
pub const EVENT_RECORD_DESCRIPTOR_VERSION: u64 = 1;

/// A record type's event record mapping with every field resolved once. The
/// serialized form is the descriptor shown in the model explanation; runtime
/// metadata filters it per caller.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventRecord {
    pub descriptor_version: u64,
    pub label: String,
    pub subjects: Vec<CompiledEventRecordRole>,
    pub summary: Option<CompiledEventRecordField>,
    pub occurred_at: Option<CompiledEventRecordTime>,
    pub effective: Option<CompiledEventRecordTime>,
    pub sources: Vec<CompiledEventRecordRole>,
    pub correction: Option<CompiledEventRecordCorrection>,
    pub source_event_id: Option<CompiledSourceEventId>,
    pub recorded_time: CompiledRecordedTime,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventRecordRole {
    pub role: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    pub kind: EventRecordRoleKind,
    /// The namespace of an external identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    pub field: CompiledEventRecordField,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventRecordRoleKind {
    /// A reference to a record of this registry.
    Native,
    /// An opaque identifier owned by another system; never resolved.
    External,
}

/// A stored field named by id and by its API name.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventRecordField {
    pub id: String,
    pub api_name: String,
    #[serde(rename = "type")]
    pub value_type: EventRecordValueType,
    /// The record type a `reference` field points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
}

/// The field types an event record role can map.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventRecordValueType {
    Reference,
    String,
    Text,
    Date,
    Timestamp,
    Uuid,
    VocabularyCode,
}

impl EventRecordValueType {
    /// The field type's kebab-case name, as authored.
    pub fn name(self) -> &'static str {
        match self {
            Self::Reference => "reference",
            Self::String => "string",
            Self::Text => "text",
            Self::Date => "date",
            Self::Timestamp => "timestamp",
            Self::Uuid => "uuid",
            Self::VocabularyCode => "vocabulary-code",
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum CompiledEventRecordTime {
    Point {
        at: CompiledEventRecordField,
    },
    Interval {
        meaning: crate::contract::IntervalMeaning,
        start: CompiledEventRecordField,
        /// Absent for an open-ended span.
        end: Option<CompiledEventRecordField>,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventRecordCorrection {
    pub relation: crate::contract::CorrectionRelation,
    pub field: CompiledEventRecordField,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledSourceEventId {
    pub field: CompiledEventRecordField,
    pub namespace: Option<String>,
    pub namespace_field: Option<CompiledEventRecordField>,
    pub duplicates: crate::contract::DuplicatePolicy,
    pub constraint: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRecordedTime {
    pub source: RecordedTimeSource,
}

/// Recorded time is never authored; it is read from native record history.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RecordedTimeSource {
    /// The creation time of the record's first revision.
    CreationRevision,
}

impl CompiledEntity {
    /// The fields whose values the server generates on create.
    pub fn generated_fields(&self) -> impl Iterator<Item = &CompiledField> {
        self.fields
            .values()
            .filter(|field| field.generate.is_some())
    }

    /// Generated values and every field that partitions their namespace are
    /// immutable after create. Action compilation, Proposal preparation, and
    /// direct mutation admission share this predicate so work cannot freeze
    /// only to fail later at apply.
    pub fn is_generated_identifier_immutable(&self, field_id: &str) -> bool {
        self.fields
            .get(field_id)
            .is_some_and(|field| field.generate.is_some())
            || self.generated_fields().any(|field| {
                field.generate.as_ref().is_some_and(|generation| {
                    generation.scope.iter().any(|scope| scope == field_id)
                })
            })
    }

    /// Resolve a field's public API name from its logical identifier across
    /// stored fields, derived fields, and the canonical record identifier.
    pub(crate) fn api_field_name(&self, field_id: &str) -> Option<&str> {
        self.stored_fields
            .iter()
            .find(|field| field.logical.id == field_id)
            .map(|field| field.logical.api_name.as_str())
            .or_else(|| {
                self.derived_fields
                    .get(field_id)
                    .map(|field| field.logical.api_name.as_str())
            })
            .or_else(|| {
                (self.canonical_id.id == field_id).then_some(self.canonical_id.api_name.as_str())
            })
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRelationship {
    pub name: String,
    #[serde(rename = "sourceRecordType")]
    pub source_entity_id: String,
    #[serde(rename = "targetRecordType")]
    pub target_entity_id: String,
    pub field_id: String,
    pub cardinality: RelationshipCardinality,
    pub inverse: bool,
    pub inverse_name: Option<String>,
    pub read_path: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelationshipCardinality {
    One,
    OptionalOne,
    Many,
}

/// Per-collection module provenance for one [`CompiledEntity`]. See
/// [`CompiledEntity::module_origins`].
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEntityModuleOrigins {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fields: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub constraints: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub hooks: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub derived_relations: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub indexes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub access_profiles: BTreeMap<String, String>,
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        rename = "lookups"
    )]
    pub selector_profiles: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub timers: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub read_paths: BTreeMap<String, String>,
}

impl CompiledEntityModuleOrigins {
    pub fn is_empty(&self) -> bool {
        self.fields.is_empty()
            && self.constraints.is_empty()
            && self.hooks.is_empty()
            && self.derived_relations.is_empty()
            && self.indexes.is_empty()
            && self.access_profiles.is_empty()
            && self.selector_profiles.is_empty()
            && self.timers.is_empty()
            && self.read_paths.is_empty()
    }
}

/// One root-enabled Record timer with its complete current-policy authority.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledTimer {
    #[serde(rename = "recordType")]
    pub record_type: String,
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    pub at: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rearm_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<CompiledTimerPredicate>,
    pub invoke: String,
    pub input: BTreeMap<String, CompiledTimerInput>,
    /// Fields whose material tuple creates, supersedes, or cancels a generation.
    pub control_fields: BTreeSet<String>,
    /// Current fields that hold or release an unfinished generation without
    /// changing its business identity.
    pub predicate_fields: BTreeSet<String>,
    /// Current stored facts whose values shape a pending execution without rearming it.
    pub effect_input_fields: BTreeSet<String>,
    pub action_revision: String,
    pub system_grant: CompiledSystemApplyGrant,
    /// Compiled delivery identifiers whose definitions, all but their retry
    /// schedule, are covered by this timer revision because the invoked Action
    /// may produce their trigger.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub event_deliveries: Vec<String>,
    pub definition_revision: String,
}

/// Compiled predicate over the locked current anchor image.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledTimerPredicate {
    pub expr: registry_platform_predicate::PredicateExpr,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub field_types: BTreeMap<String, FieldTypeSource>,
}

impl CompiledTimerPredicate {
    /// A missing, null, or unequal current field holds the same pending generation.
    #[must_use]
    pub fn matches(&self, record: &serde_json::Map<String, serde_json::Value>) -> bool {
        let subject_types = self
            .field_types
            .iter()
            .map(|(k, v)| (k.clone(), crate::predicate::breg_neutral_type(v)))
            .collect();
        registry_platform_predicate::evaluate_expr(
            &self.expr,
            &subject_types,
            record,
            &registry_platform_predicate::EvalContext::empty(),
        )
    }
}

/// One complete value mapping into an ordinary Action input.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum CompiledTimerInput {
    RecordId,
    Field { field: String },
    Timer { value: CompiledTimerValue },
    Literal { value: serde_json::Value },
}

/// Runtime-owned facts supplied by the timer executor.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledTimerValue {
    OccurrenceId,
    DueAt,
}

/// Governed catalogue projection with every resource reference resolved once.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestProjection {
    pub canonical_base_iri: String,
    pub access_profile: String,
    pub classification_ceiling: Classification,
    pub catalog: ManifestProjectionCatalogSource,
    pub authorities: BTreeMap<String, CompiledManifestAuthority>,
    pub public_services: BTreeMap<String, CompiledManifestPublicService>,
    pub datasets: BTreeMap<String, CompiledManifestDataset>,
    pub data_services: BTreeMap<String, CompiledManifestDataService>,
    pub distributions: BTreeMap<String, CompiledManifestDistribution>,
    pub entity_datasets: BTreeMap<String, String>,
    pub entities: Vec<ManifestProjectionEntitySource>,
    pub vocabularies: Vec<ManifestProjectionVocabularySource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestAuthority {
    pub id: String,
    pub iri: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authority_type: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestPublicService {
    pub source: ManifestProjectionPublicServiceSource,
    pub iri: String,
    pub competent_authority: String,
    pub produces: BTreeSet<String>,
    pub data_services: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestDataset {
    pub source: ManifestProjectionDatasetSource,
    pub iri: String,
    pub effective_access_profile: String,
    pub effective_classification_ceiling: Classification,
    pub entities: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestDataService {
    pub source: ManifestProjectionDataServiceSource,
    pub iri: String,
    pub serves_datasets: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledManifestDistribution {
    pub source: ManifestProjectionDistributionSource,
    pub iri: String,
    pub dataset: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub access_service: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledGeoJsonBinding {
    pub geometry_field: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledTemporal {
    pub start_field: String,
    /// The field that closes the interval: the exclusive end, or the
    /// inclusive last day when `last_day` is set.
    pub end_field: String,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub last_day: bool,
}

impl CompiledTemporal {
    /// The compiled interval, when the source names exactly one closing field.
    pub fn from_source(source: &TemporalSource) -> Option<Self> {
        Some(Self {
            start_field: source.start_field.clone(),
            end_field: source.closing_field()?.to_owned(),
            last_day: source.last_day_field.is_some(),
        })
    }

    /// How a value compares with the closing field while the interval is in
    /// force: strictly before an exclusive end, on or before a last day.
    pub fn closing_operator(&self) -> &'static str {
        if self.last_day {
            "<="
        } else {
            "<"
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum HttpMethod {
    Delete,
    Get,
    Patch,
    Post,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRoute {
    pub id: String,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub method: HttpMethod,
    pub path: String,
    pub operation: Operation,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub query_kind: Option<CompiledQueryKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision_kind: Option<CompiledRevisionKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_records: Option<u16>,
    pub access_profiles: Vec<String>,
    /// Absent when callers must explicitly select among multiple eligible profiles.
    pub default_access_profile: Option<String>,
}

impl CompiledRoute {
    pub(crate) fn batch_get_path(&self) -> Option<String> {
        (self.operation == Operation::Get)
            .then(|| self.path.strip_suffix("/{record_id}"))
            .flatten()
            .map(|collection| format!("{collection}:get"))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRouteInventory {
    pub routes: Vec<CompiledRoute>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventDelivery {
    pub id: String,
    pub owner: CompiledEventOwner,
    pub event_id: String,
    /// The bound destination this delivery is sent to. Present for the `url`
    /// handler kind and absent for a local kind, which is sent nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub destination_id: Option<String>,
    /// The reviewed program this delivery runs in the post-commit worker.
    /// Present for the `rhai` handler kind and absent for `url`,
    /// which holds no program. Exactly one of this and `destination_id` is
    /// present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<CompiledHookHandler>,
    pub projection_fields: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub when: Option<EventConditionSource>,
    /// The access profile a proposal from this hook is applied under, carried
    /// opaquely from the declaration. Absent for a non-proposing hook.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    pub classification_ceiling: Classification,
    pub data_schema: String,
    pub data_schema_fingerprint: String,
    pub data_schema_artifact_path: String,
    pub authentication_profile: HookAuthenticationProfile,
    pub delivery_mode: CompiledHookDeliveryMode,
    pub retry_profile: CompiledHookRetryProfile,
    pub attempt_timeout_ms: u32,
    pub initial_backoff_ms: u32,
    pub maximum_backoff_ms: u32,
    /// Fixed V1 exponential multiplier. Runtime configuration may only tighten
    /// the resulting delays.
    pub exponential_backoff_multiplier: u8,
    pub maximum_attempts: u8,
    pub retry_delays_ms: Vec<u32>,
    /// Compiler-proved upper bound for the canonical projected JSON body.
    pub maximum_payload_bytes: u32,
    pub dead_letter: HookDeadLetterMode,
    pub operator_replay: bool,
}

/// The [`CompiledEventDelivery::id`] of the hook `hook_id` of a Record type.
pub(crate) fn record_type_delivery_id(record_type: &str, hook_id: &str) -> String {
    format!("events.{record_type}.{hook_id}.webhook")
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum CompiledEventOwner {
    RecordType {
        record_type: String,
        trigger: crate::contract::EventTrigger,
    },
    ProposalAction {
        action: String,
    },
    StatisticalDataset {
        dataset: String,
    },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompiledProposalHook {
    pub id: String,
    #[serde(
        default,
        skip_serializing_if = "crate::contract::PresentationSource::is_empty"
    )]
    pub display: crate::contract::PresentationSource,
    pub transitions: BTreeSet<crate::contract::ProposalEventTransition>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handler: Option<CompiledHookHandler>,
}

impl CompiledEventDelivery {
    /// The handler kind this delivery binds, read from the one of the two
    /// bindings it carries.
    #[must_use]
    pub fn handler_kind(&self) -> HookHandlerKind {
        self.handler
            .as_ref()
            .map_or(HookHandlerKind::Url, |handler| handler.kind.shared())
    }

    /// The delivery row's handler identity digest: the destination binding
    /// digest for the `url` kind, and the reviewed program's digest for a
    /// local kind.
    #[must_use]
    pub fn handler_digest(&self) -> Option<&str> {
        self.handler.as_ref().map(|handler| handler.digest.as_str())
    }
}

/// The compiled backend tag of a local hook handler. The engine holds the
/// reviewed program and runs it in the post-commit worker, so a local kind
/// binds no destination and sends nothing.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledHookHandlerKind {
    Rhai,
}

impl CompiledHookHandlerKind {
    /// The shared handler-kind spelling the delivery row stores.
    #[must_use]
    pub const fn shared(self) -> HookHandlerKind {
        match self {
            Self::Rhai => HookHandlerKind::Rhai,
        }
    }
}

/// The reviewed local program one hook delivery runs.
///
/// `digest` is the delivery row's handler identity. A retained delivery runs
/// exactly the program it was captured under, or it is refused: the worker
/// compares this value against the digest the row recorded, the way it
/// compares a destination's binding digest for the `url` kind.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledHookHandler {
    pub kind: CompiledHookHandlerKind,
    pub abi: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_module: Option<String>,
    /// The script or module path, project-local.
    #[serde(skip)]
    pub source_path: String,
    /// `sha256:<hex>` over the reviewed bytes.
    pub digest: String,
    /// The reviewed bytes, rederived when the package is loaded.
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledHookDeliveryMode {
    AfterCommit,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledHookRetryProfile {
    RegistryV1,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledEventDeliveryInventory {
    pub deliveries: Vec<CompiledEventDelivery>,
}

/// Conservative, non-pageable bound for one record's newest revision entries.
pub const MAX_REVISION_HISTORY_RECORDS: u16 = 100;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledRevisionKind {
    List,
    Detail,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAccessEntry {
    #[serde(default)]
    pub route_id: String,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub operation: Operation,
    pub profile_ids: BTreeSet<String>,
    pub default_profile_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAccessInventory {
    pub entries: Vec<CompiledAccessEntry>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mandate_checks: Vec<CompiledMandateCheck>,
}

/// Caller requirements and membership sources for a service permission independent of Record grants.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledMandateCheck {
    pub profile: AccessProfileSource,
    pub sources: BTreeSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledMetadataEntry {
    pub route_id: String,
    pub operation: Operation,
    pub access_profile: String,
    #[serde(rename = "responseRecordType")]
    pub response_entity_id: String,
    pub readable_fields: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub provenance_fields: Vec<ProvenanceFieldSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledMetadataEntity {
    pub id: String,
    pub route: String,
    pub schema_path: String,
    pub entries: Vec<CompiledMetadataEntry>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledMetadataInventory {
    pub registry_id: String,
    pub version: String,
    #[serde(rename = "recordTypes")]
    pub entities: Vec<CompiledMetadataEntity>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledQueryKind {
    List,
    Current,
    AsOf,
    Snapshot,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledQueryFilterOperator {
    Equals,
    In,
    Range,
    IsNull,
    IsNotNull,
    Prefix,
    Contains,
    Within,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledQuerySortDirection {
    Asc,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledQueryFilterField {
    pub field: String,
    pub operators: Vec<CompiledQueryFilterOperator>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledQuerySortField {
    pub field: String,
    pub directions: Vec<CompiledQuerySortDirection>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledQueryTemporalBinding {
    pub start_field: String,
    pub end_field: String,
    pub value_kind: CompiledQueryTemporalValueKind,
    pub semantics: CompiledQueryTemporalSemantics,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledQueryTemporalValueKind {
    Date,
    Timestamp,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CompiledQueryTemporalSemantics {
    StartInclusiveEndExclusive,
    StartInclusiveLastDayInclusive,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledQueryOperation {
    pub id: String,
    pub route_id: String,
    #[serde(rename = "recordType")]
    pub entity_id: String,
    pub profile_id: String,
    pub kind: CompiledQueryKind,
    pub max_page_size: u16,
    pub projection_fields: Vec<String>,
    pub filter_fields: Vec<CompiledQueryFilterField>,
    pub sort_fields: Vec<CompiledQuerySortField>,
    /// Alternative field sets a list must pin with top-level equality
    /// filters. Empty when the grant requires no search criteria.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_filters: Vec<CompiledRequiredFilter>,
    #[serde(default)]
    pub allow_count: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selector_fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_path: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub processing_fields: Vec<String>,
    pub stable_tie_breaker: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spatial: Option<CompiledSpatialQueryCapability>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub temporal: Option<CompiledQueryTemporalBinding>,
}

/// A compiled search alternative. A fields-only entry keeps the list shape
/// used by existing package inventories.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields, rename_all_fields = "camelCase")]
pub enum CompiledRequiredFilter {
    Fields(Vec<String>),
    MinimumLength {
        fields: Vec<String>,
        #[serde(
            deserialize_with = "crate::contract::bounded_u32::<_, 1, { crate::contract::MAX_REQUIRED_FILTER_MINIMUM_LENGTH }>"
        )]
        minimum_length: u32,
    },
}

/// One required-filter alternative projected to API field names for metadata,
/// `x-registry-queryProfiles`, OpenAPI Problem examples, and live
/// `400 query.filter-required` Problem responses.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct RequiredFilterAlternative {
    pub fields: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_length: Option<u32>,
}

/// Project compiled required-filter alternatives to the API field names
/// callers write in `$filter`, keeping each alternative's optional
/// `minimumLength`.
pub(crate) fn project_required_filters(
    alternatives: &[CompiledRequiredFilter],
    entity: &CompiledEntity,
) -> Vec<RequiredFilterAlternative> {
    alternatives
        .iter()
        .map(|alternative| RequiredFilterAlternative {
            fields: alternative
                .fields()
                .iter()
                .map(|field_id| {
                    entity
                        .api_field_name(field_id)
                        .map_or_else(|| field_id.clone(), str::to_owned)
                })
                .collect(),
            minimum_length: alternative.minimum_length(),
        })
        .collect()
}

impl CompiledRequiredFilter {
    pub fn fields(&self) -> &[String] {
        match self {
            Self::Fields(fields) | Self::MinimumLength { fields, .. } => fields,
        }
    }

    pub fn minimum_length(&self) -> Option<u32> {
        match self {
            Self::Fields(_) => None,
            Self::MinimumLength { minimum_length, .. } => Some(*minimum_length),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledSpatialQueryCapability {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbox: Option<CompiledBboxQueryCapability>,
}

impl CompiledQueryOperation {
    /// Stable QGIS collection identity for one direct spatial grant. Logical
    /// identifiers cannot contain dots, so the entity/profile pair is unambiguous.
    pub fn gis_collection_id(&self) -> Option<String> {
        (self.kind == CompiledQueryKind::List
            && self.read_path.is_none()
            && self
                .spatial
                .as_ref()
                .and_then(|spatial| spatial.bbox.as_ref())
                .is_some())
        .then(|| format!("{}.{}", self.entity_id, self.profile_id))
    }

    /// The required filter alternatives projected to the API field names of
    /// `entity`, the record type the operation answers with, retaining any
    /// `minimumLength` bound.
    pub(crate) fn projected_required_filters(
        &self,
        entity: &CompiledEntity,
    ) -> Vec<RequiredFilterAlternative> {
        project_required_filters(&self.required_filters, entity)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledBboxQueryCapability {
    pub geometry_field: String,
    pub maximum_longitude_span_degrees: serde_json::Number,
    pub maximum_latitude_span_degrees: serde_json::Number,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledQueryInventory {
    pub operations: Vec<CompiledQueryOperation>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledModuleIdentity {
    pub id: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub digest: Option<String>,
}

/// Presentation of a project access profile, including profiles with no grants.
/// The identifier remains the sole identity used by authorization.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledAccessProfileDisplay {
    pub id: String,
    pub display: crate::contract::PresentationSource,
}

/// Immutable result consumed by runtime, migration, and authoring surfaces.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledRegistry {
    registry_id: String,
    version: String,
    default_language: String,
    #[serde(default, skip_serializing_if = "display_is_empty")]
    display: crate::contract::DisplaySource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    review_authorities: Vec<crate::contract::ReviewAuthoritySource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    datasets: Vec<crate::contract::DatasetSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    access_profile_displays: Vec<CompiledAccessProfileDisplay>,
    package: Option<PackageIdentitySource>,
    manifest_projection: Option<CompiledManifestProjection>,
    module_order: Vec<String>,
    module_closure: Vec<CompiledModuleIdentity>,
    entities: BTreeMap<String, CompiledEntity>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    statistical_datasets: BTreeMap<String, CompiledStatisticalDataset>,
    #[serde(
        default,
        skip_serializing_if = "crate::external_views::CompiledExternalViews::is_empty"
    )]
    external_views: crate::external_views::CompiledExternalViews,
    physical_names: PhysicalNameInventory,
    action_inventory: CompiledActionInventory,
    route_inventory: CompiledRouteInventory,
    access_inventory: CompiledAccessInventory,
    metadata_inventory: CompiledMetadataInventory,
    query_inventory: CompiledQueryInventory,
    event_delivery_inventory: CompiledEventDeliveryInventory,
    #[serde(default, skip_serializing_if = "CompiledRecipients::is_empty")]
    recipients: CompiledRecipients,
    ddl: DdlInventory,
    artifacts: GeneratedArtifacts,
    findings: Vec<Diagnostic>,
    revision: String,
}

impl CompiledRegistry {
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        registry_id: String,
        version: String,
        default_language: String,
        display: crate::contract::DisplaySource,
        timezone: Option<String>,
        review_authorities: Vec<crate::contract::ReviewAuthoritySource>,
        datasets: Vec<crate::contract::DatasetSource>,
        access_profile_displays: Vec<CompiledAccessProfileDisplay>,
        package: Option<PackageIdentitySource>,
        manifest_projection: Option<CompiledManifestProjection>,
        module_order: Vec<String>,
        module_closure: Vec<CompiledModuleIdentity>,
        entities: BTreeMap<String, CompiledEntity>,
        statistical_datasets: BTreeMap<String, CompiledStatisticalDataset>,
        external_views: crate::external_views::CompiledExternalViews,
        physical_names: PhysicalNameInventory,
        action_inventory: CompiledActionInventory,
        route_inventory: CompiledRouteInventory,
        access_inventory: CompiledAccessInventory,
        metadata_inventory: CompiledMetadataInventory,
        query_inventory: CompiledQueryInventory,
        event_delivery_inventory: CompiledEventDeliveryInventory,
        recipients: CompiledRecipients,
        ddl: DdlInventory,
        artifacts: GeneratedArtifacts,
        findings: Vec<Diagnostic>,
        revision: String,
    ) -> Self {
        Self {
            registry_id,
            version,
            default_language,
            display,
            timezone,
            review_authorities,
            datasets,
            access_profile_displays,
            package,
            manifest_projection,
            module_order,
            module_closure,
            entities,
            statistical_datasets,
            external_views,
            physical_names,
            action_inventory,
            route_inventory,
            access_inventory,
            metadata_inventory,
            query_inventory,
            event_delivery_inventory,
            recipients,
            ddl,
            artifacts,
            findings,
            revision,
        }
    }

    /// This registry with the schema-bearing inventories of a retained
    /// migration baseline. Its entities, physical names, actions and mandate
    /// grants determine generated DDL, and its External Views determine whether
    /// the catalog includes indexed projection storage. Its statistical
    /// datasets and list filters determine grants of the row policy roles. A
    /// successor plan is computed from the baseline, so this is the schema the
    /// plan runs over, even when the predecessor's sources compile to more
    /// engine-owned objects under this compiler.
    #[cfg(feature = "runtime")]
    pub fn with_migration_baseline_schema(
        &self,
        baseline: &crate::package::CompiledRegistryMigrationBaseline,
    ) -> Self {
        Self {
            entities: baseline.entities.clone(),
            statistical_datasets: baseline.statistical_datasets.clone(),
            external_views: baseline.external_views.clone(),
            physical_names: baseline.physical_names.clone(),
            action_inventory: baseline.actions.clone(),
            query_inventory: baseline.queries.clone(),
            access_inventory: CompiledAccessInventory {
                mandate_checks: baseline.access.mandate_checks.clone(),
                entries: self.access_inventory.entries.clone(),
            },
            ddl: baseline.generated_ddl(),
            ..self.clone()
        }
    }

    pub fn registry_id(&self) -> &str {
        &self.registry_id
    }

    pub fn version(&self) -> &str {
        &self.version
    }

    pub fn display(&self) -> &crate::contract::DisplaySource {
        &self.display
    }

    /// The IANA time zone the registry answers "today" in, when declared.
    pub fn timezone(&self) -> Option<&str> {
        self.timezone.as_deref()
    }

    /// The registry's calendar date at `now`. Check refuses a project that
    /// answers "today" without a time zone, so a site that asks for the date
    /// of a registry without one is a defect: it is logged and refused, never
    /// answered with a UTC date.
    pub fn local_date(
        &self,
        now: chrono::DateTime<chrono::Utc>,
    ) -> Result<chrono::NaiveDate, registry_platform_calendar::CalendarEvaluationError> {
        let Some(timezone) = self.timezone.as_deref() else {
            #[cfg(feature = "runtime")]
            tracing::error!(
                registry = %self.registry_id,
                "a site asked for today's date but the registry declares no time zone; check should have refused it"
            );
            return Err(registry_platform_calendar::CalendarEvaluationError::InvalidTimezone);
        };
        registry_platform_calendar::local_date(now, timezone)
    }

    /// [`Self::local_date`] at an instant held as a `time` value.
    pub fn local_date_at(
        &self,
        now: time::OffsetDateTime,
    ) -> Result<chrono::NaiveDate, registry_platform_calendar::CalendarEvaluationError> {
        let now = chrono::DateTime::from_timestamp(now.unix_timestamp(), now.nanosecond())
            .ok_or(registry_platform_calendar::CalendarEvaluationError::Overflow)?;
        self.local_date(now)
    }

    pub fn review_authorities(&self) -> &[crate::contract::ReviewAuthoritySource] {
        &self.review_authorities
    }

    pub fn datasets(&self) -> &[crate::contract::DatasetSource] {
        &self.datasets
    }

    pub fn access_profile_displays(&self) -> &[CompiledAccessProfileDisplay] {
        &self.access_profile_displays
    }

    pub fn package(&self) -> Option<&PackageIdentitySource> {
        self.package.as_ref()
    }

    pub fn manifest_projection(&self) -> Option<&CompiledManifestProjection> {
        self.manifest_projection.as_ref()
    }

    pub fn module_order(&self) -> &[String] {
        &self.module_order
    }

    pub fn module_closure(&self) -> &[CompiledModuleIdentity] {
        &self.module_closure
    }

    pub fn entities(&self) -> &BTreeMap<String, CompiledEntity> {
        &self.entities
    }

    /// Every enabled timer in stable Record-type and timer-id order.
    pub fn timers(&self) -> impl Iterator<Item = (&str, &CompiledTimer)> {
        self.entities.iter().flat_map(|(record_type, entity)| {
            entity
                .timers
                .values()
                .map(move |timer| (record_type.as_str(), timer))
        })
    }

    pub fn external_views(&self) -> &crate::external_views::CompiledExternalViews {
        &self.external_views
    }

    pub fn statistical_datasets(&self) -> &BTreeMap<String, CompiledStatisticalDataset> {
        &self.statistical_datasets
    }

    pub fn physical_names(&self) -> &PhysicalNameInventory {
        &self.physical_names
    }

    pub fn actions(&self) -> &CompiledActionInventory {
        &self.action_inventory
    }

    pub fn routes(&self) -> &CompiledRouteInventory {
        &self.route_inventory
    }

    pub fn access(&self) -> &CompiledAccessInventory {
        &self.access_inventory
    }

    pub fn metadata(&self) -> &CompiledMetadataInventory {
        &self.metadata_inventory
    }

    pub fn queries(&self) -> &CompiledQueryInventory {
        &self.query_inventory
    }

    pub fn event_deliveries(&self) -> &CompiledEventDeliveryInventory {
        &self.event_delivery_inventory
    }

    pub fn recipients(&self) -> &CompiledRecipients {
        &self.recipients
    }

    pub fn ddl(&self) -> &DdlInventory {
        &self.ddl
    }

    pub fn artifacts(&self) -> &GeneratedArtifacts {
        &self.artifacts
    }

    pub fn findings(&self) -> &[Diagnostic] {
        &self.findings
    }

    pub fn revision(&self) -> &str {
        &self.revision
    }

    /// Whether the registries differ in a part that can matter for access and
    /// that [`crate::access_comparison`] does not classify. A name, a
    /// description, a version or a source revision gives nobody access.
    ///
    /// This takes the registry apart by name, so a new field does not compile
    /// here until it is compared, or has a reason why a change of it shows in
    /// the access comparison or in another part.
    pub fn differs_outside_access(&self, other: &Self) -> bool {
        fn parts(registry: &CompiledRegistry) -> impl PartialEq + '_ {
            let CompiledRegistry {
                registry_id,
                // These name an edition of the files and give no access.
                version: _,
                package: _,
                // The labels below are written in this language.
                default_language: _,
                display: _,
                access_profile_displays: _,
                timezone,
                review_authorities,
                datasets,
                manifest_projection,
                // Where the parts come from. What a module declares is in them.
                module_order: _,
                module_closure: _,
                entities,
                statistical_datasets,
                external_views,
                physical_names,
                action_inventory:
                    CompiledActionInventory {
                        actions,
                        routes,
                        access,
                    },
                // Follows from the Record types and their access profiles.
                route_inventory: _,
                access_inventory:
                    CompiledAccessInventory {
                        // Follow from the access profiles of the Record types.
                        entries: _,
                        mandate_checks,
                    },
                // Follows from the Record types, routes and access entries.
                metadata_inventory: _,
                // Follows from the Record types and their access profiles.
                query_inventory: _,
                event_delivery_inventory,
                // The access comparison classifies the recipients.
                recipients: _,
                // Follows from the Record types, physical names, Actions and
                // mandate checks.
                ddl: _,
                // The files made from all other parts.
                artifacts: _,
                // Remarks of the compiler for the author.
                findings: _,
                // A digest of the files.
                revision: _,
            } = registry;
            let review_authorities = review_authorities
                .iter()
                .map(|authority| (&authority.id, &authority.protocol))
                .collect::<Vec<_>>();
            let datasets = datasets
                .iter()
                .map(|dataset| &dataset.id)
                .collect::<Vec<_>>();
            // The other members are the words and links of the catalogue.
            let manifest_projection = manifest_projection.as_ref().map(|projection| {
                let datasets = projection
                    .datasets
                    .iter()
                    .map(|(id, dataset)| {
                        (
                            id,
                            &dataset.effective_access_profile,
                            dataset.effective_classification_ceiling,
                            &dataset.entities,
                        )
                    })
                    .collect::<Vec<_>>();
                (
                    &projection.access_profile,
                    projection.classification_ceiling,
                    datasets,
                    &projection.entity_datasets,
                )
            });
            let mut entities = entities.clone();
            for entity in entities.values_mut() {
                entity.clear_presentation();
                // The access comparison classifies these two.
                entity.access_profiles.clear();
                entity.consent_record = None;
                // These follow from the access profiles.
                entity.membership_boundaries.clear();
                entity.consent_requirements.clear();
            }
            let mut statistical_datasets = statistical_datasets.clone();
            for dataset in statistical_datasets.values_mut() {
                dataset.clear_presentation();
            }
            let mut external_views = external_views.clone();
            external_views.clear_presentation();
            let mut actions = actions.clone();
            for action in &mut actions {
                action.clear_presentation();
            }
            (
                (registry_id, timezone, review_authorities),
                (datasets, manifest_projection),
                (entities, statistical_datasets, external_views),
                (physical_names, actions, routes, access, mandate_checks),
                event_delivery_inventory,
            )
        }
        parts(self) != parts(other)
    }

    /// The parts of this registry that stand in its effective model.
    ///
    /// `member_coverage` reads the effective model of a package. This takes the
    /// registry apart by name, so a new field does not compile here until it
    /// stands in the effective model, or has a reason why the coverage does not
    /// need it there.
    #[cfg(test)]
    pub(crate) fn effective_model(&self) -> crate::artifacts::EffectiveModel<'_> {
        let Self {
            registry_id,
            version,
            default_language,
            display,
            timezone,
            review_authorities,
            datasets,
            access_profile_displays,
            // Only the revision of the source. It names the package and allows
            // nothing.
            package: _,
            manifest_projection,
            module_order,
            module_closure,
            entities,
            statistical_datasets,
            external_views,
            physical_names,
            action_inventory,
            // Follows from the Record types and their access profiles. A test
            // also requires a rehearsal request for each kind of route.
            route_inventory: _,
            access_inventory,
            metadata_inventory,
            query_inventory,
            event_delivery_inventory,
            recipients,
            // Follows from the Record types, physical names, Actions and mandate
            // checks.
            ddl: _,
            // The files made from all other parts.
            artifacts: _,
            // Remarks of the compiler for the author.
            findings: _,
            // A digest of the files.
            revision: _,
        } = self;
        let CompiledAccessInventory {
            // Follow from the access profiles of the Record types.
            entries: _,
            // The coverage reads them in the access inventory of the package.
            mandate_checks: _,
        } = access_inventory;
        crate::artifacts::EffectiveModel {
            registry_id,
            version,
            default_language,
            display,
            timezone: timezone.as_deref(),
            review_authorities,
            datasets,
            access_profiles: access_profile_displays,
            manifest_projection: manifest_projection.as_ref(),
            module_order,
            module_closure,
            entities,
            statistical_datasets,
            external_views,
            physical_names,
            action_inventory,
            metadata_inventory,
            query_inventory,
            event_delivery_inventory,
            recipients,
        }
    }
}

pub(crate) fn display_is_empty(display: &crate::contract::DisplaySource) -> bool {
    display.label.is_none() && display.description.is_none() && display.title_field.is_none()
}

impl CompiledStatisticalDataset {
    /// Remove the texts people see. They change no rule and grant nothing.
    pub(crate) fn clear_presentation(&mut self) {
        self.display = Default::default();
        self.measure_display.clear();
        for profile in self.access_profiles.values_mut() {
            profile.display = Default::default();
        }
        for hook in &mut self.hooks {
            hook.display = Default::default();
        }
    }

    /// True when the dataset computes its totals over the records, not its base
    /// cells: it declares a measure that is not additive or its releases count
    /// contributors.
    pub fn uses_row_cube(&self) -> bool {
        crate::statistics::uses_row_cube(&self.measures, self.releases_contributor_counts())
    }

    /// True when a release of the dataset counts the distinct contributors of
    /// each cell: it releases a sum, or its contributor is a field. Under
    /// `each-record` with no sum a cell's contributors are its records, so the
    /// release counts records and pays no extra aggregation.
    pub fn releases_contributor_counts(&self) -> bool {
        self.sum_disclosure.is_some()
            || (self.releases.is_some()
                && matches!(
                    self.disclosure,
                    crate::statistics::DisclosureMethod::MinimumCountAndRounding {
                        contributor: crate::statistics::Contributor::Field { .. },
                        ..
                    }
                ))
    }
}

#[cfg(test)]
mod api_field_name_tests {
    use super::*;
    use crate::compiler::{compile_project_with_assets, CompileProfile};
    use crate::contract::{parse_project_json, ModuleAssetSource};
    use serde_json::json;

    #[test]
    fn api_field_name_resolves_stored_derived_and_canonical_fields() {
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {
                "id": "api-field-name-test",
                "version": "1",
                "defaultLanguage": "en",
                "canonicalBaseIri": "https://api-field-name.example.test"
            },
            "datasets": {"records": {}},
            "recordTypes": {
                "person": {
                    "primaryDataset": "records",
                    "route": "people",
                    "mutationMode": "mutable",
                    "classification": "internal",
                    "fields": [
                        {"id": "national-id", "type": "string", "maximumLength": 32, "classification": "internal"},
                        {"id": "family-name", "apiName": "surname", "type": "string", "maximumLength": 64, "classification": "internal"}
                    ],
                    "derived": [{
                        "id": "summary",
                        "sql": "sql/summary.sql",
                        "key": "id",
                        "fields": [{
                            "id": "display-label",
                            "type": "string",
                            "maximumLength": 64,
                            "classification": "internal"
                        }]
                    }]
                }
            },
            "accessProfiles": {
                "reader": {
                    "default": true,
                    "principalClaim": "sub",
                    "requiredScopes": "unrestricted",
                    "permissions": {
                        "records": [{
                            "recordType": "person",
                            "operations": ["get", "list"],
                            "rowBoundaries": "unrestricted",
                            "readableFields": ["national-id", "family-name", "display-label"],
                            "filterableFields": ["national-id", "family-name", "display-label"]
                        }]
                    }
                }
            }
        });
        let assets = [ModuleAssetSource {
            module: None,
            path: "sql/summary.sql".to_owned(),
            bytes: b"SELECT person.id AS id, person.family_name AS display_label FROM registry_source.person AS person"
                .to_vec(),
        }];
        let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
        let registry =
            compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap();
        let entity = &registry.entities()["person"];

        assert_eq!(entity.api_field_name("national-id"), Some("nationalId"));
        assert_eq!(entity.api_field_name("family-name"), Some("surname"));
        assert_eq!(entity.api_field_name("display-label"), Some("displayLabel"));
        assert_eq!(entity.api_field_name("id"), Some("id"));
        assert_eq!(entity.api_field_name("missing-field"), None);

        let projected = project_required_filters(
            &[
                CompiledRequiredFilter::MinimumLength {
                    fields: vec!["family-name".to_owned(), "display-label".to_owned()],
                    minimum_length: 3,
                },
                CompiledRequiredFilter::Fields(vec!["id".to_owned(), "national-id".to_owned()]),
            ],
            entity,
        );
        assert_eq!(
            serde_json::to_value(&projected).unwrap(),
            json!([
                {"fields": ["surname", "displayLabel"], "minimumLength": 3},
                {"fields": ["id", "nationalId"]}
            ])
        );
    }
}
