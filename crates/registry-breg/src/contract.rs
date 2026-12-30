// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use jsonschema::{Draft, JSONSchema};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict};
use registry_platform_config::contains_environment_expression;
pub use registry_platform_hooks::{HookHandlerSource, HookPhase};
use registry_platform_yaml::{
    ApiVersion, BoundedU32, BoundedU64, Digest, Document, EnvelopeRule, Expect, ExternalId,
    FormatSpec, Invalid, LocalId, Reader, Refusal, RemovedKey, RetiredApiVersion, ScalarHook,
    ScalarSite, Severity, Url,
};
pub use registry_platform_yaml::{Decoded, Report};
use serde::{de::DeserializeOwned, Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::diagnostics::{CompileFailure, Diagnostic};
use crate::sealed_predicates::{rewrite_sources, take_populations};
pub use crate::unique_set::UniqueSet;

pub(crate) mod presentation;
pub(crate) mod readable_fields;
mod sentinel;

pub use readable_fields::{ReadableFields, ReadableFieldsCeiling};

/// Serialize a union read by `tagged_union!` in its authored form: one
/// mapping whose `tag` member names the variant. `external` is the variant as
/// serde's externally tagged form produces it, the shape the `remote = "Self"`
/// derive writes. Module digests are computed over this form.
pub(crate) fn serialize_tagged_union<S: serde::Serializer>(
    external: std::result::Result<Value, serde_json::Error>,
    tag: &str,
    serializer: S,
) -> std::result::Result<S::Ok, S::Error> {
    use serde::ser::Error as _;
    let Value::Object(external) = external.map_err(S::Error::custom)? else {
        return Err(S::Error::custom("a union variant serializes as a mapping"));
    };
    let mut variants = external.into_iter();
    let (Some((name, Value::Object(members))), None) = (variants.next(), variants.next()) else {
        return Err(S::Error::custom(
            "a union variant serializes as one mapping named by its form",
        ));
    };
    let mut tagged = serde_json::Map::new();
    tagged.insert(tag.to_owned(), Value::String(name));
    tagged.extend(members);
    Value::Object(tagged).serialize(serializer)
}

/// Implement `Serialize` for a union read by `tagged_union!`, writing the
/// authored tagged mapping through [`serialize_tagged_union`].
macro_rules! serialize_tagged_union {
    ($type:ty, tag = $tag:literal) => {
        impl Serialize for $type {
            fn serialize<S: serde::Serializer>(
                &self,
                serializer: S,
            ) -> std::result::Result<S::Ok, S::Error> {
                serialize_tagged_union(
                    Self::serialize(self, serde_json::value::Serializer),
                    $tag,
                    serializer,
                )
            }
        }
    };
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistryProject {
    /// The Evidence services Actions may ask for assertions. The deployment, not this
    /// file, supplies each one's address and credentials.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<crate::action_evidence_contracts::EvidenceProviderSource>"
        )
    )]
    pub evidence_providers: Vec<crate::action_evidence_contracts::EvidenceProviderSource>,
    /// Names the format of this file. Only the value shown is accepted.
    pub api_version: String,
    /// Marks this file as a registry project. Only the value shown is accepted.
    pub kind: String,
    /// The registry's name, version, language, time zone and public address.
    pub project: RegistryIdentitySource,
    /// Which revision of your source the package is built from. You can leave it out
    /// while authoring, but a production package is refused without it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageIdentitySource>,
    /// Describe the registry in a published catalogue. It can describe only what the
    /// access profile it names may read. Omit to publish no catalogue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_projection: Option<ManifestProjectionSource>,
    /// The modules this project uses, each by its id. A production package also needs
    /// each module's `digest`, so its content cannot change unnoticed.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ModuleLockSource>")
    )]
    pub modules: Vec<ModuleLockSource>,
    /// The kinds of Record the registry keeps, each by its id. A new Record type is
    /// closed to everyone until an access profile grants it.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        rename = "recordTypes",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<EntitySource>")
    )]
    pub entities: Vec<EntitySource>,
    /// Named groups of Records for a published catalogue. Each Record type names the one
    /// it belongs to in `primaryDataset`.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<DatasetSource>")
    )]
    pub datasets: Vec<DatasetSource>,
    /// The outside services that may decide reviews, such as Registry Casework. An
    /// Action's review must name one of them. The deployment, not this file, supplies the
    /// address and credentials.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ReviewAuthoritySource>")
    )]
    pub review_authorities: Vec<ReviewAuthoritySource>,
    /// Value types declared once and used by several fields and inputs through `typeRef`,
    /// such as a postal code. A change here changes every use.
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<ReusableValueTypeSchema>")
    )]
    pub value_types: BTreeMap<String, FieldTypeSource>,
    /// Named lists of row boundaries, declared once and referenced as
    /// `rowBoundaries: {rowBoundarySet: <id>}` wherever a row reach is written
    /// in this file. A reference expands to the set's boundaries when the file
    /// is read, so each grant still states its own reach. A set holds at least
    /// one boundary and is never `unrestricted`.
    #[serde(default, skip_serializing, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<RowBoundarySetSource>")
    )]
    pub row_boundary_sets: BTreeMap<String, RowBoundarySetSource>,
    /// The scripts that decide what an Action writes, each by its id.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        rename = "actionPlans",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<FunctionSource>")
    )]
    pub functions: Vec<FunctionSource>,
    /// Named operations that change one or more Records under their own rules, each by
    /// its id. Nobody can invoke one until an access profile grants it.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ActionSource>")
    )]
    pub actions: Vec<ActionSource>,
    /// Permission for each Record timer to run by itself. The project is refused while a
    /// declared timer has none. A module cannot grant its own timers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub timer_grants: Vec<TimerGrantSource>,
    /// Who may use the registry and what each caller may do or see, by profile id.
    /// Anything no profile grants is refused.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<ProjectAccessProfileSource>"
        )
    )]
    pub access_profiles: Vec<ProjectAccessProfileSource>,
    /// Named sets of codes, used by fields and inputs of type `vocabulary-code`.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<VocabularySource>")
    )]
    pub vocabularies: Vec<VocabularySource>,
    /// Declared count tables computed from governed Registry records.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<StatisticalDatasetSource>"
        )
    )]
    pub statistical_datasets: Vec<StatisticalDatasetSource>,
    /// Kinds of record another registry owns, with the fields this registry may show.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<crate::external_views::ExternalRecordTypeSource>"
        )
    )]
    pub external_record_types: Vec<crate::external_views::ExternalRecordTypeSource>,
    /// How to fetch fields of those records: which source route to call, for what
    /// purpose, and whether to keep a copy.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<crate::external_views::ExternalProjectionDeclaration>"
        )
    )]
    pub external_projections: Vec<crate::external_views::ExternalProjectionDeclaration>,
    /// Fields of another registry shown beside the Records of one type. An access profile
    /// must grant each view.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema::<crate::external_views::ExternalViewDeclaration>"
        )
    )]
    pub external_views: Vec<crate::external_views::ExternalViewDeclaration>,
    /// Named organizations and frozen groups that consent may be given to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipients: Option<RecipientsSource>,
    /// Consent scope codes of removed gated profiles, kept so existing consent
    /// rows still validate. A retired scope matches nothing.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub retired_consent_scopes: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DisplaySource {
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
}

/// Presentation-only grouping for a Record or Action.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GroupingSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<DisplayPurpose>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub group: Option<String>,
}

impl GroupingSource {
    fn is_empty(&self) -> bool {
        self.purpose.is_none() && self.group.is_none()
    }

    pub(crate) fn compiled(&self) -> Option<crate::model::CompiledGrouping> {
        (!self.is_empty()).then(|| crate::model::CompiledGrouping {
            purpose: self.purpose,
            group: self.group.clone(),
        })
    }
}

/// The purpose a Record or Action declares for itself.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisplayPurpose {
    Domain,
    Processing,
    Technical,
    SyntheticSeed,
}

/// Compiled display text for an object without a title-field selection.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PresentationSource {
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
}

impl PresentationSource {
    pub fn is_empty(&self) -> bool {
        self.label.is_none() && self.description.is_none()
    }
}

macro_rules! compiled_display {
    ($($owner:ty),+ $(,)?) => {
        $(impl $owner {
            pub(crate) fn display(&self) -> DisplaySource {
                DisplaySource {
                    label: self.label.clone(),
                    description: self.description.clone(),
                    title_field: self.title_field.clone(),
                }
            }
        })+
    };
}

compiled_display!(
    RegistryIdentitySource,
    EntitySource,
    ActionSource,
    FieldSource,
    DerivedFieldSource,
    ActionInputSource,
    crate::external_views::ExternalRecordTypeSource,
);

macro_rules! compiled_presentation {
    ($($owner:ty),+ $(,)?) => {
        $(impl $owner {
            pub(crate) fn display(&self) -> PresentationSource {
                PresentationSource {
                    label: self.label.clone(),
                    description: self.description.clone(),
                }
            }
        })+
    };
}

compiled_presentation!(
    HookSource,
    ProposalHookSource,
    StatisticalDatasetSource,
    StatisticalReleaseHookSource,
    ProjectAccessProfileSource
);

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RelationshipSource {
    #[serde(default)]
    pub inverse_name: Option<String>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DatasetSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReviewAuthoritySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// The review protocol the service speaks. Only
    /// `id.registrystack.org/protocols/review/v1` can be used by an Action.
    pub protocol: String,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields, rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "mode"))]
// Authored once per bounded package, rather than allocated per Record.
#[allow(clippy::large_enum_variant)]
pub enum ActionExecutionSource {
    /// The Action writes in the same request that invokes it, with no review.
    Immediate {
        #[serde(
            default,
            skip_serializing_if = "ActionConcurrency::is_condition_required"
        )]
        concurrency: ActionConcurrency,
    },
    /// The request becomes a draft that is submitted, reviewed if required, and applied
    /// later. Nothing is written to the target Records before it is applied.
    Proposal {
        /// How the Proposal is reviewed, applied and kept, and what it may carry besides
        /// the Action's inputs.
        proposal: ProposalPolicySource,
    },
}
/// How an immediate Action guards its patches against a concurrent write.
/// `condition-required` asks the caller to prove the revision it saw.
/// `current-revision` evaluates the Action's commit guards against the locked
/// current row instead, so the caller sends no condition.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionConcurrency {
    #[default]
    ConditionRequired,
    CurrentRevision,
}
impl ActionConcurrency {
    pub fn is_condition_required(&self) -> bool {
        matches!(self, Self::ConditionRequired)
    }
}
registry_platform_yaml::tagged_union!(ActionExecutionSource, tag = "mode");
serialize_tagged_union!(ActionExecutionSource, tag = "mode");
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields, rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ActionPlanSource {
    /// The Action always writes the effects declared here.
    Fixed {
        /// The creates and patches the Action makes, applied in the order written. All of
        /// them are saved together or none is.
        effects: Vec<ActionEffectSource>,
    },
    /// A Rhai script decides what to write, within the `writes` declared here.
    #[serde(rename = "scripted")]
    Function {
        /// The Action Plan under `actionPlans` that holds the script.
        #[serde(rename = "actionPlan")]
        function: String,
        /// The Action inputs the script receives, by id. The script cannot see any other
        /// input. Only single values can be passed, and text of at most 4,096 characters.
        inputs: Vec<String>,
        /// The most the script may write. An effect it returns outside these limits is
        /// refused, and nothing is written.
        writes: Vec<ActionHandlerWriteSource>,
        /// The reasons the script may give for refusing a request. Any other code it
        /// returns is an error, not a refusal.
        #[serde(default)]
        refusals: Vec<ActionHandlerRefusalSource>,
    },
}
registry_platform_yaml::tagged_union!(ActionPlanSource);
serialize_tagged_union!(ActionPlanSource, tag = "type");
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommitGuardsSource {
    /// Tests on the Records the Action works on, made against their current values while
    /// they are locked.
    #[serde(default)]
    pub targets: Vec<ActionRequirementSource>,
    /// Evidence assertions that must be obtained and pass before the Action writes. If
    /// the provider fails or a test does not hold, nothing is written.
    #[serde(default)]
    pub evidence: Vec<CommitEvidenceSource>,
    /// Require a matching approval from the named review authority. Omit for an Action with no external decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<ApprovalGuardSource>,
}

/// A decision over one conditional patch. References are local field and
/// input ids. The review snapshot uses their public API names.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalGuardSource {
    /// The review authority, declared under `reviewAuthorities`, that must confirm the
    /// approval.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub authority: String,
    /// The exact review policy the approval must come from. State `id`, `version` and
    /// `digest`: an approval under any other version is refused.
    pub policy: PolicySelectionSource,
    /// The required reference input that names the Record under review. The Action must
    /// patch that Record.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub target: String,
    /// The required uuid input that carries the id of the review request.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub request: String,
    /// The required uuid input that carries the id of the review result. It must differ
    /// from `request`.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub result: String,
    /// The required restricted string input that carries the exact submission the
    /// authority reviewed.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub submission: String,
    /// The fields of the target Record that keep who first submitted it for review.
    pub initiator: ApprovalInitiatorSource,
    /// The timestamp field of the target Record that keeps when it was first submitted
    /// for review.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub first_submitted_at: String,
    /// The fields of the target Record the approval covers. The approval is refused when
    /// one of them no longer matches what was reviewed. Encrypted fields cannot be used.
    #[serde(deserialize_with = "unique_local_id_set")]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub subject_fields: UniqueSet<String>,
    /// Those of `subjectFields` that are also shown to the reviewer.
    #[serde(deserialize_with = "unique_local_id_set")]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub context_fields: UniqueSet<String>,
    /// The required inputs shown to the reviewer. The project is refused when callers can
    /// send an input the approval does not cover, because nobody would have reviewed it.
    #[serde(deserialize_with = "unique_local_id_set")]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub context_inputs: UniqueSet<String>,
    /// Restricted string inputs that carry the facts of files from earlier answers. They
    /// are shown to the reviewer as files.
    #[serde(
        default,
        skip_serializing_if = "UniqueSet::is_empty",
        deserialize_with = "unique_local_id_set"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub context_files: UniqueSet<String>,
    /// Require the authority to bind the displayed fields to every named
    /// answer. Each role has one answer unless it names an answer group.
    #[serde(
        default,
        skip_serializing_if = "UniqueSet::is_empty",
        deserialize_with = "required_answer_ids"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueSet<LocalId>", length(min = 1))
    )]
    pub required_answers: UniqueSet<String>,
    /// A grouped decision covers every member of each named read path.
    /// Keys must be roles in requiredAnswers. Omit for an ordinary approval.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "answer_groups"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<ApprovalAnswerGroupSource>",
            extend("minProperties" = 1)
        )
    )]
    pub answer_groups: BTreeMap<String, ApprovalAnswerGroupSource>,
    /// Required Action inputs that must equal values of the same public name
    /// in the authenticated approval result. Omit for an ordinary approval.
    #[serde(
        default,
        skip_serializing_if = "UniqueSet::is_empty",
        deserialize_with = "unique_local_id_set"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub result_fields: UniqueSet<String>,
    /// Restricted string inputs holding canonical file facts of the same
    /// public name in the approved result, either a single file or a list.
    #[serde(
        default,
        skip_serializing_if = "UniqueSet::is_empty",
        deserialize_with = "unique_local_id_set"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "UniqueSet<LocalId>"))]
    pub result_files: UniqueSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalAnswerGroupSource {
    /// Id of a read path on the conditional patch target.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub relationship: String,
    /// At least one member and no more than one full read page.
    pub maximum_items: BoundedU32<1, 100>,
}

fn answer_groups<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<String, ApprovalAnswerGroupSource>, D::Error> {
    let groups = local_id_map(deserializer)?;
    if groups.is_empty() {
        return Err(serde::de::Error::custom("name at least one answer group"));
    }
    Ok(groups)
}

fn required_answer_ids<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueSet<String>, D::Error> {
    let ids = unique_local_id_set(deserializer)?;
    if ids.is_empty() {
        return Err(serde::de::Error::custom(
            "name at least one required answer policy",
        ));
    }
    Ok(ids)
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ApprovalInitiatorSource {
    /// The restricted string field that holds the issuer of the submitter's token. Only
    /// the Action may write it, from the verified token.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub issuer: String,
    /// The restricted string field that holds the name of the token claim that identified
    /// the submitter.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub principal_claim: String,
    /// The restricted string field that holds the submitter's value of that claim.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub subject: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardRevisionSource {
    Unchanged,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FunctionSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub runtime: ActionHandlerKindSource,
    /// The script file, as a `.rhai` path inside the project without `..`.
    pub source: String,
    /// The function in the script that BReg calls.
    pub entrypoint: String,
    /// The contract between BReg and the script. Only the value shown is accepted.
    #[cfg_attr(feature = "schema", schemars(schema_with = "action_plan_abi_schema"))]
    pub abi: String,
    /// What the script may use beyond its inputs. `evidence` lets it ask for the Evidence
    /// its Action declares. Omit to give it nothing more.
    #[serde(default)]
    pub capabilities: UniqueSet<FunctionCapabilitySource>,
    /// How much work and output the script is allowed. A script that goes over fails, and
    /// nothing is written.
    #[serde(default)]
    pub limits: FunctionLimitsSource,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ActionPlanCapabilitySource"))]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FunctionCapabilitySource {
    Evidence,
}

impl FunctionCapabilitySource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Evidence => "evidence",
        }
    }
}

#[cfg(feature = "schema")]
fn action_plan_abi_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type":"string", "const": ACTION_PLAN_ABI_V1})
}

/// Review policy identifiers are issued by the review authority. Keep their
/// spelling, and enforce the review protocol's UTF-8 byte bound at the reader.
fn review_policy_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let id = ExternalId::deserialize(deserializer)?.into_string();
    if id.trim().is_empty() || id.len() > registry_review_protocol::MAXIMUM_IDENTIFIER_BYTES {
        return Err(Invalid::expected(
            "a nonblank review policy identifier of at most 128 UTF-8 bytes",
            "Use the exact bounded identifier issued by the review authority.",
        )
        .into_error());
    }
    Ok(id)
}

#[cfg(feature = "schema")]
fn review_policy_id_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "allOf":[generator.subschema_for::<ExternalId>()],
        "maxLength": registry_review_protocol::MAXIMUM_IDENTIFIER_BYTES,
        "$comment":"The review protocol also bounds UTF-8 bytes, which the reader checks without restricting externally issued identifiers to ASCII."
    })
}

#[cfg(feature = "schema")]
fn review_context_fields_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type":"object",
        "maxProperties":64,
        "x-registry-member-names":true,
        "propertyNames":{
            "type":"string", "minLength":1, "maxLength":64,
            "pattern":"^[a-z][A-Za-z0-9]{0,63}$",
            "not":{"x-registry-member-names":true,"enum":["id","recordId","revision","createdAt","updatedAt","deletedAt"]}
        },
        "additionalProperties":generator.subschema_for::<ProposalContextValueSource>()
    })
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ActionPlanLimitsSource"))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FunctionLimitsSource {
    /// The most steps one run of the script may take, up to 100,000. Defaults to 10,000.
    #[serde(
        default = "default_function_operations",
        deserialize_with = "bounded_u64::<_, 1, { crate::rhai_planner::MAXIMUM_OPERATIONS }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU64<1, { crate::rhai_planner::MAXIMUM_OPERATIONS }>")
    )]
    pub maximum_operations: u64,
    /// The largest result the script may return, in bytes. Defaults to 8,192.
    #[serde(
        default = "default_function_output_bytes",
        deserialize_with = "bounded_u32::<_, 1, { crate::plan::MAX_PLAN_SNAPSHOT_BYTES }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { crate::plan::MAX_PLAN_SNAPSHOT_BYTES }>")
    )]
    pub maximum_output_bytes: u32,
}
impl Default for FunctionLimitsSource {
    fn default() -> Self {
        Self {
            maximum_operations: default_function_operations(),
            maximum_output_bytes: default_function_output_bytes(),
        }
    }
}
fn default_function_operations() -> u64 {
    10000
}
fn default_function_output_bytes() -> u32 {
    8192
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalPolicySource {
    /// Whether an outside authority must approve a submitted Proposal before it can be
    /// applied.
    pub review: ProposalReviewSource,
    /// Who applies the Proposal. When left out, BReg applies it by itself once it is
    /// approved, or right after it is submitted if no review is required.
    #[serde(default)]
    pub application: ProposalApplicationSource,
    /// Allocate generated identifiers for all created Records at Submit (the default)
    /// or at Apply. Use Submit if anyone must inspect the values before approval.
    #[serde(default, skip_serializing_if = "IdentifierAllocation::is_submit")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = "submit")))]
    pub allocate_identifiers: IdentifierAllocation,
    /// Whether an operator may later erase what a finished Proposal contained.
    pub retention: ProposalRetentionSource,
    /// The files a Proposal can carry, each with its own rules. At most 8.
    #[serde(default)]
    pub attachments: Vec<AttachmentSlotSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub additions: Option<AdditionSlotSource>,
    /// More information a Proposal can carry for its reviewers, besides the Action inputs.
    #[serde(
        default,
        deserialize_with = "local_id_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<AdditionalFormSource>",
            extend("maxProperties" = MAXIMUM_ADDITIONAL_FORMS)
        )
    )]
    pub additional_forms: BTreeMap<String, AdditionalFormSource>,
    /// The information `get-review-context` gives to reviewers. Nothing from the Proposal
    /// appears there unless it is named here.
    #[serde(default)]
    pub review_context: Option<ProposalReviewContextSource>,
    /// The person the Proposal is about, frozen at its first Submit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<ProposalSubjectSource>,
    /// Conditions the submitting grant must attest for this Action. Omit when
    /// the Action requires no Submit attestation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submit_guards: Option<SubmitGuardsSource>,
    /// One message thread between the party and the office. Presence opens it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub messages: Option<ProposalMessagesSource>,
    /// Post-commit observers of the fixed, value-free Proposal lifecycle event.
    #[serde(
        default,
        deserialize_with = "unique_ids",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hooks: Vec<ProposalHookSource>,
}

pub(crate) const MAXIMUM_ADDITIONAL_FORMS: usize = 8;
pub(crate) const MAXIMUM_ADDITIONAL_FORM_INPUTS: usize = 16;
#[cfg(feature = "schema")]
const UNSUPPORTED_ADDITIONAL_FORM_TYPES: [&str; 5] = [
    "reference",
    "crs84-point",
    "crs84-polygon",
    "structured",
    "vocabulary-code",
];

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdditionalFormSource {
    /// The most entries of this form one Proposal may carry. Defaults to 8.
    #[serde(default = "default_additional_form_count")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 32)))]
    pub maximum_count: u8,
    /// The questions of the form. They are declared like Action inputs, but references,
    /// places, structured values, vocabulary codes and `pattern` are refused.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "additional_form_inputs_schema")
    )]
    pub inputs: Vec<ActionInputSource>,
}

fn default_additional_form_count() -> u8 {
    8
}

#[cfg(feature = "schema")]
fn additional_form_inputs_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "maxItems": MAXIMUM_ADDITIONAL_FORM_INPUTS,
        "items": {
            "unevaluatedProperties": false,
            "allOf": [
                generator.subschema_for::<ActionInputSource>(),
                {
                    "type": "object",
                    "required": ["type"],
                    "properties": {"type": {"not": {"enum": UNSUPPORTED_ADDITIONAL_FORM_TYPES}}},
                    "not": {"required": ["pattern"]}
                }
            ]
        }
    })
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalHookSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// Omit to observe every committed lifecycle transition.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub transitions: UniqueSet<ProposalEventTransition>,
    pub handler: HookHandlerSource,
}

impl registry_platform_yaml::Identified for ProposalHookSource {
    fn id(&self) -> &str {
        &self.id
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalEventTransition {
    Asked,
    Answered,
    Added,
    Messaged,
    Started,
    Edited,
    Submitted,
    Revised,
    Rebased,
    Retried,
    Cancelled,
    Applied,
    Rejected,
    ReviewReturned,
    Blocked,
    ReviewRequestRefused,
}

impl ProposalEventTransition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Asked => "asked",
            Self::Answered => "answered",
            Self::Added => "added",
            Self::Messaged => "messaged",
            Self::Started => "started",
            Self::Edited => "edited",
            Self::Submitted => "submitted",
            Self::Revised => "revised",
            Self::Rebased => "rebased",
            Self::Retried => "retried",
            Self::Cancelled => "cancelled",
            Self::Applied => "applied",
            Self::Rejected => "rejected",
            Self::ReviewReturned => "review-returned",
            Self::Blocked => "blocked",
            Self::ReviewRequestRefused => "review-request-refused",
        }
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields, rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ProposalReviewSource {
    /// No review. With automatic application BReg writes the change soon after it is
    /// submitted, so the access rules and commit guards are the only checks.
    None {},
    /// The named authority must approve the submitted Proposal before it can be applied.
    /// If its policy excludes the requester, the requester's sign-in must state that a
    /// person is calling. Otherwise the authority refuses the request and no review starts.
    Required {
        /// The review authority that decides, declared under `reviewAuthorities`.
        authority: String,
        /// The name the review authority knows this registry by. It must match the source
        /// configured there. At most 256 bytes.
        source: String,
        /// The review policy the authority decides under.
        policy: PolicySelectionSource,
    },
}
registry_platform_yaml::tagged_union!(ProposalReviewSource);
serialize_tagged_union!(ProposalReviewSource, tag = "type");
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[cfg_attr(feature = "schema", schemars(extend("dependentRequired" = {"version": ["digest"], "digest": ["version"]})))]
pub struct PolicySelectionSource {
    /// The review policy, by the exact id its authority uses. On its own it selects the
    /// policy version that is current when the authority accepts the submission.
    #[serde(deserialize_with = "review_policy_id")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "review_policy_id_schema"))]
    pub id: String,
    /// Pin one version of the policy, together with `digest`. Omit both to follow the
    /// authority's policy changes without approving them here. An approval guard needs
    /// both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    pub version: Option<String>,
    /// The digest of the pinned policy version. Write it only together with `version`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Digest"))]
    pub digest: Option<Digest>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "mode"))]
pub enum ProposalApplicationSource {
    /// An authorised caller must apply the Proposal, using a permission that grants
    /// `apply`. BReg never retries by itself.
    Manual {},
    /// BReg applies the Proposal by itself, with nobody pressing a button.
    Automatic {
        /// How often BReg tries to apply the Proposal while a service it depends on is
        /// failing. After that the Proposal stays blocked until someone retries it.
        /// Defaults to 3.
        #[serde(
            default = "default_apply_attempts",
            deserialize_with = "bounded_u16::<_, 1, 32>"
        )]
        #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1, 32>"))]
        maximum_attempts: u16,
    },
}
registry_platform_yaml::tagged_union!(ProposalApplicationSource, tag = "mode");
serialize_tagged_union!(ProposalApplicationSource, tag = "mode");
impl Default for ProposalApplicationSource {
    fn default() -> Self {
        Self::Automatic {
            maximum_attempts: default_apply_attempts(),
        }
    }
}
fn default_apply_attempts() -> u16 {
    3
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IdentifierAllocation {
    #[default]
    Submit,
    Apply,
}
impl IdentifierAllocation {
    pub(crate) fn is_submit(&self) -> bool {
        matches!(self, Self::Submit)
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalRetentionSource {
    /// `retain` refuses to erase a Proposal's detail. `operator-erase` lets an operator
    /// erase the detail of a finished one for good, including its forms, messages and
    /// receipts.
    pub mode: ProposalRetentionMode,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalRetentionMode {
    Retain,
    OperatorErase,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalReviewContextSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// Each name is a field the reviewer sees, and its value says where the content comes
    /// from. A reviewer sees only the fields its profile names in
    /// `readableContextFields`. At most 64.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "review_context_fields_schema")
    )]
    pub fields: BTreeMap<String, ProposalContextValueSource>,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ProposalContextValueSource {
    /// Show the entries filed on one of the Proposal's additional forms. Only a person
    /// reading for themselves may see it, never an agent, a service or a task grant.
    AdditionalForm {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        form: String,
    },
    /// Show the files added to the Proposal after it was submitted.
    Additions {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        slot: String,
    },
    /// Show the file in one attachment slot. BReg cannot tell whom an uploaded file is
    /// about, so add a `record` or `changes` field when consent decides who may review.
    Document {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        slot: String,
    },
    /// Show an Action input as it was submitted.
    Input {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        input: String,
    },
    /// Show the current value of a field on a Record the Proposal refers to. It can
    /// change while the review is open.
    Record {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        input: String,
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        field: String,
    },
    /// Show what the Proposal would write to the Records of one type, as fixed when it
    /// was submitted.
    Changes {
        #[serde(deserialize_with = "local_id")]
        #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
        record_type: String,
        /// The fields whose changes are shown, from 1 to 64. Encrypted fields are
        /// refused. A change to a field not named here is not shown to the reviewer.
        fields: Vec<String>,
    },
}
registry_platform_yaml::tagged_union!(ProposalContextValueSource);
serialize_tagged_union!(ProposalContextValueSource, tag = "type");

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalOperation {
    Answer,
    Get,
    List,
    Edit,
    Add,
    Submit,
    Revise,
    Cancel,
    Apply,
    Rebase,
    Retry,
    GetReviewStatus,
    GetReviewContext,
    GetTaskGrantContext,
    GetApplicationActor,
    Message,
}
impl ProposalOperation {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Answer => "answer",
            Self::Get => "get",
            Self::List => "list",
            Self::Edit => "edit",
            Self::Add => "add",
            Self::Submit => "submit",
            Self::Revise => "revise",
            Self::Cancel => "cancel",
            Self::Apply => "apply",
            Self::Rebase => "rebase",
            Self::Retry => "retry",
            Self::GetReviewStatus => "get-review-status",
            Self::GetReviewContext => "get-review-context",
            Self::GetTaskGrantContext => "get-task-grant-context",
            Self::GetApplicationActor => "get-application-actor",
            Self::Message => "message",
        }
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalParty {
    /// The caller who filed the Proposal.
    Owner,
    /// The person the Proposal is about, frozen at its first Submit.
    Subject,
}
/// Whom a Submit may name as the Proposal's subject. Absent means only the
/// submitter themselves.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ProposalSubmitsFor {
    Anyone,
}
/// Where a Proposal's subject comes from: an Action input, or a field of the
/// Record a reference input names.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalSubjectSource {
    /// The required input that says whom the Proposal is about. That person may then
    /// follow it under a `party: subject` permission. It must name the submitter, unless
    /// the permission sets `submitsFor: anyone`.
    pub input: String,
    /// Read the person from this string or text field of the Record `input` refers to.
    /// Omit when the input holds the person's identifier itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
}
/// The most identity guards one Proposal Action or grant can declare.
pub const MAXIMUM_SUBMIT_IDENTITY_GUARDS: usize = 16;
/// Maximum UTF-8 size of a frozen guard, attestation, or statement source label.
pub const MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES: usize = 256;

/// Nonblank UTF-8 byte bound shared by attestation and statement source labels.
pub(crate) fn valid_source_label(label: &str) -> bool {
    !label.trim().is_empty() && label.len() <= MAXIMUM_SUBMIT_ATTESTATION_LABEL_BYTES
}

/// Submit-time conditions grouped by their kind.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SubmitGuardsSource {
    /// Checks of a person's identity that must have been made before Submit. A profile
    /// that may submit must vouch for each of them with `attests`. At most 16.
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = MAXIMUM_SUBMIT_IDENTITY_GUARDS))
    )]
    pub identity: Vec<IdentitySubmitGuardSource>,
}

/// One condition on who may submit the Proposal.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IdentitySubmitGuardSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// What was checked, in words staff and auditors understand. At most 256 bytes.
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub label: String,
}

/// One condition a Proposal grant vouches for whenever it submits.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalAttestationSource {
    /// The identity condition of the Action's `submitGuards` this profile vouches for.
    /// BReg takes the channel's word: it does not check the person's identity itself.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub guard: String,
    /// Names how the channel made the check, such as an ID card at the counter. BReg
    /// records it with the Proposal and does not check it. At most 256 bytes.
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub source_label: String,
}
/// The message thread on each Proposal of an Action. It needs no review.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalMessagesSource {
    /// The most messages each side, the party and the office, writes on one
    /// Proposal's thread.
    #[serde(default = "default_proposal_message_count")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { MAX_PROPOSAL_MESSAGE_COUNT }>")
    )]
    pub maximum_count: u32,
}
/// The most messages an Action may allow each side on one Proposal.
pub const MAX_PROPOSAL_MESSAGE_COUNT: u32 = 1000;
fn default_proposal_message_count() -> u32 {
    200
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalOwnerVerificationSource {
    pub issuer: registry_platform_yaml::Url,
    pub principal_claim: registry_platform_yaml::ExternalId,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProposalPermissionSource {
    /// The Action whose Proposals this permission covers. Write one permission for each
    /// `party`. A permission without `party` covers every Proposal of the Action and must
    /// be the only one.
    pub action: String,
    /// Opt in to a positive owner match for an exact, submitted Proposal.
    /// Requires a direct service Get and a self-only human submission.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_owner: Option<ProposalOwnerVerificationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingForSource>,
    /// Reserve this permission for the review authority's own service, which may then
    /// read review status and nothing else. It must grant only `get-review-status`, with
    /// no targets and no readable fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub review_authority: Option<String>,
    /// Also show the party how far the review has come. Needs `party`,
    /// `get-review-status` and an Action with a required review. Defaults to false.
    #[serde(default, skip_serializing_if = "is_false")]
    pub readable_review_progress: bool,
    /// What the caller may do with the Proposals this permission covers. Anything not
    /// named is refused. Starting a Proposal is granted under `actions`.
    pub operations: UniqueSet<ProposalOperation>,
    /// Binds the grant to one party of each Proposal. Absent grants are not
    /// bound to a party, as a reviewer's or officer's are.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub party: Option<ProposalParty>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub submits_for: Option<ProposalSubmitsFor>,
    /// Submit guards this grant attests. Omit when the grant attests none.
    #[serde(
        default,
        deserialize_with = "proposal_attestations",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = MAXIMUM_SUBMIT_IDENTITY_GUARDS))
    )]
    pub attests: Vec<ProposalAttestationSource>,
    /// The rows a Proposal may reach under this profile, one permission for each Record
    /// type the Action creates, patches or references. A missing one is refused. `submit`
    /// and `apply` check a Record both as it is and as the Proposal would leave it, so a
    /// Proposal that moves a Record out of the caller's own rows needs wider
    /// `rowBoundaries` here, while `start` under `actions` keeps the narrow ones. Then
    /// grant neither `edit` nor `revise` beside them: they could put any Record in the
    /// wider rows into the Proposal. `rebase` is safe, because it checks the Records it
    /// names under the `start` permission.
    #[serde(default)]
    pub targets: Vec<ProposalTargetPermissionSource>,
    /// The fields of the Action's `reviewContext` the caller may see. Fields that show
    /// Record values also need ordinary `get` permission on those Records.
    #[serde(default)]
    pub readable_context_fields: UniqueSet<String>,
    /// The Action inputs the caller may read back from a Proposal. Needs `get`. A caller
    /// that edits, revises or rebases must be able to read every input it may write,
    /// because a client that cannot see an input would clear it.
    #[serde(default)]
    pub readable_inputs: UniqueSet<String>,
    /// The attachment slots whose files the caller may download. Needs `get`.
    #[serde(default)]
    pub readable_attachments: UniqueSet<String>,
    /// The attachment slots the caller may upload to. Needs `edit`, or `add` for the
    /// additions slot.
    #[serde(default)]
    pub writable_attachments: UniqueSet<String>,
    /// The additional forms whose entries the caller may read. Needs `get`.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub readable_forms: UniqueSet<String>,
    /// The additional forms the caller may add entries to. Needs `add`.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub writable_forms: UniqueSet<String>,
    /// Action inputs this grant may set. Absent leaves every declared input writable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub writable_inputs: Option<UniqueSet<String>>,
}

fn proposal_attestations<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<ProposalAttestationSource>, D::Error> {
    let attestations = Vec::<ProposalAttestationSource>::deserialize(deserializer)?;
    if attestations.is_empty() {
        return Err(Invalid::expected(
            "one or more Submit guard attestations",
            "List every Submit guard this grant attests, or remove `attests` to state no attestation.",
        )
        .into_error());
    }
    Ok(attestations)
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(with = "sentinel::AuthoredTargetPermission")
)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    try_from = "sentinel::AuthoredTargetPermission",
    into = "sentinel::AuthoredTargetPermission"
)]
pub struct ProposalTargetPermissionSource {
    pub record_type: String,
    pub row_boundaries: Vec<RowBoundarySource>,
    pub membership_row_boundaries: Vec<MembershipRowBoundarySource>,
}

/// A reusable list of row boundaries, written under `rowBoundarySets`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RowBoundarySetSource(Vec<sentinel::RowBoundaryEntry>);

impl<'de> Deserialize<'de> for RowBoundarySetSource {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        sentinel::row_boundary_set_rows(deserializer).map(Self)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for RowBoundarySetSource {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        "RowBoundarySetSource".into()
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        generator.subschema_for::<sentinel::Listed<Vec<sentinel::RowBoundaryEntry>, sentinel::RowBoundarySetRows>>()
    }
}

/// Replaces every `rowBoundaries: {rowBoundarySet: <id>}` written where a row
/// reach is authored with the boundaries the file's set lists, and reports
/// whether it replaced any. Those places are a profile's record permissions,
/// its Action and Proposal targets, a Record type's access requirements, and
/// a module profile. A mapping of that shape anywhere else, such as inside a
/// structured field schema, is ordinary data and stays as written. A reference
/// to a set the file does not declare, or one that carries another member, is
/// refused: an empty list means every row, so no reference may fall through
/// to one. Sets are read before this runs, so each holds at least one
/// boundary.
fn resolve_row_boundary_sets(value: &mut Value) -> Result<bool, (String, &'static str)> {
    let sets = value
        .get("rowBoundarySets")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut replaced = false;
    for (pointer, profile) in entries_mut(value, "accessProfiles", "") {
        replaced |= resolve_in_project_profile(profile, &pointer, &sets)?;
    }
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (pointer, record_type) in entries_mut(value, collection, "") {
            replaced |= resolve_at(record_type, "accessRequirements", &pointer, &sets)?;
            for (pointer, profile) in entries_mut(record_type, "accessProfiles", &pointer) {
                replaced |= resolve_at(profile, "rowBoundaries", &pointer, &sets)?;
            }
        }
    }
    Ok(replaced)
}

/// The members of `parent[member]`, a mapping keyed by id or a list, with the
/// JSON pointer of each.
fn entries_mut<'a>(
    parent: &'a mut Value,
    member: &str,
    parent_pointer: &str,
) -> Vec<(String, &'a mut Value)> {
    let base = format!("{parent_pointer}/{member}");
    match parent.get_mut(member) {
        Some(Value::Object(items)) => items
            .iter_mut()
            .map(|(key, item)| {
                (
                    format!("{base}/{}", key.replace('~', "~0").replace('/', "~1")),
                    item,
                )
            })
            .collect(),
        Some(Value::Array(items)) => items
            .iter_mut()
            .enumerate()
            .map(|(index, item)| (format!("{base}/{index}"), item))
            .collect(),
        _ => Vec::new(),
    }
}

fn resolve_in_project_profile(
    profile: &mut Value,
    pointer: &str,
    sets: &serde_json::Map<String, Value>,
) -> Result<bool, (String, &'static str)> {
    let Some(permissions) = profile.get_mut("permissions") else {
        return Ok(false);
    };
    let permissions_pointer = format!("{pointer}/permissions");
    let mut replaced = false;
    for (pointer, permission) in entries_mut(permissions, "records", &permissions_pointer) {
        replaced |= resolve_at(permission, "rowBoundaries", &pointer, sets)?;
    }
    for kind in ["actions", "proposals"] {
        for (pointer, permission) in entries_mut(permissions, kind, &permissions_pointer) {
            for (pointer, target) in entries_mut(permission, "targets", &pointer) {
                replaced |= resolve_at(target, "rowBoundaries", &pointer, sets)?;
            }
        }
    }
    Ok(replaced)
}

/// Resolves a reference at `owner[member]`, where `member` is `rowBoundaries`,
/// or inside `owner[accessRequirements]`.
fn resolve_at(
    owner: &mut Value,
    member: &str,
    pointer: &str,
    sets: &serde_json::Map<String, Value>,
) -> Result<bool, (String, &'static str)> {
    let (owner, member, pointer) = if member == "accessRequirements" {
        match owner.get_mut(member) {
            Some(requirements) => (
                requirements,
                "rowBoundaries",
                format!("{pointer}/accessRequirements"),
            ),
            None => return Ok(false),
        }
    } else {
        (owner, member, pointer.to_owned())
    };
    let Some(child) = owner.get_mut(member) else {
        return Ok(false);
    };
    let is_reference = child
        .as_object()
        .is_some_and(|object| object.contains_key("rowBoundarySet"));
    if !is_reference {
        return Ok(false);
    }
    let site = format!("{pointer}/{member}/rowBoundarySet");
    let Some(object) = child.as_object().filter(|object| object.len() == 1) else {
        return Err((
            site,
            "a row boundary set reference is a mapping with only a rowBoundarySet member",
        ));
    };
    let Some(name) = object.get("rowBoundarySet").and_then(Value::as_str) else {
        return Err((
            site,
            "rowBoundarySet must be a local row boundary set identifier",
        ));
    };
    let Some(boundaries) = sets
        .get(name)
        .and_then(Value::as_array)
        .filter(|boundaries| !boundaries.is_empty())
    else {
        return Err((
            site,
            "rowBoundarySet must name a row boundary set declared in this file",
        ));
    };
    *child = Value::Array(boundaries.clone());
    Ok(true)
}

fn resolve_local_value_types(value: &mut Value) -> Result<(), (String, &'static str)> {
    let types = value
        .get("valueTypes")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    for collection in ["recordTypes", "extendRecordTypes", "actions"] {
        let member = if collection != "actions" {
            "fields"
        } else {
            "inputs"
        };
        // Record types, extensions and Actions are mappings keyed by id.
        // A collection in any other shape is left for the reader to refuse.
        let items: Vec<(String, &mut Value)> = match value.get_mut(collection) {
            Some(Value::Object(items)) => items
                .iter_mut()
                .map(|(key, item)| (key.replace('~', "~0").replace('/', "~1"), item))
                .collect(),
            Some(Value::Array(items)) => items
                .iter_mut()
                .enumerate()
                .map(|(index, item)| (index.to_string(), item))
                .collect(),
            _ => continue,
        };
        for (item_key, item) in items {
            let Some(fields) = item.get_mut(member).and_then(Value::as_array_mut) else {
                continue;
            };
            for (field_index, field) in fields.iter_mut().enumerate() {
                let Some(object) = field.as_object_mut() else {
                    continue;
                };
                let Some(reference) = object.remove("typeRef") else {
                    continue;
                };
                let Some(reference) = reference.as_str() else {
                    return Err((
                        format!("/{collection}/{item_key}/{member}/{field_index}/typeRef"),
                        "typeRef must be a local value type identifier",
                    ));
                };
                let Some(definition) = types.get(reference).and_then(Value::as_object) else {
                    return Err((
                        format!("/{collection}/{item_key}/{member}/{field_index}/typeRef"),
                        "typeRef must name a declared local value type",
                    ));
                };
                for (key, value) in definition {
                    if object.contains_key(key) {
                        return Err((
                            format!("/{collection}/{item_key}/{member}/{field_index}/{key}"),
                            "typeRef constraints cannot be overridden at the use site",
                        ));
                    }
                    object.insert(key.clone(), value.clone());
                }
            }
        }
    }
    Ok(())
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatisticalDatasetSource {
    pub id: LocalId,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// The Record type whose Records the statistics are about.
    pub record_type: String,
    // Set only when replaying sealed sources whose measure lists defined order.
    #[serde(skip)]
    pub(crate) historical_statistics: bool,
    pub population: registry_platform_predicate::PredicateExpr,
    /// The length of each period, the first one, and how a Record is placed in a period.
    pub period: StatisticalPeriodSource,
    /// Unit Record fields used to group every measure. Each field must be boolean or
    /// vocabulary-code, and each may appear once. `period`, `measure`, `value`,
    /// and `status` are reserved output columns and cannot be dimension field
    /// names. At most 12 dimensions.
    #[cfg_attr(feature = "schema", schemars(length(max = 12)))]
    pub dimensions: Vec<String>,
    /// The values the dataset publishes, one cell per period, dimension
    /// combination, and measure. Each id is unique, and at most one measure has
    /// type `count`. Omitting the member publishes one `count` measure named
    /// `count`; an empty map is refused.
    #[serde(
        default = "default_statistical_measures",
        deserialize_with = "registry_platform_yaml::id_keyed_or_list",
        serialize_with = "registry_platform_yaml::serialize_id_keyed",
        skip_serializing_if = "is_default_statistical_measures"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "statistical_measures_schema")
    )]
    pub measures: Vec<StatisticalMeasureSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure: Option<StatisticalDisclosureSource>,
    /// How `read-exact` reads compute. Required when a profile holds `read-exact` on the dataset, and refused otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exact_reads: Option<StatisticalExactReadsSource>,
    /// Post-commit observers of the fixed, identifier-only release event.
    /// Hooks never change the definition digest.
    #[serde(
        default,
        deserialize_with = "unique_ids",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub hooks: Vec<StatisticalReleaseHookSource>,
}

/// One observer of a statistical release lifecycle event, shaped like a
/// Proposal hook.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatisticalReleaseHookSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// Omit to observe both publication and withdrawal.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub transitions: UniqueSet<ReleaseEventTransition>,
    /// A `url` handler. A release observer answers nothing, so local
    /// handlers are refused.
    pub handler: HookHandlerSource,
}

impl registry_platform_yaml::Identified for StatisticalReleaseHookSource {
    fn id(&self) -> &str {
        &self.id
    }
}

/// The committed release changes a release hook observes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReleaseEventTransition {
    Published,
    Withdrawn,
}

impl ReleaseEventTransition {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Published => "published",
            Self::Withdrawn => "withdrawn",
        }
    }
}

/// The profile whose visibility `read-exact` reads of a statistical dataset compute under.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatisticalExactReadsSource {
    /// The profile whose caller-independent visibility an exact read computes under.
    pub access_profile: String,
}

/// One value a statistical dataset publishes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum StatisticalMeasureSource {
    /// The number of unit Records in the population.
    Count {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
    },
    /// The sum of an `int64` or `decimal` unit Record field over the
    /// population, at the field's scale. Records with no value for the field
    /// are left out. Not carried by a minimum-count-and-rounding release.
    Sum {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
        /// The unit Record field to add up.
        field: String,
    },
    /// The mean of an `int64` or `decimal` unit Record field over the records
    /// that have a value for it, rounded half away from zero to `scale`
    /// fractional digits. Not carried by a minimum-count-and-rounding release.
    Mean {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
        /// The unit Record field to average.
        field: String,
        /// Fractional digits of the reported mean, 0 to 38.
        #[serde(deserialize_with = "bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_DECIMAL_PRECISION>")
        )]
        scale: u8,
    },
    /// The number of distinct values of a `reference` field among the
    /// population's records. Records with no value for the field are left out.
    DistinctCount {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
        /// The unit Record `reference` field whose distinct values are counted.
        field: String,
    },
    /// One measure of the dataset over another, such as a sum over a count,
    /// rounded half away from zero to `scale` fractional digits. A cell whose
    /// denominator is zero has no value. Not carried by a minimum-count-and-rounding release.
    Ratio {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
        /// The `count`, `distinct-count` or `sum` measure to divide.
        numerator: LocalId,
        /// The `count`, `distinct-count` or `sum` measure to divide by, other
        /// than the numerator.
        denominator: LocalId,
        /// Fractional digits of the reported ratio, 0 to 38.
        #[serde(deserialize_with = "bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_DECIMAL_PRECISION>")
        )]
        scale: u8,
    },
    /// The percentile of an `int64` or `decimal` unit Record field over the
    /// records that have a value for it: the inverse of the empirical
    /// distribution function, averaging the two values either side of a
    /// boundary (Hyndman and Fan definition 2), so the median of an even number
    /// of values is the mean of the middle two. Rounded half away from zero to
    /// `scale` fractional digits. Not carried by a minimum-count-and-rounding release.
    Percentile {
        /// Names the measure on every cell that reports it.
        id: LocalId,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        label: Option<String>,
        #[serde(
            default,
            deserialize_with = "registry_platform_yaml::optional_display_text",
            skip_serializing_if = "Option::is_none"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::DisplayText>")
        )]
        description: Option<String>,
        /// The unit Record field to take the percentile of.
        field: String,
        /// Which percentile, 1 to 99; the median is 50.
        #[serde(deserialize_with = "bounded_u8::<_, 1, 99>")]
        #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1, 99>"))]
        percentile: u8,
        /// Fractional digits of the reported percentile, 0 to 38.
        #[serde(deserialize_with = "bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_DECIMAL_PRECISION>")
        )]
        scale: u8,
    },
}
registry_platform_yaml::tagged_union!(StatisticalMeasureSource, tag = "type");
serialize_tagged_union!(StatisticalMeasureSource, tag = "type");

impl registry_platform_yaml::Identified for StatisticalMeasureSource {
    fn id(&self) -> &str {
        self.id().as_str()
    }
}

#[cfg(feature = "schema")]
fn statistical_measures_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema = registry_platform_yaml::id_keyed_schema::<StatisticalMeasureSource>(generator);
    schema.insert("minProperties".to_owned(), 1.into());
    schema.insert(
        "default".to_owned(),
        serde_json::json!({"count":{"type":"count"}}),
    );
    schema
}

impl StatisticalMeasureSource {
    pub fn display(&self) -> PresentationSource {
        let (label, description) = match self {
            Self::Count {
                label, description, ..
            }
            | Self::Sum {
                label, description, ..
            }
            | Self::Mean {
                label, description, ..
            }
            | Self::DistinctCount {
                label, description, ..
            }
            | Self::Ratio {
                label, description, ..
            }
            | Self::Percentile {
                label, description, ..
            } => (label, description),
        };
        PresentationSource {
            label: label.clone(),
            description: description.clone(),
        }
    }

    pub fn id(&self) -> &LocalId {
        match self {
            Self::Count { id, .. }
            | Self::Sum { id, .. }
            | Self::Mean { id, .. }
            | Self::DistinctCount { id, .. }
            | Self::Ratio { id, .. }
            | Self::Percentile { id, .. } => id,
        }
    }
}

fn default_statistical_measures() -> Vec<StatisticalMeasureSource> {
    vec![StatisticalMeasureSource::Count {
        id: LocalId::new("count").expect("`count` is a local id"),
        label: None,
        description: None,
    }]
}

fn is_default_statistical_measures(measures: &[StatisticalMeasureSource]) -> bool {
    measures == default_statistical_measures()
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum StatisticalPeriodSource {
    /// Count what happened during a period: a Record belongs to the period its date falls
    /// in.
    Flow {
        /// Date field on the unit Record that places each row in a period.
        field: String,
        /// How long a period is.
        granularity: StatisticalPeriodGranularitySource,
        /// The earliest period callers can ask for, written like the periods themselves:
        /// `2026-01-31`, `2026-01`, `2026-Q1` or `2026`.
        first_period: String,
    },
    /// Count what is in force on the last day of a period, or today for the current one.
    Stock {
        /// How long a period is.
        granularity: StatisticalPeriodGranularitySource,
        /// The earliest period callers can ask for, written like the periods themselves:
        /// `2026-01-31`, `2026-01`, `2026-Q1` or `2026`.
        first_period: String,
        validity: StatisticalValiditySource,
    },
}
registry_platform_yaml::tagged_union!(StatisticalPeriodSource, tag = "type");
serialize_tagged_union!(StatisticalPeriodSource, tag = "type");

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatisticalPeriodGranularitySource {
    Day,
    Month,
    Quarter,
    Year,
}

/// The scalar `temporal`, or a mapping naming the validity fields.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StatisticalValiditySource {
    Temporal(StatisticalTemporalValiditySource),
    Fields(StatisticalValidityFieldsSource),
}
registry_platform_yaml::shape_union!(StatisticalValiditySource {
    scalar => Temporal,
    mapping => Fields,
});

impl Serialize for StatisticalValiditySource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Temporal(temporal) => temporal.serialize(serializer),
            Self::Fields(fields) => fields.serialize(serializer),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum StatisticalTemporalValiditySource {
    Temporal,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct StatisticalValidityFieldsSource {
    /// Required date field on the unit Record marking the start of validity.
    pub from: String,
    /// Optional date field marking the end of validity. A missing or null end
    /// leaves the row valid until a later bound is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
}

/// How a statistical release protects the values it states.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum StatisticalDisclosureSource {
    /// Count and distinct-count cells below `minimumCount` are suppressed and
    /// counts are rounded to a multiple of `roundingBase`. `minimumCount`
    /// counts the distinct contributors of a cell (`contributor`), for every
    /// measure, while a published count still counts Records. A sum cell is
    /// also suppressed when the p% rule finds it dominated; an `int64` sum is
    /// rounded like a count and a decimal sum is exact. A release carries
    /// counts and distinct counts; a sum is held until its disclosure rules
    /// are reviewed, and a mean, ratio or percentile is read live or released
    /// exactly. A dataset that declares a sum and grants `publish` also names
    /// the p of the p% rule (`dominancePercent`); every other dataset omits
    /// it.
    MinimumCountAndRounding {
        /// At least 3: at 2, a suppressed positive count identifies exactly
        /// one unit. Changing it gives the dataset a new definition digest,
        /// and so a new release series.
        // The reader admits 2 so a package sealed before the floor rose still
        // verifies; the compiler refuses 2 in authored input.
        #[serde(deserialize_with = "bounded_u64::<_, 2, MAX_EXACT_JSON_INTEGER>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU64<3, MAX_EXACT_JSON_INTEGER>")
        )]
        minimum_count: u64,
        /// At least 2. A value above twice `minimumCount` is admitted with a
        /// finding: a published count can then round to zero.
        #[serde(deserialize_with = "bounded_u64::<_, 2, MAX_EXACT_JSON_INTEGER>")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU64<2, MAX_EXACT_JSON_INTEGER>")
        )]
        rounding_base: u64,
        /// Who stands behind a cell: a cell is withheld when fewer than
        /// `minimumCount` contributors stand behind it. Required, with no
        /// default: `each-record` states that each Record is a different
        /// person or organisation, and `field` names the reference field to
        /// the person or organisation when one may own several Records.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        contributor: Option<StatisticalContributorSource>,
        /// The p of the p% rule, 1 to 100: a sum cell is withheld when the
        /// values outside its two largest contributors total less than p% of
        /// the largest. Required when the dataset declares a sum and grants
        /// `publish`, and refused otherwise.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "optional_bounded_u8::<_, 1, 100>"
        )]
        #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<1, 100>>"))]
        dominance_percent: Option<u8>,
    },
    /// A release states every measure exactly. Admitted only when
    /// the unit Record type, every field the dataset reads, and every Record
    /// type a derived field reads from are classified `public`.
    ExactPublicValues {},
}
registry_platform_yaml::tagged_union!(StatisticalDisclosureSource, tag = "type");
serialize_tagged_union!(StatisticalDisclosureSource, tag = "type");

/// Who stands behind a cell of a minimum-count-and-rounding dataset, for its
/// minimum count and the dominance rule of a released sum.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum StatisticalContributorSource {
    /// A cell's contributors are the Records its `reference` field names, so
    /// one contributor may own many unit Records.
    Field {
        /// The unit Record `reference` field naming the contributor. The
        /// publisher, or without a publisher every profile that computes the
        /// dataset's cells, must be able to read it.
        field: String,
    },
    /// Each unit Record is its own contributor: the owner's statement that
    /// one Record is one person or organisation.
    EachRecord {},
}
registry_platform_yaml::tagged_union!(StatisticalContributorSource, tag = "type");
serialize_tagged_union!(StatisticalContributorSource, tag = "type");

/// The largest integer a JSON number carries exactly, the bound of a
/// statistical disclosure parameter.
pub const MAX_EXACT_JSON_INTEGER: u64 = 9_007_199_254_740_991;

/// Declared consent recipients. Organization and group ids share one
/// namespace and form the append-only `registry-recipients` vocabulary.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecipientsSource {
    /// The organizations that may receive data when a person consents.
    #[serde(default)]
    pub organizations: Vec<RecipientOrganizationSource>,
    /// Named groups of organizations, so that one consent can name several at once.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub groups: Vec<RecipientGroupSource>,
}

/// One organization that may receive data. An organization without clients is retired,
/// and its code stays valid in existing consents.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecipientOrganizationSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub name: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub contact: String,
    /// The OAuth clients that act for this organization. A client belongs to one
    /// organization only. Leave this empty to retire the organization.
    pub clients: Vec<String>,
}

/// A frozen, named list of declared organizations. Groups do not nest.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecipientGroupSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub name: String,
    /// The organizations in the group, by id.
    pub members: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistryIdentitySource {
    #[serde(rename(deserialize = "registry-platform-yaml/shared-block/identity"))]
    #[cfg_attr(feature = "schema", schemars(flatten))]
    pub identity: registry_platform_yaml::ProjectIdentity,
    /// The language of the labels in this project, as a language tag such as `en`.
    pub default_language: String,
    /// The web address the registry's published identifiers start with. Production
    /// refuses a placeholder such as `https://registry.invalid`.
    // Keep omissions in the compiler's field-specific diagnostic domain while
    // telling schemars not to inherit serde's compatibility default. Published
    // schemas therefore structurally require a non-null string member.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(!default))]
    pub canonical_base_iri: String,
    #[serde(default)]
    pub title_field: Option<String>,
    /// The IANA time zone the registry answers "today" in, such as
    /// `Asia/Colombo`. Required when the project reads a date-interval
    /// `:current`, compares a guard with `today`, calls
    /// `registry_context.evaluation_date()` on a live read, or declares a
    /// statistics dataset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
}

impl std::ops::Deref for RegistryIdentitySource {
    type Target = registry_platform_yaml::ProjectIdentity;

    fn deref(&self) -> &Self::Target {
        &self.identity
    }
}

impl Serialize for RegistryIdentitySource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeMap;

        let mut project = serializer.serialize_map(None)?;
        project.serialize_entry("id", &self.identity.id)?;
        project.serialize_entry("version", &self.identity.version)?;
        project.serialize_entry("defaultLanguage", &self.default_language)?;
        project.serialize_entry("canonicalBaseIri", &self.canonical_base_iri)?;
        for (key, value) in [
            ("label", &self.identity.label),
            ("description", &self.identity.description),
            ("titleField", &self.title_field),
            ("timezone", &self.timezone),
        ] {
            if let Some(value) = value {
                project.serialize_entry(key, value)?;
            }
        }
        project.end()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PackageIdentitySource {
    /// The revision of your source this project comes from, such as a commit. BReg
    /// records it in the package but does not compare it with your repository.
    pub source_revision: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionSource {
    /// The access profile that decides what the catalogue may describe. A Record type or
    /// field this profile cannot read is left out.
    pub access_profile: String,
    /// The most sensitive label the catalogue may describe. Record types and fields above
    /// it are left out.
    pub classification_ceiling: Classification,
    /// The catalogue itself: its address, title, publisher and the standards it follows.
    pub catalog: ManifestProjectionCatalogSource,
    /// The public authorities the catalogue names. Each public service names its
    /// competent authority from here by id.
    pub authorities: Vec<ManifestProjectionAuthoritySource>,
    /// The public services this registry supports.
    pub public_services: Vec<ManifestProjectionPublicServiceSource>,
    /// The datasets to describe. Every `primaryDataset` of a Record type must be here,
    /// and every dataset here needs at least one Record type.
    pub datasets: Vec<ManifestProjectionDatasetSource>,
    /// The services through which the datasets can be used, such as an API.
    pub data_services: Vec<ManifestProjectionDataServiceSource>,
    /// The forms in which a dataset can be obtained, such as a download.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub distributions: Vec<ManifestProjectionDistributionSource>,
    /// Titles and meanings to add to Record types. A Record type the access profile can
    /// read is described even when it is not named here.
    #[serde(default)]
    pub entities: Vec<ManifestProjectionEntitySource>,
    /// Public identifiers for your vocabularies and their codes. A vocabulary must be
    /// used by a field the catalogue describes.
    #[serde(default)]
    pub vocabularies: Vec<ManifestProjectionVocabularySource>,
}

/// One plain string, or a mapping from language tag to text.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ManifestProjectionTextSource {
    Plain(registry_platform_yaml::DisplayText),
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<registry_platform_yaml::DisplayText>")
    )]
    Localized(BTreeMap<ExternalId, registry_platform_yaml::DisplayText>),
}
registry_platform_yaml::shape_union!(ManifestProjectionTextSource {
    scalar => Plain,
    mapping => Localized,
});

impl Serialize for ManifestProjectionTextSource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Plain(text) => text.serialize(serializer),
            Self::Localized(texts) => texts.serialize(serializer),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionCatalogSource {
    #[serde(deserialize_with = "url_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    pub base_url: String,
    pub title: ManifestProjectionTextSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ManifestProjectionTextSource>,
    /// The organization that publishes the catalogue.
    pub publisher: ManifestProjectionPublisherSource,
    /// The identifier that data-sharing partners know the publisher by. When left out,
    /// partners see `baseUrl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub participant_id: Option<String>,
    /// The web addresses of the standards the catalogue follows.
    #[serde(default)]
    pub conforms_to: Vec<String>,
    /// The versions of the technical standards the catalogue uses.
    #[serde(default)]
    pub standards: ManifestProjectionStandardsSource,
    /// The application profiles the catalogue follows. Only `bregdcat-ap`, `cpsv-ap` and
    /// `dcat-ap` are supported.
    #[serde(default)]
    pub application_profiles: Vec<ManifestProjectionApplicationProfileSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionStandardsSource {
    /// The DCAT version, such as `3.0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dcat: Option<String>,
    /// The SHACL version, such as `1.1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shacl: Option<String>,
    /// The JSON Schema version, such as `2020-12`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub json_schema: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionApplicationProfileSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The version of the profile, such as `3.0.0`.
    pub version: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionPublisherSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub name: String,
    /// The web address that identifies the publisher.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
    /// What kind of authority the publisher is, as the web address of a term.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_type: Option<String>,
}

/// A public authority the catalogue names.
// Shaped like the catalogue publisher. It projects to a Registry Manifest
// `authorities[]` entry.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionAuthoritySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub name: String,
    /// The web address that identifies the authority. When left out, one is made from
    /// `canonicalBaseIri` and the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
    /// What kind of authority it is, as the web address of a term.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authority_type: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionDatasetSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The web address that identifies the dataset. When left out, one is made from
    /// `canonicalBaseIri` and the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
    /// The version of the dataset, as text for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    pub title: ManifestProjectionTextSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ManifestProjectionTextSource>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub owner: Option<String>,
    /// How far along the dataset is in its life.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<ManifestProjectionDatasetStatus>,
    /// The web addresses of the standards or data models the dataset follows.
    #[serde(default)]
    pub conforms_to: Vec<String>,
    /// The web addresses of the laws the dataset falls under.
    #[serde(default)]
    pub applicable_legislation: Vec<String>,
    /// The web address that identifies the area the dataset covers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spatial_coverage: Option<String>,
    /// Another access profile for this dataset. A dataset with a profile other than the
    /// catalogue's own is left out of what is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_profile: Option<String>,
    /// Another ceiling for this dataset. A dataset with a higher one than the catalogue's
    /// own is left out of what is published.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub classification_ceiling: Option<Classification>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionPublicServiceSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub title: ManifestProjectionTextSource,
    /// The authority under `authorities` that is legally responsible for this service.
    // Projects to CPSV-AP `hasCompetentAuthority`.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub competent_authority: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionDataServiceSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The web address that identifies the service. When left out, one is made from
    /// `canonicalBaseIri` and the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
    pub title: ManifestProjectionTextSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ManifestProjectionTextSource>,
    #[serde(deserialize_with = "url_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    pub endpoint_url: String,
    /// The web address of a document that describes the service, such as its OpenAPI
    /// file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint_description: Option<String>,
    /// The web address of the standard the service follows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conforms_to: Option<String>,
    /// The datasets this service gives access to, by id.
    pub serves_datasets: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionDistributionSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The dataset that can be obtained in this form.
    pub dataset: String,
    /// The data service that delivers it, by id. That service must also name the dataset.
    /// Write at least one of this, `accessUrl` and `downloadUrl`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_service: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_url_text"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<Url>"))]
    pub access_url: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_url_text"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<Url>"))]
    pub download_url: Option<String>,
    /// The media type, such as `text/csv`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_type: Option<String>,
    /// The format, as text for people.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<ManifestProjectionTextSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ManifestProjectionTextSource>,
    /// The web address that identifies this form of the dataset. When left out, one is
    /// made from `canonicalBaseIri` and the id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionEntitySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<ManifestProjectionTextSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<ManifestProjectionTextSource>,
    /// The web address of the public concept this Record type stands for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub concept_uri: Option<String>,
    /// The fields that identify a Record of this type.
    #[serde(default)]
    pub identifiers: Vec<ManifestProjectionIdentifierSource>,
    /// Meanings to add to fields. A field the access profile cannot read is refused here.
    #[serde(default)]
    pub fields: Vec<ManifestProjectionFieldSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionIdentifierSource {
    /// The field that holds the identifier. The access profile must be able to read it.
    pub field: String,
    /// What kind of identifier it is, such as `local` or `uuid`.
    pub kind: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionFieldSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The web addresses of the public concepts this field stands for. Not for a
    /// reference field.
    #[serde(default)]
    pub concepts: Vec<String>,
    /// The unit the value is measured in. Not for a reference field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unit: Option<String>,
    /// The language of the text in this field. Not for a reference field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// What the other Record is to this one, such as `operator`. Only for a reference
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_role: Option<String>,
    /// The web address of the public concept the link stands for. Only for a reference
    /// field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relationship_concept_uri: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionVocabularySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The web address that identifies the set of codes.
    pub scheme_iri: String,
    /// The version of the set of codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The web address of a page with more about the set of codes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_reference: Option<String>,
    /// Public identifiers and labels for single codes. A code left out is still
    /// published, as the bare code.
    #[serde(default)]
    pub concepts: Vec<ManifestProjectionVocabularyConceptSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestProjectionVocabularyConceptSource {
    /// The code. It must be one that a field the catalogue describes may hold.
    pub code: String,
    /// The web address that identifies what the code means.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub iri: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<ManifestProjectionTextSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ManifestProjectionDatasetStatus {
    UnderDevelopment,
    Active,
    Completed,
    Deprecated,
    Withdrawn,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ModuleLockSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The version the module must state. A module with another version is refused.
    pub version: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_digest_text"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<Digest>"))]
    pub digest: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RegistryModule {
    /// Stable module identifier, referenced by the project's module lock.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// Module version recorded alongside its content digest in the project.
    pub version: String,
    /// Identifiers of modules that must be applied before this module.
    #[serde(default)]
    pub dependencies: Vec<String>,
    /// The Record types this module adds, each by its id.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        rename = "recordTypes",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<EntitySource>")
    )]
    pub entities: Vec<EntitySource>,
    /// What this module adds to Record types that the project or another module declares,
    /// each by the id of that Record type. It can add to them but not change what is
    /// there.
    // Written as a mapping keyed by the extended Record type and held sorted by it.
    #[serde(
        default,
        rename = "extendRecordTypes",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<EntityExtensionSource>")
    )]
    pub extend_entities: Vec<EntityExtensionSource>,
    /// Value types declared once and used by several fields and inputs through `typeRef`,
    /// such as a postal code. A change here changes every use.
    #[serde(default, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<ReusableValueTypeSchema>")
    )]
    pub value_types: BTreeMap<String, FieldTypeSource>,
    /// Named lists of row boundaries, declared once and referenced as
    /// `rowBoundaries: {rowBoundarySet: <id>}` wherever a row reach is written
    /// in this file. A reference expands to the set's boundaries when the file
    /// is read, so each grant still states its own reach. A set holds at least
    /// one boundary and is never `unrestricted`.
    #[serde(default, skip_serializing, deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<RowBoundarySetSource>")
    )]
    pub row_boundary_sets: BTreeMap<String, RowBoundarySetSource>,
    /// The scripts that decide what an Action writes, each by its id.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        rename = "actionPlans",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<FunctionSource>")
    )]
    pub functions: Vec<FunctionSource>,
    /// Named operations this module adds, each by its id. Nobody can invoke one until an
    /// access profile of the project grants it.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "registry_platform_yaml::id_keyed_schema::<ActionSource>")
    )]
    pub actions: Vec<ActionSource>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ModuleAssetSource {
    pub module: Option<String>,
    pub path: String,
    pub bytes: Vec<u8>,
}

/// Named items read as the shared reader's `UniqueIdList`: an id one list
/// writes twice is refused with `config.duplicate-id` at the second item's
/// `id` (CFG-ID-5).
fn unique_ids<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + registry_platform_yaml::Identified,
{
    registry_platform_yaml::UniqueIdList::<T>::deserialize(deserializer)
        .map(registry_platform_yaml::UniqueIdList::into_vec)
}

/// A set written as a list, read as the shared reader's `UniqueList` and kept
/// in the order written: a repeated item is refused with
/// `config.duplicate-item` at the repeat (CFG-ID-6).
fn unique_items<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Eq + std::hash::Hash,
{
    registry_platform_yaml::UniqueList::<T>::deserialize(deserializer)
        .map(|items| items.into_iter().collect())
}

impl registry_platform_yaml::Identified for FunctionSource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for DatasetSource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for ReviewAuthoritySource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for VocabularySource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for StatisticalDatasetSource {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

impl registry_platform_yaml::Identified for ActionSource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for ModuleLockSource {
    fn id(&self) -> &str {
        &self.id
    }
}

/// An extension is named by the Record type it extends, so that is its key.
impl registry_platform_yaml::Identified for EntityExtensionSource {
    const KEY_MEMBER: &'static str = "recordType";

    fn id(&self) -> &str {
        &self.entity
    }
}

impl registry_platform_yaml::Identified for EntitySource {
    fn id(&self) -> &str {
        &self.id
    }
}

impl registry_platform_yaml::Identified for DisclosureConditionSource {
    fn id(&self) -> &str {
        &self.id
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntitySource {
    /// The name of this Record type in generated client code, starting with a capital
    /// letter. Defaults to the id in CamelCase.
    #[serde(default)]
    pub api_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// The string or text field that names a Record for people, such as its name. When
    /// left out, BReg looks for a suitable field itself. A reader who may not read this
    /// field gets no title.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
    #[serde(default, skip_serializing_if = "GroupingSource::is_empty")]
    pub presentation: GroupingSource,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The dataset under `datasets` these Records belong to. If the project has a
    /// `manifestProjection`, the dataset must be described there too.
    // See RegistryIdentitySource::canonical_base_iri. New authoring schemas
    // require this member; serde's empty compatibility value only exists so
    // compilation can report the stable membership diagnostic.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(!default))]
    pub primary_dataset: String,
    /// The name in the web address of these Records: `/v1/records/` followed by this
    /// value. Changing it breaks every client that uses the old address.
    pub route: String,
    /// Whether a Record can change after it is created. `create-only` refuses every patch
    /// and tombstone, by direct writes, Actions and Proposals alike.
    pub mutation_mode: MutationMode,
    /// Let an access profile grant `tombstone`, which withdraws a Record. The Record
    /// leaves every list but its history is kept, so this erases nothing. Refused with
    /// `create-only`. Defaults to false.
    #[serde(default)]
    pub tombstone: bool,
    /// How much one batch request, or one part of an import, may carry. Needed when an
    /// access profile grants `batch` or `import`.
    #[serde(default)]
    pub batch: Option<BatchSource>,
    /// How sensitive the Records are. This label does not hide them from anyone: access
    /// profiles decide who reads them. It limits what a published catalogue may describe,
    /// and the project check warns about broad access unless it is `public`. Defaults to
    /// `internal`.
    #[serde(default = "default_classification")]
    pub classification: Classification,
    /// The values each Record holds.
    #[serde(default)]
    pub fields: Vec<FieldSource>,
    /// Serve the Records as points or areas on a map, besides the ordinary form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geojson: Option<GeoJsonSource>,
    /// Slots that each keep one file with a Record. An immediate Action or an applied
    /// Proposal puts the file there, and it never changes afterwards.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub attachments: Vec<RecordAttachmentSlotSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership: Option<MembershipDeclarationSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hierarchy: Option<HierarchyDeclarationSource>,
    /// Requirements every access profile must meet to grant anything on these Records,
    /// including profiles that modules add.
    #[serde(
        default,
        deserialize_with = "sentinel::access_requirements",
        serialize_with = "sentinel::serialize_access_requirements",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<sentinel::AuthoredAccessRequirements>")
    )]
    pub access_requirements: Option<AccessRequirementsSource>,
    /// Keep a history of who read a Record, for the person it is about. It is separate
    /// from the operational audit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_log: Option<AccessLogSource>,
    /// Rules the database checks on every write, whoever makes it.
    #[serde(default)]
    pub constraints: Vec<ConstraintSource>,
    /// Database indexes that keep filtered and sorted reads fast when there are many
    /// Records. They change no result and no rule.
    #[serde(default)]
    pub indexes: Vec<IndexSource>,
    /// What callers may do with the Records of this type, by profile id. Only a module
    /// may write this. In registry.yaml it is always refused: write the top-level
    /// `accessProfiles` there instead.
    // Read through the sentinels a project profile uses.
    #[serde(
        default,
        deserialize_with = "sentinel::module_access_profiles",
        serialize_with = "sentinel::serialize_module_access_profiles"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "sentinel::module_access_profiles_schema")
    )]
    pub access_profiles: Vec<AccessProfileSource>,
    /// What to run after a Record of this type changes or is read. A hook runs after the
    /// write is saved, so it cannot stop it.
    #[serde(default)]
    pub hooks: Vec<HookSource>,
    /// Rules that withhold the record, its history or named fields from profiles they do not exempt.
    // Written as a mapping keyed by id (CFG-ID-5) and held sorted by id.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "registry_platform_yaml::id_keyed_by_local_id",
        serialize_with = "registry_platform_yaml::serialize_id_keyed"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "registry_platform_yaml::id_keyed_schema_bounded::<DisclosureConditionSource, 0, 8>"
        )
    )]
    pub disclosure_conditions: Vec<DisclosureConditionSource>,
    /// The period in which a Record holds true, so that callers can ask what was in force
    /// on a date.
    #[serde(default)]
    pub temporal: Option<TemporalSource>,
    /// Read-only fields that SQL calculates from Records. The SQL sees only the rows the
    /// reader may read, so two readers can get different totals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived: Vec<DerivedSource>,
    /// Ways to find one Record by exact values instead of its id. Nobody can use one
    /// until an access profile grants it.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "lookups")]
    pub selector_profiles: Vec<SelectorProfileSource>,
    /// Immediate Actions that run by themselves when a time stored in the Record arrives.
    /// None runs until the project enables it under `timerGrants`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "unique_ids"
    )]
    pub timers: Vec<TimerSource>,
    /// Ways from a Record of this type to related Records of another type. Nobody can
    /// follow one until an access profile grants it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_paths: Vec<ReadPathSource>,
    /// Which changes need a Proposal. An operation left out can be written directly by a
    /// profile that grants it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_policy: Option<MutationPolicySource>,
    /// Makes the Records of this type consent decisions by the person concerned, which
    /// `requireConsent` permissions check before returning a subject's row.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_record: Option<ConsentRecordSource>,
    /// Declares this record type's rows as event records: which fields
    /// say what the row is about, when it happened, when it takes effect, what
    /// it was recorded from and what it corrects. It adds no storage, endpoint
    /// or authority.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_record: Option<EventRecordSource>,
}

/// The record-level mapping of stored fields onto event record roles.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventRecordSource {
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// What the event record is about. At least one, at most 16.
    // The serde default only lets compilation report the stable emptiness diagnostic.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(!default))]
    pub subjects: Vec<EventRecordRoleSource>,
    /// A `string` or `text` field holding a human summary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub summary: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub occurred_at: Option<EventRecordTimeSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective: Option<EffectiveTimeSource>,
    /// What the event record was recorded from. Recording a reference is not
    /// verifying it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sources: Vec<EventRecordRoleSource>,
    /// The earlier event record this one corrects or replaces. That Record itself stays
    /// as it was.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correction: Option<EventRecordCorrectionSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_event_id: Option<SourceEventIdSource>,
}

/// One named role played by a stored field.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventRecordRoleSource {
    /// What the value is to the event, such as `applicant`. A role can be used only once
    /// among `subjects` and `sources` together.
    pub role: String,
    /// The stored field that holds the value. A field can have only one role.
    pub field: String,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// Asserts the record type a native reference field points at.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// Marks the field as an opaque identifier owned by another system.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external: Option<ExternalReferenceSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExternalReferenceSource {
    /// Absolute URI naming the system that owns the identifier.
    pub namespace: String,
}

/// When it happened: a moment (`at`), or an interval (`start` and `meaning`, with an
/// optional `end`).
// Flat optional members let the compiler address each shape error at its authored path.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventRecordTimeSource {
    /// The date or timestamp field that holds the moment. Write either this or an
    /// interval with `start` and `meaning`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// The date or timestamp field that holds when the interval starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    /// The field that holds when the interval ends, of the same type as `start`. Required
    /// when `meaning` is `within`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meaning: Option<IntervalMeaning>,
}

/// A point or a span of effect. An open end means the effect has no end.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EffectiveTimeSource {
    /// The date or timestamp field that holds when the event takes effect. Write either
    /// this or `start`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<String>,
    /// The date or timestamp field that holds when the effect starts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub start: Option<String>,
    /// The field that holds when the effect ends, of the same type as `start`. Omit when
    /// it has no end.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
}

/// What an event record's interval says about the event.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum IntervalMeaning {
    /// The event lasted from start to end.
    Span,
    /// The event happened at an unknown instant between start and end.
    Within,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventRecordCorrectionSource {
    /// A reference to a record type that also declares an event record.
    pub field: String,
    pub relation: CorrectionRelation,
}

/// How a later event record relates to the one it names.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CorrectionRelation {
    /// Amends an error in the named event record.
    Corrects,
    /// Replaces the named event record as the current interpretation.
    Supersedes,
}

/// The identifier an event record carries from the system it was recorded from.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SourceEventIdSource {
    /// The string or uuid field that holds the identifier.
    pub field: String,
    /// Absolute URI naming the identifier's namespace. Exactly one of
    /// `namespace` and `namespaceField` is declared.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// The string or vocabulary-code field that says which system issued the identifier.
    /// Write either this or `namespace`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace_field: Option<String>,
    pub duplicates: DuplicatePolicy,
    /// The unique constraint of this Record type that enforces `duplicates: reject`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constraint: Option<String>,
}

/// What the author says about the same source event arriving twice.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DuplicatePolicy {
    Reject,
    Allow,
}

/// Maximum subjects or sources one event record declares.
pub const MAX_EVENT_RECORD_ROLES: usize = 16;

/// Maximum UTF-8 bytes in an event record namespace.
pub const MAX_EVENT_RECORD_NAMESPACE_BYTES: usize = 512;

/// Maximum retained subject-facing access-log window.
pub const MAX_ACCESS_LOG_RETENTION_DAYS: u16 = 3_650;
/// Maximum length of a plaintext subject identifier stored on a logged entity.
pub const MAX_ACCESS_LOG_SUBJECT_CHARACTERS: u32 = 512;
/// Maximum explicit intermediary clients trusted by one logged entity.
pub const MAX_ACCESS_LOG_TRUSTED_INTERMEDIARIES: usize = 64;
/// Maximum delayed-disclosure policies declared by one logged entity.
pub const MAX_ACCESS_LOG_EXEMPTIONS: usize = 64;
/// Maximum UTF-8 bytes in a delayed-disclosure policy reason.
pub const MAX_ACCESS_LOG_EXEMPTION_REASON_BYTES: usize = 256;

const fn default_access_log_retention_days() -> u16 {
    90
}

/// What the person a Record is about may later see of who read it, and for how long.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccessLogSource {
    /// Plaintext stored string or text field (required or optional) matched to the subject's verified principal. Records with no subjectField value are never disclosed on /access-log until populated.
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 64), regex(pattern = "^[a-z][a-z0-9_-]*$"))
    )]
    pub subject_field: String,
    /// How many days each read is kept before it is erased. Defaults to 90.
    #[serde(default = "default_access_log_retention_days")]
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3_650)))]
    pub retention_days: u16,
    /// Verified intermediary client IDs allowed to forward original requester attribution.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    #[cfg_attr(feature = "schema", schemars(length(max = 64)))]
    pub trusted_intermediaries: UniqueSet<String>,
    /// Access profiles whose entries become subject-visible only after a policy delay.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            schema_with = "local_id_map_schema::<AccessLogExemptionSource>",
            extend("maxProperties" = MAX_ACCESS_LOG_EXEMPTIONS)
        )
    )]
    #[serde(deserialize_with = "local_id_map")]
    pub exemptions: BTreeMap<String, AccessLogExemptionSource>,
}

/// Delayed subject disclosure for reads under one access profile.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccessLogExemptionSource {
    /// Record type whose access profile authorizes the read. Omitted for direct reads of the logged record type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(length(min = 1, max = 64), regex(pattern = "^[a-z][a-z0-9_-]*$"))
    )]
    #[serde(rename = "sourceRecordType")]
    pub source_entity: Option<String>,
    /// Why the read is shown later. It is kept and audited with each delayed read. At
    /// most 256 bytes.
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "access_log_exemption_reason_schema")
    )]
    pub reason: String,
    /// How many days after the read the person can see it. It must be less than
    /// `retentionDays`.
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 3_649)))]
    pub delay_days: u16,
}

#[cfg(feature = "schema")]
fn access_log_exemption_reason_schema(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let display_text = generator.subschema_for::<registry_platform_yaml::DisplayText>();
    schemars::json_schema!({
        "allOf": [
            display_text,
            {"type": "string", "minLength": 1, "maxLength": 256}
        ]
    })
}

/// Which fields of the consent Record type hold the parts of a decision. Consent checks
/// read these fields and no other.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConsentRecordSource {
    /// A reference field naming the protected subject row.
    pub subject: String,
    /// A vocabulary-code field bound to `registry-recipients`.
    pub recipient: String,
    /// A vocabulary-code field compared with the verified request purpose.
    pub purpose: String,
    /// A vocabulary-code field bound to `registry-consent-scopes`.
    pub scope: String,
    pub decision: ConsentDecisionSource,
    pub validity: ConsentValiditySource,
}

/// Maps the adopter's decision codes onto the engine's decision sets.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConsentDecisionSource {
    /// The vocabulary-code field that holds the decision.
    pub field: String,
    /// Codes that give consent.
    pub gives: Vec<String>,
    /// Codes that supersede every give on the same key ordered no later.
    pub revokes: Vec<String>,
    /// Revoke codes never shown to recipients.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refusals: Vec<String>,
}

/// Validity of a consent decision. Every give expires within
/// `maximumDurationDays`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConsentValiditySource {
    /// The field that holds when a consent starts to count. It must be a required
    /// timestamp field.
    pub from: String,
    /// An optional timestamp field ending the give earlier than
    /// `maximumDurationDays`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until: Option<String>,
    /// The longest a give lasts, in whole days of 24 hours: at most 3652,
    /// ten years.
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_CONSENT_DURATION_DAYS>")
    )]
    pub maximum_duration_days: u32,
}

/// The longest a consent give may last: the whole days in ten years of
/// 365.25 days.
pub const MAX_CONSENT_DURATION_DAYS: u32 = 3652;

/// A consent that must currently hold before the caller may read a Record.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ConsentRequirementSource {
    /// The consent Record type to check.
    pub record: String,
    /// The field of the granted Record type that names whose consent is needed, or `id`
    /// when the Record is that person.
    pub on: String,
}

/// Who an action creates consent rows for.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentIssuerSource {
    /// The person concerned decides, recognised through a Record that links them to their
    /// sign-in.
    #[serde(rename = "self")]
    Subject,
    /// A reviewed steward act on the subject's behalf.
    Steward,
}

/// A request may declare at most eight independently governed binary slots.
pub const MAX_ATTACHMENT_SLOTS: usize = 8;
/// Maximum intrinsic review questions retained for one frozen submission.
pub const MAX_MIRRORED_REVIEW_ASKS: usize = 50;
/// Bounds both database content and optional external storage operations.
pub const MAX_ATTACHMENT_BYTES: u32 = 16 * 1024 * 1024;
pub const MAX_ATTACHMENT_CONTENT_TYPES: usize = 16;
pub const MAX_ATTACHMENT_DOCUMENT_TYPES: usize = 16;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachmentSlotSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The name an applicant sees for this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub label: Option<String>,
    /// Help text shown beside the file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub description: Option<String>,
    /// Submit always needs this file.
    #[serde(default)]
    pub required: bool,
    /// Predicate over the Action's inputs and the Proposal's other slots that
    /// makes this file required at Submit when true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    /// Predicate over the Action's inputs and the Proposal's other slots that
    /// restricts when Submit accepts a file in this slot.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    /// The documents this slot accepts. An upload states one of them. It is the
    /// applicant's statement, which a reviewer confirms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(extend("minItems" = 1, "maxItems" = MAX_ATTACHMENT_DOCUMENT_TYPES))
    )]
    pub document_types: Option<Vec<AttachmentDocumentTypeSource>>,
    /// The largest file this slot accepts, in bytes, up to 16,777,216. A larger upload is
    /// refused.
    #[serde(deserialize_with = "bounded_u32::<_, 1, MAX_ATTACHMENT_BYTES>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_ATTACHMENT_BYTES>")
    )]
    pub maximum_bytes: u32,
    /// The media types the slot accepts, such as `application/pdf`. Write 1 to 16 exact
    /// lowercase types without wildcards or parameters. Any other upload is refused.
    pub content_types: Vec<String>,
    /// How sensitive the file is. This label does not decide who may download it: grant
    /// that with `readableAttachments`. A Record slot that keeps the file must be at
    /// least as sensitive.
    pub classification: Classification,
}

/// One document an attachment slot accepts.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AttachmentDocumentTypeSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The name of the document an applicant chooses from.
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub label: String,
}

/// Supporting files added to the current submission while its review is open.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AdditionSlotSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The largest file this slot accepts, in bytes, up to 16,777,216. A larger upload is
    /// refused.
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_ATTACHMENT_BYTES>")
    )]
    pub maximum_bytes: u32,
    /// The most files one submission may gain through this slot, from 1 to 32.
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1, 32>"))]
    pub maximum_count: u32,
    /// The media types the slot accepts, such as `application/pdf`. Write 1 to 16 exact
    /// lowercase types without wildcards or parameters. Any other upload is refused.
    pub content_types: Vec<String>,
    /// How sensitive the files are. This label does not decide who may download them:
    /// grant that with `readableAttachments`.
    pub classification: Classification,
}

/// One file slot on a record type. A file enters it through an immediate
/// Action create effect in the same request, or when an applied Proposal
/// promotes one of its files. Once written it never changes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RecordAttachmentSlotSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The largest file this slot accepts, in bytes, up to 16,777,216. A larger file is
    /// refused.
    #[serde(deserialize_with = "bounded_u32::<_, 1, MAX_ATTACHMENT_BYTES>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_ATTACHMENT_BYTES>")
    )]
    pub maximum_bytes: u32,
    /// The media types the slot accepts, such as `application/pdf`. Write 1 to 16 exact
    /// lowercase types without wildcards or parameters. Any other file is refused.
    pub content_types: Vec<String>,
    /// How sensitive the file is. This label does not decide who may download it: grant
    /// that with `readableAttachments`.
    pub classification: Classification,
    /// Must be `true`: a record slot holds the first file written to it.
    pub write_once: bool,
}

/// Where an effect takes one record slot's file from. In an immediate
/// Action it names a file in the same request. In a Proposal Action it names
/// a Proposal attachment slot, and applying the Proposal promotes that file.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EffectAttachmentSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub from_attachment: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BatchSource {
    /// The most changes in one request, from 1 to 100.
    #[serde(deserialize_with = "bounded_u16::<_, 1, { crate::compiler::MAX_BATCH_ITEMS as u32 }>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { crate::compiler::MAX_BATCH_ITEMS as u32 }>")
    )]
    pub maximum_items: u16,
    /// The largest request, in bytes, up to 2,097,152.
    #[serde(deserialize_with = "bounded_u32::<_, 1, { crate::compiler::MAX_BATCH_BYTES }>")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, { crate::compiler::MAX_BATCH_BYTES }>")
    )]
    pub maximum_bytes: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EntityExtensionSource {
    #[serde(rename = "recordType")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub entity: String,
    /// Serve the Records as points or areas on a map. Refused when the Record type
    /// already names another field for this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub geojson: Option<GeoJsonSource>,
    /// Requirements every permission on the Record type must meet. Refused when the Record
    /// type already has some, because a module cannot replace them.
    #[serde(
        default,
        deserialize_with = "sentinel::access_requirements",
        serialize_with = "sentinel::serialize_access_requirements",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<sentinel::AuthoredAccessRequirements>")
    )]
    pub access_requirements: Option<AccessRequirementsSource>,
    /// Fields this module adds to the Record type.
    #[serde(default)]
    pub fields: Vec<FieldSource>,
    /// Read-only fields this module adds, which SQL calculates from Records. The SQL sees
    /// only the rows the reader may read, so two readers can get different totals.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub derived: Vec<DerivedSource>,
    /// Rules this module adds, which the database checks on every write, whoever makes
    /// it.
    #[serde(default)]
    pub constraints: Vec<ConstraintSource>,
    /// Database indexes this module adds to keep filtered and sorted reads fast. They
    /// change no result and no rule.
    #[serde(default)]
    pub indexes: Vec<IndexSource>,
    /// What callers may do with the Records of this type, by profile id. A profile
    /// written here takes effect in every project that uses the module, so review it like
    /// the project's own.
    // Read through the sentinels a project profile uses.
    #[serde(
        default,
        deserialize_with = "sentinel::module_access_profiles",
        serialize_with = "sentinel::serialize_module_access_profiles"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "sentinel::module_access_profiles_schema")
    )]
    pub access_profiles: Vec<AccessProfileSource>,
    /// What to run after a Record of this type changes or is read. A hook runs after the
    /// write is saved, so it cannot stop it.
    #[serde(default)]
    pub hooks: Vec<HookSource>,
    /// Ways this module adds to find one Record by exact values. Nobody can use one until
    /// an access profile grants it.
    #[serde(default, skip_serializing_if = "Vec::is_empty", rename = "lookups")]
    pub selector_profiles: Vec<SelectorProfileSource>,
    /// Timers this module adds. None of them runs until the project enables it under
    /// `timerGrants`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "unique_ids"
    )]
    pub timers: Vec<TimerSource>,
    /// Ways this module adds from a Record of this type to related Records of another
    /// type. Nobody can follow one until an access profile grants it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_paths: Vec<ReadPathSource>,
    /// Which changes need a Proposal. Refused when the Record type already has a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mutation_policy: Option<MutationPolicySource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GeoJsonSource {
    /// The stored `crs84-point` or `crs84-polygon` field that is drawn on the map.
    pub geometry_field: String,
}

/// Root-owned autonomous authority for one exact Record timer.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TimerGrantSource {
    #[serde(rename = "recordType", deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub entity: String,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub timer: String,
}

/// One timer attached to a governed Record type.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TimerSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    /// The timestamp field that holds when to run. A Record without a value here is not
    /// scheduled. Neither are Records that existed before the timer was added, until this
    /// value, `notAfter` or `rearmOn` changes.
    pub at: String,
    /// The timestamp field that holds when it is too late to run. It must be later than
    /// `at`. Omit to run however late it has become.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// A uuid or int64 field. When its value changes, the timer is scheduled again, even
    /// for the same time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rearm_on: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<registry_platform_predicate::PredicateExpr>,
    /// The immediate Action to run. It may patch only this Record, and no access profile
    /// may grant it to a caller.
    pub invoke: String,
    /// A value for every input of the Action, by input id. None may be left out, not even
    /// an optional one.
    #[serde(deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<TimerInputSource>")
    )]
    pub input: BTreeMap<String, TimerInputSource>,
}

impl registry_platform_yaml::Identified for TimerSource {
    fn id(&self) -> &str {
        &self.id
    }
}

/// Where the value of one Action input comes from. Write exactly one of the members.
// Compilation selects the member. The flat shape preserves authored source positions.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TimerInputSource {
    #[serde(
        default,
        deserialize_with = "only_true",
        skip_serializing_if = "std::ops::Not::not"
    )]
    #[cfg_attr(feature = "schema", schemars(schema_with = "only_true_schema"))]
    pub from_record_id: bool,
    /// Copy this stored field of the Record. If it is empty when the timer runs and the
    /// Action requires the input, the run is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_timer: Option<TimerValueSource>,
    #[serde(
        default,
        deserialize_with = "present_json_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<Value>,
}

/// Runtime-owned timer facts that may be mapped into Action inputs.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TimerValueSource {
    OccurrenceId,
    DueAt,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutationMode {
    Mutable,
    CreateOnly,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MutationPolicySource {
    /// `proposal-required` refuses direct creates, and immediate Actions that create a
    /// Record. An `import` grant can still create Records. Defaults to `direct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub create: Option<MutationPolicyMode>,
    /// `proposal-required` refuses direct patches, and immediate Actions that patch a
    /// Record. Defaults to `direct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub patch: Option<MutationPolicyMode>,
    /// `proposal-required` refuses direct tombstones. A Proposal cannot tombstone a
    /// Record, so then nobody can. Defaults to `direct`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone: Option<MutationPolicyMode>,
}

impl MutationPolicySource {
    pub fn proposal_required_operations(&self) -> BTreeSet<Operation> {
        [
            (Operation::Create, self.create),
            (Operation::Patch, self.patch),
            (Operation::Tombstone, self.tombstone),
        ]
        .into_iter()
        .filter_map(|(operation, policy)| {
            (policy == Some(MutationPolicyMode::ProposalRequired)).then_some(operation)
        })
        .collect()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MutationPolicyMode {
    Direct,
    ProposalRequired,
}

/// Runtime of a named Action Plan.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionHandlerKindSource {
    Rhai,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CurrentDatePredicateSource {
    OnOrAfter,
    OnOrBefore,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommitEvidenceSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The Evidence provider to ask, declared under `evidenceProviders`.
    pub provider: String,
    /// The requirement the provider must answer, by its id in the reviewed contract.
    pub requirement: String,
    /// Whom or what the question is about, by the subject names of the reviewed contract.
    #[serde(deserialize_with = "external_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<CommitEvidenceSubjectSource>")
    )]
    pub subjects: BTreeMap<String, CommitEvidenceSubjectSource>,
    /// The test the answer must pass, using `output` to name what the provider returned.
    /// Required: a check that tests nothing is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<registry_platform_predicate::PredicateExpr>,
    /// How old the provider's observation may be when the Action writes, from 1 to 300
    /// seconds. An older one is refused.
    #[serde(
        deserialize_with = "bounded_u64::<_, 1, { crate::action_evidence_contracts::MAX_EVIDENCE_AGE_SECONDS }>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "BoundedU64<1, { crate::action_evidence_contracts::MAX_EVIDENCE_AGE_SECONDS }>"
        )
    )]
    pub maximum_observation_age_seconds: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommitEvidenceSubjectSource {
    /// How the contract identifies this subject. It decides which `selectors` are needed.
    pub profile: String,
    /// Where each value that identifies the subject comes from. Every field of `profile`
    /// needs one, and no other is accepted.
    #[serde(deserialize_with = "external_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<CommitEvidenceSelectorSource>")
    )]
    pub selectors: BTreeMap<String, CommitEvidenceSelectorSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(remote = "Self", deny_unknown_fields, rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum CommitEvidenceSelectorSource {
    /// Send the value of an Action input. The caller chooses it.
    Input {
        /// The required Action input to send.
        input: String,
    },
    /// Send a value the registry holds, read from a Record the Action works on. The
    /// caller picks the Record but not the value.
    TargetField {
        /// The required reference input that names the Record.
        input: String,
        /// The field of that Record to send. It must be required and not encrypted.
        field: String,
    },
}
registry_platform_yaml::tagged_union!(CommitEvidenceSelectorSource);
serialize_tagged_union!(CommitEvidenceSelectorSource, tag = "type");

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CommitEvidenceRequirementSource {
    pub output: String,
    #[serde(
        default,
        deserialize_with = "present_json_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub equals: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub equals_from_input: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(range(min = i64::MIN, max = i64::MAX)))]
    pub at_least: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(range(min = i64::MIN, max = i64::MAX)))]
    pub at_most: Option<i64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionSource {
    /// Evidence assertions a scripted plan may ask for while it runs. Only an immediate
    /// Action may use this, and its Action Plan must declare the `evidence` capability.
    /// Check a Proposal with `commitGuards.evidence` instead.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence: Vec<crate::action_evidence_contracts::ActionEvidenceSource>,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The Action's name in the HTTP API and the generated clients. Defaults to the id in
    /// camelCase. Changing it changes what callers must send.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_name: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
    #[serde(default, skip_serializing_if = "GroupingSource::is_empty")]
    pub presentation: GroupingSource,
    /// Whether the Action writes at once or first becomes a Proposal that can be
    /// reviewed. Callers cannot choose this themselves.
    pub execution: ActionExecutionSource,
    /// What the caller sends. An Action needs at least one input.
    #[serde(default)]
    pub inputs: Vec<ActionInputSource>,
    /// What the Action writes, as fixed effects or decided by a script.
    pub plan: ActionPlanSource,
    /// What must still be true at the moment the Action writes. When a guard fails,
    /// nothing is written. Omit to add no condition beyond the access rules.
    #[serde(default)]
    pub commit_guards: CommitGuardsSource,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub consent_issuer: Option<ConsentIssuerSource>,
}

impl ActionSource {
    pub fn effects(&self) -> &[ActionEffectSource] {
        match &self.plan {
            ActionPlanSource::Fixed { effects } => effects,
            _ => &[],
        }
    }
    pub fn is_proposal(&self) -> bool {
        matches!(self.execution, ActionExecutionSource::Proposal { .. })
    }
    pub fn concurrency(&self) -> ActionConcurrency {
        match &self.execution {
            ActionExecutionSource::Immediate { concurrency } => *concurrency,
            ActionExecutionSource::Proposal { .. } => ActionConcurrency::ConditionRequired,
        }
    }
}

pub const ACTION_PLAN_ABI_V1: &str = "registry.action-plan/v1";

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionHandlerWriteSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The Record this write creates or patches.
    pub target: ActionTargetSource,
    /// `create` or `patch`. A script can do nothing else.
    pub operation: Operation,
    /// The stored fields the script may set or clear, by field id. For `create` include
    /// every required field, except one that BReg generates. A field may not be less
    /// sensitive than any input the script receives.
    pub fields: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionHandlerRefusalSource {
    /// The code the script returns, and the caller receives as `refusalCode`. At most 64
    /// letters, digits, hyphens, underscores or dots.
    pub code: String,
    /// The reason shown to the caller. It is fixed text of at most 256 bytes.
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub label: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionRequirementSource {
    /// The required reference input that names the Record to test. The Action must use
    /// that input.
    pub input: String,
    /// A stable code an application can use to choose its own wording. The caller
    /// receives it only when its profile may read every fact the guard tests.
    #[serde(
        default,
        deserialize_with = "optional_local_id",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    pub reason: Option<String>,
    /// Authored refusal text, a constant of at most 256 bytes that requires
    /// `reason`. Returned as the Problem `detail` and availability `label`
    /// only when every guard and boundary fact is readable.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// Predicate over the referenced target record's fields.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<registry_platform_predicate::PredicateExpr>,
    /// Revision precondition (`revision: unchanged`), kept separate from `when`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revision: Option<GuardRevisionSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionInputSource {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The input's name in requests. Defaults to the id in camelCase.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_name: Option<String>,
    #[serde(flatten)]
    pub field_type: FieldTypeSource,
    /// Native PostgreSQL ARE expression the submitted string must match, in the
    /// dialect and with the bounds of a Record field `pattern`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    /// Refuse a request without this input. A Proposal draft may still be saved without
    /// it. Cannot be combined with `requiredWhen` or `allowedWhen`. Defaults to false.
    #[serde(default)]
    pub required: bool,
    /// Predicate that makes this action input required when true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    /// Predicate that restricts when this action input may carry a non-null value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    /// How sensitive the value is. This label does not hide it from anyone. A script that
    /// receives the input cannot write to a less sensitive field.
    pub classification: Classification,
    /// The name people see for this input. It changes no rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    /// Help text for whoever fills in this input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
}

impl<'de> Deserialize<'de> for ActionInputSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawFieldSource::deserialize(deserializer)?;
        if raw.valid_time_role.is_some()
            || raw.encrypted.is_some()
            || raw.lookup.is_some()
            || raw.generate.is_some()
            || raw.relationship.is_some()
        {
            return Err(Invalid::expected(
                "an action input without validTimeRole, encrypted, lookup, or generate",
                "Remove validTimeRole, encrypted, lookup, and generate from the action input.",
            )
            .into_error());
        }
        let field_type = parse_field_type::<D::Error>(&raw)?;
        Ok(Self {
            id: raw.id,
            api_name: raw.api_name,
            field_type,
            pattern: raw.pattern,
            required: raw.required,
            required_when: raw.required_when,
            allowed_when: raw.allowed_when,
            classification: raw.classification,
            label: raw.label,
            description: raw.description,
            title_field: raw.title_field,
        })
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionEffectSource {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(deserialize_with = "optional_local_id")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::LocalId>")
    )]
    pub id: Option<String>,
    /// The Record this effect creates or patches.
    pub target: ActionTargetSource,
    /// `create` or `patch`. An immediate Action is refused for an operation the Record
    /// type allows only through a Proposal.
    pub operation: Operation,
    /// The stored fields to write, by field id, and where each value comes from. A create
    /// must set every required field, except one that BReg generates. A field whose
    /// optional input is missing keeps its value unless `onMissing` says otherwise.
    #[serde(default)]
    #[serde(deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<ActionValueSource>")
    )]
    pub set: BTreeMap<String, ActionValueSource>,
    /// The optional fields to empty, by field id. Only for `patch`.
    #[serde(default)]
    pub clear: UniqueSet<String>,
    /// Record slots the effect fills, keyed by slot id. An immediate create
    /// effect takes files from the same request. A Proposal create or patch
    /// effect promotes files from Proposal attachment slots on apply.
    #[serde(
        default,
        skip_serializing_if = "BTreeMap::is_empty",
        deserialize_with = "local_id_map"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<EffectAttachmentSource>")
    )]
    pub attachments: BTreeMap<String, EffectAttachmentSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionTargetSource {
    /// The Record type to create a Record of. Write this for `create` and `fromInput` for
    /// `patch`, never both.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "recordType")]
    pub entity: Option<String>,
    /// The required reference input that names the Record to patch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "fromInput")]
    pub from_field: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionValueSource {
    /// A trusted value for a conditional immediate patch. Omit when copying an input or writing a literal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_system: Option<SystemValueSource>,
    /// Clear an optional patch field when its named input is absent. Omitting this keeps its prior value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_missing: Option<MissingInputSource>,
    /// Copy the value of this input. Its type must match the field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(rename = "fromInput")]
    pub from_field: Option<String>,
    /// Refer to the Record created by this effect, which must come earlier in the plan.
    /// Only for a reference field to that Record type.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub from_effect: Option<String>,
    /// A fixed value, the same for every request. It must have the field's type, and a
    /// reference field cannot take one.
    #[serde(
        default,
        deserialize_with = "present_json_value",
        skip_serializing_if = "Option::is_none"
    )]
    pub value: Option<Value>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Classification {
    Public,
    Internal,
    Restricted,
}

impl Classification {
    /// The name a project declares it by.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Public => "public",
            Self::Internal => "internal",
            Self::Restricted => "restricted",
        }
    }
}

fn default_classification() -> Classification {
    Classification::Internal
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Maximum canonical plaintext bytes one Phase 1 encrypted field may seal.
///
/// This mirrors the runtime cryptographic envelope limit while keeping the
/// configuration compiler usable without the optional runtime feature.
pub const MAX_ENCRYPTED_FIELD_PLAINTEXT_BYTES: u32 = 64 * 1024;
#[cfg(feature = "runtime")]
const _: () = assert!(
    MAX_ENCRYPTED_FIELD_PLAINTEXT_BYTES as usize
        == registry_platform_crypto::field_encryption::MAX_FIELD_PLAINTEXT_BYTES
);
/// Maximum authored characters for encrypted string and text fields. One
/// Unicode scalar value can occupy four UTF-8 bytes.
pub const MAX_ENCRYPTED_FIELD_STRING_CHARACTERS: u32 = MAX_ENCRYPTED_FIELD_PLAINTEXT_BYTES / 4;
/// Maximum encrypted members one entity may retain in a revision snapshot.
/// Together with the 3 MiB internal history ceiling, this bounds the fixed
/// envelope overhead above the 2 MiB canonical plaintext snapshot budget.
pub const MAX_ENCRYPTED_FIELDS_PER_ENTITY: usize = 128;
/// Maximum number of transformations in one blind-index normalization pipeline.
pub const MAX_FIELD_LOOKUP_NORMALIZATION_STEPS: usize = 8;

/// Maximum authored characters in a generated identifier prefix or payload.
pub const MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH: u32 = 128;
/// Maximum stored fields that may scope one generated identifier sequence.
pub const MAX_GENERATED_IDENTIFIER_SCOPE_FIELDS: usize = 8;
/// The default alphabet for random identifiers. It avoids visually ambiguous
/// characters while retaining five bits of entropy per generated character.
pub const DEFAULT_GENERATED_IDENTIFIER_ALPHABET: &str = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";

/// An explicit alphabet for random business identifiers.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RandomIdentifierAlphabet {
    Base32,
}

fn present_random_identifier_alphabet<'de, D>(
    deserializer: D,
) -> Result<Option<RandomIdentifierAlphabet>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    RandomIdentifierAlphabet::deserialize(deserializer).map(Some)
}

/// A normalization step applied to the canonical string form of an encrypted
/// value before its blind index is derived. The vocabulary is closed.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NormalizationStep {
    Trim,
    Uppercase,
    Lowercase,
    CollapseWhitespace,
    /// Strips spaces, hyphens, slashes, and dots from the canonical form.
    RemoveSeparators,
    /// Canonical composition (Unicode NFC), so a precomposed letter and its
    /// base letter plus combining mark give the same value. Compatibility
    /// forms such as ligatures are not mapped.
    Nfc,
    /// NFC, then full Unicode case folding with no locale tailoring, then NFC
    /// again: `ß` and `ẞ` fold to `ss`, `ς` folds to `σ`, canonically
    /// equivalent spellings fold alike whatever the order of their combining
    /// marks, and a capital that folds to a decomposed sequence is composed
    /// again. Unlike `lowercase` it is meant for matching, so it is the case
    /// step to pair with `nfc`.
    CaseFold,
}

/// Find a Record by the exact value of an encrypted field, without decrypting it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FieldLookupSource {
    /// Changes made to a value before it is matched, in the order written, so that small
    /// differences in spelling still match. Omit to match only the exact value.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(length(max = 8)))]
    pub normalization: Vec<NormalizationStep>,
    /// Refuse a second Record whose value matches after `normalization`. Defaults to
    /// false.
    #[serde(default)]
    pub unique: bool,
}

/// Server-side generation requested for a persisted business identifier.
///
/// The canonical record UUID remains independent. On a sequence, `scope`
/// names required, immutable stored fields whose values partition the
/// numbering. A random code has one namespace per field.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum FieldGenerationSource {
    /// Issue the next number of a count.
    Sequence {
        /// Text put before the number. Defaults to none.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        #[cfg_attr(
            feature = "schema",
            schemars(
                length(max = MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH),
                regex(pattern = "^[!-~]*$"),
                extend("default" = "")
            )
        )]
        prefix: String,
        /// Fill the number up with leading zeros to this many digits. It grows longer
        /// when the count needs more.
        #[serde(
            deserialize_with = "bounded_u32::<_, 1, MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH>"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH>")
        )]
        minimum_digits: u32,
        /// Count separately for each combination of these fields, such as one count for
        /// each district. Each must be a required field, and cannot be changed later.
        /// Omit for one count.
        #[serde(default)]
        #[cfg_attr(
            feature = "schema",
            schemars(length(max = MAX_GENERATED_IDENTIFIER_SCOPE_FIELDS))
        )]
        scope: UniqueSet<String>,
    },
    /// Issue a random code, which does not show how many Records exist.
    Random {
        /// Text put before the code. Defaults to none.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        #[cfg_attr(
            feature = "schema",
            schemars(
                length(max = MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH),
                regex(pattern = "^[!-~]*$"),
                extend("default" = "")
            )
        )]
        prefix: String,
        /// The number of random characters.
        #[serde(
            deserialize_with = "bounded_u32::<_, 1, MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH>"
        )]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_GENERATED_IDENTIFIER_COMPONENT_LENGTH>")
        )]
        length: u32,
        /// The characters used. `base32` uses A to Z and 2 to 7. Omit to use digits and
        /// capitals without 0, 1, I and O, which are easy to confuse.
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_random_identifier_alphabet"
        )]
        #[cfg_attr(feature = "schema", schemars(with = "RandomIdentifierAlphabet"))]
        alphabet: Option<RandomIdentifierAlphabet>,
    },
}
registry_platform_yaml::tagged_union!(FieldGenerationSource);
serialize_tagged_union!(FieldGenerationSource, tag = "type");

impl FieldGenerationSource {
    pub fn prefix(&self) -> &str {
        match self {
            Self::Sequence { prefix, .. } | Self::Random { prefix, .. } => prefix,
        }
    }

    /// The fields that partition a sequence; a random code has none.
    pub fn scope(&self) -> Option<&UniqueSet<String>> {
        match self {
            Self::Sequence { scope, .. } => Some(scope),
            Self::Random { .. } => None,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct FieldSource {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_name: Option<String>,
    #[serde(flatten)]
    pub field_type: FieldTypeSource,
    #[serde(default)]
    pub required: bool,
    /// Predicate that makes this field required when true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub required_when: Option<registry_platform_predicate::PredicateExpr>,
    /// Predicate that restricts when this field may carry a non-null value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    /// Native PostgreSQL ARE expression for a persisted string/text value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pattern: Option<String>,
    pub classification: Classification,
    #[serde(default)]
    pub valid_time_role: Option<ValidTimeRole>,
    /// Persist the value as an encrypted envelope instead of plaintext.
    #[serde(default, skip_serializing_if = "is_false")]
    pub encrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<FieldLookupSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generate: Option<FieldGenerationSource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
    pub relationship: Option<RelationshipSource>,
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for FieldSource {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("FieldSource")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(concat!(module_path!(), "::FieldSource"))
    }

    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        FieldSourceSchema::json_schema(generator)
    }
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(untagged)]
enum FieldSourceSchema {
    Boolean(BooleanFieldSourceSchema),
    String(StringFieldSourceSchema),
    Text(TextFieldSourceSchema),
    Int64(Int64FieldSourceSchema),
    Decimal(DecimalFieldSourceSchema),
    Date(DateFieldSourceSchema),
    Timestamp(TimestampFieldSourceSchema),
    Uuid(UuidFieldSourceSchema),
    VocabularyCode(VocabularyCodeFieldSourceSchema),
    Reference(ReferenceFieldSourceSchema),
    Crs84Point(Crs84PointFieldSourceSchema),
    Crs84Polygon(Crs84PolygonFieldSourceSchema),
    Structured(StructuredFieldSourceSchema),
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct BooleanFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: BooleanFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StringFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    /// The field's name in the HTTP API. Defaults to the id in camelCase. Changing it
    /// breaks clients that use the old name.
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: StringFieldKindSchema,
    /// Refuse a Record without this value. Cannot be combined with `requiredWhen` or
    /// `allowedWhen`. Defaults to false.
    #[serde(default)]
    required: bool,
    /// Require a value only while this test holds.
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    /// Refuse a value unless this test holds.
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    /// How sensitive the value is. This label does not hide it from anyone: access
    /// profiles decide who reads it, though one may choose fields by classification.
    classification: Classification,
    /// Use this date or timestamp as the start (`valid-from`) or end (`valid-to`) of the
    /// time the Record holds true. The start field must be required.
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[serde(default, rename = "minimumLength")]
    #[schemars(with = "BoundedU32<0, MAX_STRING_FIELD_LENGTH>")]
    min_length: u32,
    #[serde(rename = "maximumLength")]
    #[schemars(with = "BoundedU32<1, MAX_STRING_FIELD_LENGTH>")]
    max_length: u32,
    /// A regular expression the value must match, in PostgreSQL's dialect. It matches any
    /// part of the value unless you anchor it with `^` and `$`.
    #[serde(default)]
    pattern: Option<String>,
    /// Store the value encrypted, so it cannot be read, filtered or sorted in the
    /// database. Needs `classification: restricted`. Defaults to false.
    #[serde(default)]
    encrypted: bool,
    /// Let an encrypted field be matched exactly without decrypting it.
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
    /// Let BReg issue the value when the Record is created, such as a registration
    /// number. Callers cannot set it.
    #[serde(default)]
    generate: Option<FieldGenerationSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TextFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: TextFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[serde(rename = "maximumLength")]
    #[schemars(with = "BoundedU32<1, MAX_TEXT_FIELD_LENGTH>")]
    max_length: u32,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Int64FieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: Int64FieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DecimalFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: DecimalFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[schemars(with = "BoundedU32<1, MAX_DECIMAL_PRECISION>")]
    precision: u8,
    #[schemars(with = "BoundedU32<0, MAX_DECIMAL_PRECISION>")]
    scale: u8,
    #[serde(default)]
    minimum: Option<String>,
    #[serde(default)]
    maximum: Option<String>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct DateFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: DateFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct TimestampFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: TimestampFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct UuidFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: UuidFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct VocabularyCodeFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: VocabularyCodeFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    vocabulary: String,
    #[serde(default)]
    values: Vec<String>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ReferenceFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: ReferenceFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    target: String,
    #[serde(default)]
    on_delete: ReferenceDelete,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Crs84PointFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: Crs84PointFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[schemars(with = "BoundedU32<0, MAX_CRS84_PRECISION>")]
    precision: u8,
    #[serde(default)]
    bbox: Option<Crs84BboxSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Crs84PolygonFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: Crs84PolygonFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[schemars(with = "BoundedU32<0, MAX_CRS84_PRECISION>")]
    precision: u8,
    #[serde(default)]
    bbox: Option<Crs84BboxSource>,
    #[serde(rename = "maximumPositions")]
    #[schemars(with = "BoundedU32<MIN_CRS84_POLYGON_POSITIONS, MAX_CRS84_POLYGON_POSITIONS>")]
    max_positions: u32,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct StructuredFieldSourceSchema {
    #[schemars(with = "registry_platform_yaml::LocalId")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    field_type: StructuredFieldKindSchema,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[serde(rename = "maximumBytes")]
    #[schemars(with = "BoundedU32<1, MAX_STRUCTURED_VALUE_BYTES>")]
    max_bytes: u32,
    #[schemars(extend("x-registry-foreign" = "json-schema-2020-12"))]
    schema: Value,
    #[serde(default)]
    encrypted: bool,
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum BooleanFieldKindSchema {
    Boolean,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum StringFieldKindSchema {
    String,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum TextFieldKindSchema {
    Text,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum Int64FieldKindSchema {
    Int64,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum DecimalFieldKindSchema {
    Decimal,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum DateFieldKindSchema {
    Date,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum TimestampFieldKindSchema {
    Timestamp,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum UuidFieldKindSchema {
    Uuid,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[schemars(inline)]
enum VocabularyCodeFieldKindSchema {
    #[serde(rename = "vocabulary-code")]
    VocabularyCode,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum ReferenceFieldKindSchema {
    Reference,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[schemars(inline)]
enum Crs84PointFieldKindSchema {
    #[serde(rename = "crs84-point")]
    Crs84Point,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[schemars(inline)]
enum Crs84PolygonFieldKindSchema {
    #[serde(rename = "crs84-polygon")]
    Crs84Polygon,
}

#[cfg(feature = "schema")]
#[allow(dead_code)]
#[derive(schemars::JsonSchema)]
#[serde(rename_all = "kebab-case")]
#[schemars(inline)]
enum StructuredFieldKindSchema {
    Structured,
}

impl<'de> Deserialize<'de> for FieldSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawFieldSource::deserialize(deserializer)?;
        let field_type = parse_field_type::<D::Error>(&raw)?;
        if raw.pattern.is_some()
            && !matches!(
                field_type,
                FieldTypeSource::String { .. } | FieldTypeSource::Text { .. }
            )
        {
            return Err(Invalid::expected(
                "pattern only on a persisted string or text field",
                "Remove pattern, or declare the field with type string or text.",
            )
            .into_error());
        }
        let encrypted = raw.encrypted.unwrap_or_default();
        if encrypted
            && (raw.classification != Classification::Restricted
                || !matches!(
                    field_type,
                    FieldTypeSource::String { .. }
                        | FieldTypeSource::Text { .. }
                        | FieldTypeSource::Date
                        | FieldTypeSource::Decimal { .. }
                        | FieldTypeSource::Structured { .. }
                ))
        {
            return Err(Invalid::expected(
                "encrypted only on a restricted string, text, date, decimal, or structured field",
                "Remove encrypted, or declare the field restricted with type string, text, date, \
                 decimal, or structured.",
            )
            .into_error());
        }
        if raw.lookup.is_some() && !encrypted {
            return Err(Invalid::expected(
                "lookup only on an encrypted field",
                "Declare encrypted: true on the field, or remove lookup.",
            )
            .into_error());
        }
        Ok(Self {
            id: raw.id,
            api_name: raw.api_name,
            field_type,
            required: raw.required,
            required_when: raw.required_when,
            allowed_when: raw.allowed_when,
            pattern: raw.pattern,
            classification: raw.classification,
            valid_time_role: raw.valid_time_role,
            encrypted,
            lookup: raw.lookup,
            generate: raw.generate,
            label: raw.label,
            description: raw.description,
            title_field: raw.title_field,
            relationship: raw.relationship,
        })
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DerivedFieldSource {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The field's name in the HTTP API. Defaults to the id in camelCase. Changing it
    /// breaks clients that use the old name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub api_name: Option<String>,
    #[serde(flatten)]
    pub field_type: FieldTypeSource,
    /// How sensitive the value is. This label does not hide it from anyone. A profile
    /// that chooses fields with `upToClassification` never gets a derived field, so it
    /// must name the field.
    pub classification: Classification,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title_field: Option<String>,
}

impl<'de> Deserialize<'de> for DerivedFieldSource {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let raw = RawFieldSource::deserialize(deserializer)?;
        if raw.required
            || raw.required_when.is_some()
            || raw.allowed_when.is_some()
            || raw.valid_time_role.is_some()
            || raw.pattern.is_some()
            || raw.encrypted.is_some()
            || raw.lookup.is_some()
            || raw.generate.is_some()
        {
            return Err(Invalid::expected(
                "a derived field without required, requiredWhen, allowedWhen, validTimeRole, pattern, encrypted, lookup, or generate",
                "Remove required, requiredWhen, allowedWhen, validTimeRole, pattern, encrypted, lookup, and generate from the derived \
                 field.",
            )
            .into_error());
        }
        let field_type = parse_field_type::<D::Error>(&raw)?;
        Ok(Self {
            id: raw.id,
            api_name: raw.api_name,
            field_type,
            classification: raw.classification,
            label: raw.label,
            description: raw.description,
            title_field: raw.title_field,
        })
    }
}

fn parse_field_type<E: serde::de::Error>(raw: &RawFieldSource) -> Result<FieldTypeSource, E> {
    reject_type_options::<E>(raw, raw.kind.option_allowances())?;
    let field_type = match raw.kind {
        RawFieldKind::Boolean => FieldTypeSource::Boolean,
        RawFieldKind::String => {
            let max_length = raw.max_length.ok_or_else(|| {
                Invalid::expected(
                    "a string field with maximumLength",
                    "Declare maximumLength on the string field.",
                )
                .into_error()
            })?;
            if max_length > MAX_STRING_FIELD_LENGTH {
                return Err(Invalid::expected(
                    "a string field with maximumLength from 1 to 1000000",
                    "Lower maximumLength to at most 1000000, or declare the field as text.",
                )
                .into_error());
            }
            FieldTypeSource::String {
                min_length: raw.min_length.unwrap_or_default(),
                max_length,
            }
        }
        RawFieldKind::Text => FieldTypeSource::Text {
            max_length: raw.max_length.ok_or_else(|| {
                Invalid::expected(
                    "a text field with maximumLength",
                    "Declare maximumLength on the text field.",
                )
                .into_error()
            })?,
        },
        RawFieldKind::Int64 => FieldTypeSource::Int64,
        RawFieldKind::Decimal => {
            let precision = raw.precision.ok_or_else(|| {
                Invalid::expected(
                    "a decimal field with precision",
                    "Declare precision on the decimal field.",
                )
                .into_error()
            })?;
            if precision == 0 {
                return Err(Invalid::expected(
                    "a decimal field with precision from 1 to 38",
                    "Declare a precision of at least 1 on the decimal field.",
                )
                .into_error());
            }
            FieldTypeSource::Decimal {
                precision,
                scale: raw.scale.ok_or_else(|| {
                    Invalid::expected(
                        "a decimal field with scale",
                        "Declare scale on the decimal field.",
                    )
                    .into_error()
                })?,
                minimum: raw.minimum.clone(),
                maximum: raw.maximum.clone(),
            }
        }
        RawFieldKind::Date => FieldTypeSource::Date,
        RawFieldKind::Timestamp => FieldTypeSource::Timestamp,
        RawFieldKind::Uuid => FieldTypeSource::Uuid,
        RawFieldKind::VocabularyCode => FieldTypeSource::VocabularyCode {
            vocabulary: raw.vocabulary.clone().ok_or_else(|| {
                Invalid::expected(
                    "a vocabulary-code field with vocabulary",
                    "Declare vocabulary on the vocabulary-code field.",
                )
                .into_error()
            })?,
            values: raw.values.clone(),
        },
        RawFieldKind::Reference => FieldTypeSource::Reference {
            target: raw.target.clone().ok_or_else(|| {
                Invalid::expected(
                    "a reference field with target",
                    "Declare target on the reference field.",
                )
                .into_error()
            })?,
            on_delete: raw.on_delete.clone().unwrap_or_default(),
        },
        RawFieldKind::Crs84Point => {
            let precision = raw.precision.ok_or_else(|| {
                Invalid::expected(
                    "a crs84-point field with precision",
                    "Declare precision on the crs84-point field.",
                )
                .into_error()
            })?;
            if u32::from(precision) > MAX_CRS84_PRECISION {
                return Err(Invalid::expected(
                    "a crs84-point field with precision from 0 to 9",
                    "Lower precision on the crs84-point field to at most 9.",
                )
                .into_error());
            }
            FieldTypeSource::Crs84Point {
                precision,
                bbox: raw.bbox.clone(),
            }
        }
        RawFieldKind::Crs84Polygon => {
            let precision = raw.precision.ok_or_else(|| {
                Invalid::expected(
                    "a crs84-polygon field with precision",
                    "Declare precision on the crs84-polygon field.",
                )
                .into_error()
            })?;
            if u32::from(precision) > MAX_CRS84_PRECISION {
                return Err(Invalid::expected(
                    "a crs84-polygon field with precision from 0 to 9",
                    "Lower precision on the crs84-polygon field to at most 9.",
                )
                .into_error());
            }
            FieldTypeSource::Crs84Polygon {
                precision,
                bbox: raw.bbox.clone(),
                max_positions: raw.max_positions.ok_or_else(|| {
                    Invalid::expected(
                        "a crs84-polygon field with maximumPositions from 4 to 10000",
                        "Declare maximumPositions from 4 to 10000 on the crs84-polygon field.",
                    )
                    .into_error()
                })?,
            }
        }
        RawFieldKind::Structured => FieldTypeSource::Structured {
            max_bytes: raw.max_bytes.ok_or_else(|| {
                Invalid::expected(
                    "a structured field with maximumBytes",
                    "Declare maximumBytes on the structured field.",
                )
                .into_error()
            })?,
            schema: raw.schema.clone().ok_or_else(|| {
                Invalid::expected(
                    "a structured field with schema",
                    "Declare schema on the structured field.",
                )
                .into_error()
            })?,
        },
    };
    Ok(field_type)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawFieldSource {
    #[serde(deserialize_with = "local_id")]
    id: String,
    #[serde(default)]
    api_name: Option<String>,
    #[serde(rename = "type")]
    kind: RawFieldKind,
    #[serde(default)]
    required: bool,
    #[serde(default)]
    required_when: Option<registry_platform_predicate::PredicateExpr>,
    #[serde(default)]
    allowed_when: Option<registry_platform_predicate::PredicateExpr>,
    classification: Classification,
    #[serde(default)]
    valid_time_role: Option<ValidTimeRole>,
    #[serde(
        default,
        rename = "minimumLength",
        deserialize_with = "optional_bounded_u32::<_, 0, MAX_STRING_FIELD_LENGTH>"
    )]
    min_length: Option<u32>,
    // The widest bound of the two kinds that take it; `parse_field_type`
    // holds a string to its own.
    #[serde(
        default,
        rename = "maximumLength",
        deserialize_with = "optional_bounded_u32::<_, 1, MAX_TEXT_FIELD_LENGTH>"
    )]
    max_length: Option<u32>,
    // The widest bound of the two kinds that take it; `parse_field_type`
    // holds each kind to its own.
    #[serde(
        default,
        deserialize_with = "optional_bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>"
    )]
    precision: Option<u8>,
    #[serde(
        default,
        deserialize_with = "optional_bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>"
    )]
    scale: Option<u8>,
    #[serde(default)]
    minimum: Option<String>,
    #[serde(default)]
    maximum: Option<String>,
    #[serde(default)]
    bbox: Option<Crs84BboxSource>,
    #[serde(
        default,
        rename = "maximumPositions",
        deserialize_with = "optional_bounded_u32::<_, MIN_CRS84_POLYGON_POSITIONS, MAX_CRS84_POLYGON_POSITIONS>"
    )]
    max_positions: Option<u32>,
    #[serde(
        default,
        rename = "maximumBytes",
        deserialize_with = "optional_bounded_u32::<_, 1, MAX_STRUCTURED_VALUE_BYTES>"
    )]
    max_bytes: Option<u32>,
    #[serde(default)]
    schema: Option<Value>,
    #[serde(default)]
    vocabulary: Option<String>,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    on_delete: Option<ReferenceDelete>,
    #[serde(default)]
    pattern: Option<String>,
    #[serde(default)]
    encrypted: Option<bool>,
    #[serde(default)]
    lookup: Option<FieldLookupSource>,
    #[serde(default)]
    generate: Option<FieldGenerationSource>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    description: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    title_field: Option<String>,
    #[serde(default)]
    relationship: Option<RelationshipSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DerivedSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The file with the SQL query, as a `.sql` path without `..` inside the module that
    /// declares it. A Record type at the project root cannot have one.
    pub sql: String,
    /// The column that says which Record a row belongs to. It must be `id`.
    pub key: String,
    /// The columns the query returns besides `id`, at least one. In the SQL, write a
    /// hyphen in a field id as an underscore.
    #[serde(default)]
    pub fields: Vec<DerivedFieldSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SelectorProfileSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The fields a caller must give together to find one Record. An encrypted field
    /// needs its own `lookup`.
    pub fields: Vec<String>,
}

/// One alternative set of search criteria a caller must supply to `list`.
/// The `$filter` must carry a top-level `eq` predicate with a non-null
/// literal for every named field.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct RequiredFilterSource {
    /// The fields the caller must match exactly, all of them together. Each must also be
    /// filterable.
    pub fields: UniqueSet<String>,
    /// Minimum number of characters in each named text equality term.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_bounded_u32::<_, 1, MAX_REQUIRED_FILTER_MINIMUM_LENGTH>"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "BoundedU32<1, MAX_REQUIRED_FILTER_MINIMUM_LENGTH>")
    )]
    pub minimum_length: Option<u32>,
}

pub(crate) const MAX_REQUIRED_FILTER_MINIMUM_LENGTH: u32 = crate::query::MAX_LITERAL_BYTES as u32;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReadPathSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The Record type that links the two. It must have exactly one reference field to
    /// this Record type and exactly one to the type in `to`.
    pub through: String,
    /// The Record type the caller reaches. It cannot be this Record type, and read paths
    /// may not lead back to where they started.
    pub to: String,
    /// The last part of the web address: the address of the Record, a slash and this
    /// value. Changing it breaks every client that uses the old address.
    pub route: String,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum RawFieldKind {
    Boolean,
    String,
    Text,
    Int64,
    Decimal,
    Date,
    Timestamp,
    Uuid,
    #[serde(rename = "vocabulary-code")]
    VocabularyCode,
    Reference,
    #[serde(rename = "crs84-point")]
    Crs84Point,
    #[serde(rename = "crs84-polygon")]
    Crs84Polygon,
    Structured,
}

impl RawFieldKind {
    fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "boolean" => Self::Boolean,
            "string" => Self::String,
            "text" => Self::Text,
            "int64" => Self::Int64,
            "decimal" => Self::Decimal,
            "date" => Self::Date,
            "timestamp" => Self::Timestamp,
            "uuid" => Self::Uuid,
            "vocabulary-code" => Self::VocabularyCode,
            "reference" => Self::Reference,
            "crs84-point" => Self::Crs84Point,
            "crs84-polygon" => Self::Crs84Polygon,
            "structured" => Self::Structured,
            _ => return None,
        })
    }

    fn option_allowances(self) -> TypeOptionAllowances {
        match self {
            Self::Boolean | Self::Int64 | Self::Date | Self::Timestamp | Self::Uuid => {
                TypeOptionAllowances::NONE
            }
            Self::String => TypeOptionAllowances::STRING,
            Self::Text => TypeOptionAllowances::TEXT,
            Self::Decimal => TypeOptionAllowances::DECIMAL,
            Self::VocabularyCode => TypeOptionAllowances::VOCABULARY,
            Self::Reference => TypeOptionAllowances::REFERENCE,
            Self::Crs84Point => TypeOptionAllowances::CRS84_POINT,
            Self::Crs84Polygon => TypeOptionAllowances::CRS84_POLYGON,
            Self::Structured => TypeOptionAllowances::STRUCTURED,
        }
    }
}

#[derive(Clone, Copy)]
struct TypeOptionAllowances {
    min_length: bool,
    max_length: bool,
    precision: bool,
    scale: bool,
    decimal_bounds: bool,
    structured: bool,
    vocabulary: bool,
    target: bool,
    bbox: bool,
    max_positions: bool,
    delete: bool,
}

impl TypeOptionAllowances {
    const NONE: Self = Self {
        min_length: false,
        max_length: false,
        precision: false,
        scale: false,
        decimal_bounds: false,
        structured: false,
        vocabulary: false,
        target: false,
        bbox: false,
        max_positions: false,
        delete: false,
    };
    const STRING: Self = Self {
        min_length: true,
        max_length: true,
        ..Self::NONE
    };
    const TEXT: Self = Self {
        max_length: true,
        ..Self::NONE
    };
    const DECIMAL: Self = Self {
        precision: true,
        scale: true,
        decimal_bounds: true,
        ..Self::NONE
    };
    const VOCABULARY: Self = Self {
        vocabulary: true,
        ..Self::NONE
    };
    const REFERENCE: Self = Self {
        target: true,
        delete: true,
        ..Self::NONE
    };
    const CRS84_POINT: Self = Self {
        precision: true,
        bbox: true,
        ..Self::NONE
    };
    const CRS84_POLYGON: Self = Self {
        precision: true,
        bbox: true,
        max_positions: true,
        ..Self::NONE
    };
    const STRUCTURED: Self = Self {
        structured: true,
        ..Self::NONE
    };

    fn allows(self, option: &str) -> bool {
        match option {
            "minimumLength" => self.min_length,
            "maximumLength" => self.max_length,
            "precision" => self.precision,
            "scale" => self.scale,
            "minimum" | "maximum" => self.decimal_bounds,
            "maximumBytes" | "schema" => self.structured,
            "vocabulary" | "values" => self.vocabulary,
            "target" => self.target,
            "bbox" => self.bbox,
            "maximumPositions" => self.max_positions,
            "onDelete" => self.delete,
            _ => false,
        }
    }
}

fn reject_type_options<E: serde::de::Error>(
    raw: &RawFieldSource,
    allowed: TypeOptionAllowances,
) -> Result<(), E> {
    if (!allowed.min_length && raw.min_length.is_some())
        || (!allowed.max_length && raw.max_length.is_some())
        || (!allowed.precision && raw.precision.is_some())
        || (!allowed.scale && raw.scale.is_some())
        || (!allowed.decimal_bounds && (raw.minimum.is_some() || raw.maximum.is_some()))
        || (!allowed.structured && (raw.max_bytes.is_some() || raw.schema.is_some()))
        || (!allowed.bbox && raw.bbox.is_some())
        || (!allowed.max_positions && raw.max_positions.is_some())
        || (!allowed.vocabulary && (raw.vocabulary.is_some() || !raw.values.is_empty()))
        || (!allowed.target && raw.target.is_some())
        || (!allowed.delete && raw.on_delete.is_some())
    {
        return Err(Invalid::expected(
            "only the options the field's type accepts",
            "Remove the options the type does not take: string takes minimumLength and \
             maximumLength, text maximumLength, decimal precision, scale, minimum, and maximum, \
             vocabulary-code vocabulary and values, reference target and onDelete, crs84-point \
             precision and bbox, crs84-polygon precision, bbox, and maximumPositions, and \
             structured maximumBytes and schema.",
        )
        .into_error());
    }
    Ok(())
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(
    deny_unknown_fields,
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
pub enum FieldTypeSource {
    /// True or false.
    Boolean,
    /// Text of a limited length, such as a name or a code.
    String {
        /// The fewest characters accepted. Defaults to 0, so an empty text is accepted.
        #[serde(default, rename = "minimumLength")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_STRING_FIELD_LENGTH>")
        )]
        min_length: u32,
        /// The most characters accepted, up to 1,000,000. A longer value is refused, not
        /// cut short.
        #[serde(rename = "maximumLength")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_STRING_FIELD_LENGTH>")
        )]
        max_length: u32,
    },
    /// Longer text, such as a note. It has no minimum length.
    Text {
        /// The most characters accepted, up to 10,000,000. A longer value is refused, not
        /// cut short.
        #[serde(rename = "maximumLength")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_TEXT_FIELD_LENGTH>")
        )]
        max_length: u32,
    },
    /// A whole number.
    Int64,
    /// An exact decimal number, such as an amount of money. Callers send it as text, not
    /// as a JSON number.
    Decimal {
        /// The most digits in total, before and after the decimal point, from 1 to 38.
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_DECIMAL_PRECISION>")
        )]
        precision: u8,
        /// The number of digits after the decimal point. It cannot exceed `precision`.
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_DECIMAL_PRECISION>")
        )]
        scale: u8,
        /// The smallest value accepted, written as quoted text with exactly `scale`
        /// decimals.
        #[serde(skip_serializing_if = "Option::is_none")]
        minimum: Option<String>,
        /// The largest value accepted, written as quoted text with exactly `scale`
        /// decimals.
        #[serde(skip_serializing_if = "Option::is_none")]
        maximum: Option<String>,
    },
    /// A calendar date, written `YYYY-MM-DD`.
    Date,
    /// A date and time with its offset from UTC, such as `2026-01-31T09:30:00Z`.
    Timestamp,
    /// A UUID in lowercase with hyphens. Other spellings are refused.
    Uuid,
    /// One code from a fixed set: the codes in `values`, or all codes of the vocabulary
    /// when `values` is left out. Any other value is refused.
    #[serde(rename = "vocabulary-code")]
    VocabularyCode {
        /// The vocabulary, declared under `vocabularies`, that supplies the codes.
        vocabulary: String,
        /// Accept only these codes. `bregctl check` does not compare them with the
        /// vocabulary: after a misspelling here, BReg accepts the misspelt code and
        /// refuses the right one. Omit to use the vocabulary's own codes.
        #[serde(default)]
        values: Vec<String>,
    },
    /// The id of a Record of another type, or of the same type.
    Reference {
        /// The Record type referred to.
        target: String,
        /// `restrict`, the only choice and the default, keeps the referenced Record from
        /// being removed from the database while it is referred to.
        #[serde(default)]
        on_delete: ReferenceDelete,
    },
    /// One place on the map, as longitude and latitude.
    #[serde(rename = "crs84-point")]
    Crs84Point {
        /// The most decimal places a coordinate may have, from 0 to 9. A more exact
        /// coordinate is refused, not rounded.
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_CRS84_PRECISION>")
        )]
        precision: u8,
        /// Refuse places outside this rectangle. Omit to accept any place on earth.
        #[serde(skip_serializing_if = "Option::is_none")]
        bbox: Option<Crs84BboxSource>,
    },
    /// An area on the map, as a polygon of longitudes and latitudes.
    #[serde(rename = "crs84-polygon")]
    Crs84Polygon {
        /// The most decimal places a coordinate may have, from 0 to 9. A more exact
        /// coordinate is refused, not rounded.
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<0, MAX_CRS84_PRECISION>")
        )]
        precision: u8,
        /// Refuse areas that reach outside this rectangle. Omit to accept any area on
        /// earth.
        #[serde(skip_serializing_if = "Option::is_none")]
        bbox: Option<Crs84BboxSource>,
        /// The most points an area may have, from 4 to 10,000, counted over all its rings
        /// with the point that closes each ring.
        #[serde(rename = "maximumPositions")]
        #[cfg_attr(
            feature = "schema",
            schemars(
                with = "BoundedU32<MIN_CRS84_POLYGON_POSITIONS, MAX_CRS84_POLYGON_POSITIONS>"
            )
        )]
        max_positions: u32,
    },
    /// A JSON value checked against its own JSON Schema.
    Structured {
        /// The largest value accepted, in bytes of compact JSON, up to 1,048,576.
        #[serde(rename = "maximumBytes")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "BoundedU32<1, MAX_STRUCTURED_VALUE_BYTES>")
        )]
        max_bytes: u32,
        /// The JSON Schema (draft 2020-12) every value must meet. Each object must state
        /// `additionalProperties: false`, and `$ref` can point only inside this schema.
        #[cfg_attr(
            feature = "schema",
            schemars(extend("x-registry-foreign" = "json-schema-2020-12"))
        )]
        schema: Value,
    },
}

/// A named value type has the same typed options as a field, but none of a
/// field's identity, classification or persistence attributes. A flat reader
/// preserves source positions and shares the field validator instead of
/// buffering a serde-tagged union.
#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RawValueTypeSource {
    #[serde(rename = "type")]
    kind: RawFieldKind,
    #[serde(
        default,
        rename = "minimumLength",
        deserialize_with = "optional_bounded_u32::<_, 0, MAX_STRING_FIELD_LENGTH>"
    )]
    min_length: Option<u32>,
    #[serde(
        default,
        rename = "maximumLength",
        deserialize_with = "optional_bounded_u32::<_, 1, MAX_TEXT_FIELD_LENGTH>"
    )]
    max_length: Option<u32>,
    #[serde(
        default,
        deserialize_with = "optional_bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>"
    )]
    precision: Option<u8>,
    #[serde(
        default,
        deserialize_with = "optional_bounded_u8::<_, 0, MAX_DECIMAL_PRECISION>"
    )]
    scale: Option<u8>,
    #[serde(default)]
    minimum: Option<String>,
    #[serde(default)]
    maximum: Option<String>,
    #[serde(default)]
    bbox: Option<Crs84BboxSource>,
    #[serde(
        default,
        rename = "maximumPositions",
        deserialize_with = "optional_bounded_u32::<_, MIN_CRS84_POLYGON_POSITIONS, MAX_CRS84_POLYGON_POSITIONS>"
    )]
    max_positions: Option<u32>,
    #[serde(
        default,
        rename = "maximumBytes",
        deserialize_with = "optional_bounded_u32::<_, 1, MAX_STRUCTURED_VALUE_BYTES>"
    )]
    max_bytes: Option<u32>,
    #[serde(default)]
    schema: Option<Value>,
    #[serde(default)]
    vocabulary: Option<String>,
    #[serde(default)]
    values: Vec<String>,
    #[serde(default)]
    target: Option<String>,
    #[serde(default)]
    on_delete: Option<ReferenceDelete>,
}

impl<'de> Deserialize<'de> for FieldTypeSource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = RawValueTypeSource::deserialize(deserializer)?;
        parse_field_type::<D::Error>(&RawFieldSource {
            id: String::new(),
            api_name: None,
            kind: raw.kind,
            required: false,
            classification: Classification::Internal,
            valid_time_role: None,
            min_length: raw.min_length,
            max_length: raw.max_length,
            precision: raw.precision,
            scale: raw.scale,
            minimum: raw.minimum,
            maximum: raw.maximum,
            bbox: raw.bbox,
            max_positions: raw.max_positions,
            max_bytes: raw.max_bytes,
            schema: raw.schema,
            vocabulary: raw.vocabulary,
            values: raw.values,
            target: raw.target,
            on_delete: raw.on_delete,
            pattern: None,
            required_when: None,
            allowed_when: None,
            encrypted: None,
            lookup: None,
            generate: None,
            label: None,
            description: None,
            title_field: None,
            relationship: None,
        })
    }
}

impl FieldTypeSource {
    /// Whether the value is one of the closed CRS84 GeoJSON geometry types.
    pub fn is_crs84_geometry(&self) -> bool {
        matches!(self, Self::Crs84Point { .. } | Self::Crs84Polygon { .. })
    }

    /// Whether every value `previous` admitted is still a valid value of this
    /// type with no change to its stored column type: the vocabulary gained
    /// codes, a `text` length limit rose, or a `string` minimum length fell.
    pub fn admits_every_value_of(&self, previous: &FieldTypeSource) -> bool {
        self.keeps_vocabulary_codes_of(previous) || self.widens_length_limits_of(previous)
    }

    /// Whether this type only relaxes a length bound `previous` enforced with
    /// a column check: a `text` `maximumLength` rose, or a `string`
    /// `minimumLength` fell under the same `maximumLength`.
    pub fn widens_length_limits_of(&self, previous: &FieldTypeSource) -> bool {
        self.widens_text_length_of(previous) || self.lowers_string_min_length_of(previous)
    }

    /// Whether this is a `string` type with the same `maximumLength` as
    /// `previous` and a lower `minimumLength`. The minimum is a column check, so
    /// the stored `varchar` column type is unchanged.
    pub fn lowers_string_min_length_of(&self, previous: &FieldTypeSource) -> bool {
        matches!(
            (previous, self),
            (
                FieldTypeSource::String {
                    min_length: previous_min,
                    max_length: previous_max,
                },
                FieldTypeSource::String {
                    min_length,
                    max_length,
                },
            ) if max_length == previous_max && min_length < previous_min
        )
    }

    /// Whether this is a `text` type whose `maximumLength` is higher than
    /// `previous`'s. A `text` column bounds its length with a check, so the
    /// stored column type stays `text`. A `string` field's `maximumLength` is its
    /// `varchar` column type, so raising it is a type change and not covered.
    pub fn widens_text_length_of(&self, previous: &FieldTypeSource) -> bool {
        matches!(
            (previous, self),
            (
                FieldTypeSource::Text {
                    max_length: previous_max,
                },
                FieldTypeSource::Text { max_length },
            ) if max_length > previous_max
        )
    }

    /// Whether this type keeps `previous`'s vocabulary and every code it
    /// declared, possibly adding codes. A stored code of `previous` is then
    /// always a valid code of this type.
    pub fn keeps_vocabulary_codes_of(&self, previous: &FieldTypeSource) -> bool {
        match (previous, self) {
            (
                FieldTypeSource::VocabularyCode {
                    vocabulary: previous_vocabulary,
                    values: previous_values,
                },
                FieldTypeSource::VocabularyCode { vocabulary, values },
            ) => {
                previous_vocabulary == vocabulary
                    && previous_values.iter().all(|value| values.contains(value))
            }
            _ => false,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Crs84BboxSource {
    /// The western edge in quoted decimal degrees of longitude. It cannot be greater than
    /// `east`, so a rectangle cannot cross the 180th meridian.
    pub west: String,
    /// The southern edge in quoted decimal degrees of latitude.
    pub south: String,
    /// The eastern edge in quoted decimal degrees of longitude.
    pub east: String,
    /// The northern edge in quoted decimal degrees of latitude.
    pub north: String,
}

pub(crate) const MAX_STRUCTURED_SCHEMA_BYTES: usize = 64 * 1024;
pub(crate) const MAX_STRUCTURED_VALUE_BYTES: u32 = 1024 * 1024;
/// The longest `maximumLength` a string field or action input declares.
pub const MAX_STRING_FIELD_LENGTH: u32 = 1_000_000;
/// The longest `maximumLength` a text field or action input declares.
pub const MAX_TEXT_FIELD_LENGTH: u32 = 10_000_000;
/// The largest decimal `precision` and `scale`.
pub const MAX_DECIMAL_PRECISION: u32 = 38;
/// The largest CRS84 point `precision`, in decimal places.
pub const MAX_CRS84_PRECISION: u32 = 9;
/// Every GeoJSON linear ring contains at least four positions, including closure.
pub const MIN_CRS84_POLYGON_POSITIONS: u32 = 4;
/// The largest total position count accepted by one polygon field value.
pub const MAX_CRS84_POLYGON_POSITIONS: u32 = 10_000;

/// Allow room for both coordinate tokens, separators, ring and part brackets,
/// and PostgreSQL's JSONB whitespace at the largest supported precision.
pub(crate) const fn maximum_polygon_json_bytes(max_positions: u32) -> u64 {
    40 * max_positions as u64 + 64
}

pub(crate) fn decimal_scaled_value(value: &str, precision: u8, scale: u8) -> Option<i128> {
    if !(1..=38).contains(&precision) || scale > precision {
        return None;
    }
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    if unsigned.is_empty() || unsigned.contains('+') {
        return None;
    }
    let max_integer_digits = usize::from(precision - scale);
    let (integer, fraction) = if scale == 0 {
        if unsigned.contains('.') {
            return None;
        }
        (unsigned, "")
    } else {
        let (integer, fraction) = unsigned.split_once('.')?;
        if fraction.len() != usize::from(scale) {
            return None;
        }
        (integer, fraction)
    };
    if integer.is_empty()
        || integer.bytes().any(|byte| !byte.is_ascii_digit())
        || fraction.bytes().any(|byte| !byte.is_ascii_digit())
        || integer.len() > 1 && integer.starts_with('0')
        || integer != "0" && integer.len() > max_integer_digits
        || integer == "0" && scale == 0 && precision == 0
    {
        return None;
    }
    let digits = format!("{integer}{fraction}");
    let scaled = digits.parse::<i128>().ok()?;
    if value.starts_with('-') {
        if scaled == 0 {
            None
        } else {
            Some(-scaled)
        }
    } else {
        Some(scaled)
    }
}

pub(crate) const DECIMAL_BOUNDS_REQUIREMENTS: &str = "decimal precision, scale, or canonical bounds are invalid; precision must be between 1 and 38, scale must not exceed precision, each bound must be canonical, carry exactly scale fractional digits, and have integer digits that fit precision minus scale, and minimum must not exceed maximum";

pub(crate) fn valid_decimal_bounds(
    precision: u8,
    scale: u8,
    minimum: Option<&str>,
    maximum: Option<&str>,
) -> bool {
    if !(1..=38).contains(&precision) || scale > precision {
        return false;
    }
    let minimum = match minimum {
        Some(value) => match decimal_scaled_value(value, precision, scale) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };
    let maximum = match maximum {
        Some(value) => match decimal_scaled_value(value, precision, scale) {
            Some(parsed) => Some(parsed),
            None => return false,
        },
        None => None,
    };
    minimum
        .zip(maximum)
        .is_none_or(|(minimum, maximum)| minimum <= maximum)
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) fn valid_decimal_value(
    value: &str,
    precision: u8,
    scale: u8,
    minimum: Option<&str>,
    maximum: Option<&str>,
) -> bool {
    let Some(parsed) = decimal_scaled_value(value, precision, scale) else {
        return false;
    };
    if let Some(minimum) = minimum {
        let Some(minimum) = decimal_scaled_value(minimum, precision, scale) else {
            return false;
        };
        if parsed < minimum {
            return false;
        }
    }
    if let Some(maximum) = maximum {
        let Some(maximum) = decimal_scaled_value(maximum, precision, scale) else {
            return false;
        };
        if parsed > maximum {
            return false;
        }
    }
    true
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) fn parsed_bbox(bbox: &Crs84BboxSource, precision: u8) -> Option<(f64, f64, f64, f64)> {
    if precision > 9 {
        return None;
    }
    let west = parse_coordinate(&bbox.west, precision, -180.0, 180.0)?;
    let south = parse_coordinate(&bbox.south, precision, -90.0, 90.0)?;
    let east = parse_coordinate(&bbox.east, precision, -180.0, 180.0)?;
    let north = parse_coordinate(&bbox.north, precision, -90.0, 90.0)?;
    (west <= east && south <= north).then_some((west, south, east, north))
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) fn valid_crs84_point(
    value: &Value,
    precision: u8,
    bbox: Option<&Crs84BboxSource>,
) -> bool {
    if precision > 9 {
        return false;
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.len() != 2 || object.get("type").and_then(Value::as_str) != Some("Point") {
        return false;
    }
    let Some(coordinates) = object.get("coordinates").and_then(Value::as_array) else {
        return false;
    };
    if coordinates.len() != 2 {
        return false;
    }
    let Some(lon) = coordinate_number(&coordinates[0], precision, -180.0, 180.0) else {
        return false;
    };
    let Some(lat) = coordinate_number(&coordinates[1], precision, -90.0, 90.0) else {
        return false;
    };
    bbox.and_then(|bbox| parsed_bbox(bbox, precision))
        .is_none_or(|(west, south, east, north)| {
            lon >= west && lon <= east && lat >= south && lat <= north
        })
}

/// Validate the closed CRS84 Polygon/MultiPolygon wire contract without
/// normalizing or otherwise rewriting the supplied JSON value.
pub fn valid_crs84_polygon(
    value: &Value,
    precision: u8,
    bbox: Option<&Crs84BboxSource>,
    max_positions: u32,
) -> bool {
    if precision > MAX_CRS84_PRECISION as u8
        || !(MIN_CRS84_POLYGON_POSITIONS..=MAX_CRS84_POLYGON_POSITIONS).contains(&max_positions)
    {
        return false;
    }
    let Some(object) = value.as_object() else {
        return false;
    };
    if object.len() != 2 {
        return false;
    }
    let Some(kind) = object.get("type").and_then(Value::as_str) else {
        return false;
    };
    let Some(coordinates) = object.get("coordinates").and_then(Value::as_array) else {
        return false;
    };
    if coordinates.is_empty() {
        return false;
    }
    let mut position_count = 0_u32;
    match kind {
        "Polygon" => valid_crs84_polygon_coordinates(
            coordinates,
            precision,
            bbox,
            max_positions,
            &mut position_count,
        ),
        "MultiPolygon" => coordinates.iter().all(|polygon| {
            polygon.as_array().is_some_and(|rings| {
                valid_crs84_polygon_coordinates(
                    rings,
                    precision,
                    bbox,
                    max_positions,
                    &mut position_count,
                )
            })
        }),
        _ => false,
    }
}

fn valid_crs84_polygon_coordinates(
    rings: &[Value],
    precision: u8,
    bbox: Option<&Crs84BboxSource>,
    max_positions: u32,
    position_count: &mut u32,
) -> bool {
    if rings.is_empty() {
        return false;
    }
    rings.iter().all(|ring| {
        ring.as_array().is_some_and(|positions| {
            valid_crs84_linear_ring(positions, precision, bbox, max_positions, position_count)
        })
    })
}

fn valid_crs84_linear_ring(
    positions: &[Value],
    precision: u8,
    bbox: Option<&Crs84BboxSource>,
    max_positions: u32,
    position_count: &mut u32,
) -> bool {
    let Ok(ring_positions) = u32::try_from(positions.len()) else {
        return false;
    };
    let Some(total_positions) = position_count.checked_add(ring_positions) else {
        return false;
    };
    if ring_positions < MIN_CRS84_POLYGON_POSITIONS || total_positions > max_positions {
        return false;
    }
    *position_count = total_positions;
    let bounds = bbox.and_then(|bbox| parsed_bbox(bbox, precision));
    let mut first = None;
    let mut previous_longitude = None;
    let mut last = None;
    for position in positions {
        let Some(position) = position.as_array() else {
            return false;
        };
        if position.len() != 2 {
            return false;
        }
        let Some(longitude) = coordinate_number(&position[0], precision, -180.0, 180.0) else {
            return false;
        };
        let Some(latitude) = coordinate_number(&position[1], precision, -90.0, 90.0) else {
            return false;
        };
        if bounds.is_some_and(|(west, south, east, north)| {
            longitude < west || longitude > east || latitude < south || latitude > north
        }) {
            return false;
        }
        if previous_longitude.is_some_and(|previous: f64| (longitude - previous).abs() > 180.0) {
            return false;
        }
        let current = (longitude, latitude);
        first.get_or_insert(current);
        previous_longitude = Some(longitude);
        last = Some(current);
    }
    first == last
}

// Display on f64 keeps small JSON numbers in decimal notation for the precision check.
fn coordinate_number(value: &Value, precision: u8, minimum: f64, maximum: f64) -> Option<f64> {
    let value = value.as_f64()?;
    parse_coordinate(&value.to_string(), precision, minimum, maximum)
}

pub(crate) fn valid_structured_schema(schema: &Value) -> bool {
    schema.as_object().is_some_and(|object| {
        (schema_declares_object(object)
            && object.get("additionalProperties") == Some(&Value::Bool(false)))
            || (object.get("type") == Some(&Value::String("array".to_owned()))
                && object.get("items").is_some_and(Value::is_object))
    }) && canonicalize_json(schema).is_ok_and(|bytes| bytes.len() <= MAX_STRUCTURED_SCHEMA_BYTES)
        && schema_refs_are_local(schema)
        && object_schemas_are_closed(schema)
        && JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(schema)
            .is_ok()
}

fn schema_declares_object(object: &serde_json::Map<String, Value>) -> bool {
    object.get("type").is_some_and(|kind| {
        kind == "object"
            || kind
                .as_array()
                .is_some_and(|types| types.iter().any(|kind| kind == "object"))
    })
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) fn valid_structured_value(value: &Value, max_bytes: u32, schema: &Value) -> bool {
    if max_bytes == 0 || max_bytes > MAX_STRUCTURED_VALUE_BYTES || !valid_structured_schema(schema)
    {
        return false;
    }
    let Ok(bytes) = canonicalize_json(value) else {
        return false;
    };
    if bytes.len() > max_bytes as usize {
        return false;
    }
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(schema)
        .is_ok_and(|compiled| compiled.is_valid(value))
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
fn parse_coordinate(value: &str, precision: u8, minimum: f64, maximum: f64) -> Option<f64> {
    if value.is_empty() || value.starts_with('+') || value.contains('e') || value.contains('E') {
        return None;
    }
    let unsigned = value.strip_prefix('-').unwrap_or(value);
    let (integer, fraction) = unsigned.split_once('.').unwrap_or((unsigned, ""));
    if integer.is_empty()
        || integer.bytes().any(|byte| !byte.is_ascii_digit())
        || fraction.bytes().any(|byte| !byte.is_ascii_digit())
        || integer.len() > 1 && integer.starts_with('0')
        || fraction.len() > usize::from(precision)
    {
        return None;
    }
    let parsed = value.parse::<f64>().ok()?;
    (parsed >= minimum && parsed <= maximum).then_some(parsed)
}

fn schema_refs_are_local(value: &Value) -> bool {
    match value {
        Value::Object(object) => object.iter().all(|(key, value)| {
            if key == "$ref" {
                value
                    .as_str()
                    .is_some_and(|reference| reference == "#" || reference.starts_with("#/"))
            } else {
                schema_refs_are_local(value)
            }
        }),
        Value::Array(values) => values.iter().all(schema_refs_are_local),
        _ => true,
    }
}

fn object_schemas_are_closed(value: &Value) -> bool {
    match value {
        Value::Object(object) => {
            let describes_object = object.get("properties").is_some()
                || object.get("patternProperties").is_some()
                || schema_declares_object(object);
            (!describes_object || object.get("additionalProperties") == Some(&Value::Bool(false)))
                && object.values().all(object_schemas_are_closed)
        }
        Value::Array(values) => values.iter().all(object_schemas_are_closed),
        _ => true,
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ReferenceDelete {
    #[default]
    Restrict,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ValidTimeRole {
    ValidFrom,
    ValidTo,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    remote = "Self",
    deny_unknown_fields,
    rename_all = "kebab-case",
    rename_all_fields = "camelCase"
)]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub enum ConstraintSource {
    /// No two Records may hold the same values in these fields.
    Unique {
        #[serde(default)]
        #[serde(deserialize_with = "optional_local_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::LocalId>")
        )]
        id: Option<String>,
        /// The fields whose values together must be unique. A Record that lacks one of
        /// them is not compared, so make each of them required.
        fields: Vec<String>,
        /// Compare only active Records, so that the values of a tombstoned one can be
        /// used again. Defaults to false.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        active_only: bool,
        /// Compare only the Records for which this test holds. Omit to compare all of
        /// them.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        when: Option<registry_platform_predicate::PredicateExpr>,
    },
    /// Two fields of one Record must stand in a given order, such as a start and an end.
    Compare {
        #[serde(default)]
        #[serde(deserialize_with = "optional_local_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::LocalId>")
        )]
        id: Option<String>,
        /// The first field. Both must be of the same type: int64, date or timestamp.
        left: String,
        /// How the first field must compare with the second.
        operator: ComparisonOperator,
        /// The second field.
        right: String,
    },
    /// A whole number must stay within limits.
    IntRange {
        #[serde(default)]
        #[serde(deserialize_with = "optional_local_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::LocalId>")
        )]
        id: Option<String>,
        /// The int64 field to limit.
        field: String,
        /// The smallest value accepted. Write `minimum`, `maximum` or both.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(range(min = i64::MIN, max = i64::MAX)))]
        minimum: Option<i64>,
        /// The largest value accepted.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(range(min = i64::MIN, max = i64::MAX)))]
        maximum: Option<i64>,
    },
    /// A field may hold only some of its vocabulary's codes.
    Vocabulary {
        #[serde(default)]
        #[serde(deserialize_with = "optional_local_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::LocalId>")
        )]
        id: Option<String>,
        /// The `vocabulary-code` field to limit.
        field: String,
        /// The codes accepted. Each must be one the field already accepts.
        values: Vec<String>,
    },
    /// Records with the same scope may not cover the same time, such as two addresses of
    /// one person.
    #[serde(rename = "temporal-non-overlap")]
    TemporalNonOverlap {
        #[serde(default)]
        #[serde(deserialize_with = "optional_local_id")]
        #[cfg_attr(
            feature = "schema",
            schemars(with = "Option<registry_platform_yaml::LocalId>")
        )]
        id: Option<String>,
        /// The fields that decide which Records are compared. Each must be required.
        scope_fields: Vec<String>,
        /// The field with `validTimeRole: valid-from`. It can be left out, because the
        /// role already names it.
        #[serde(default)]
        start_field: Option<String>,
        /// The field with `validTimeRole: valid-to`. It can be left out, because the role
        /// already names it.
        #[serde(default)]
        end_field: Option<String>,
        /// The inclusive last day, named in place of `endField` when the
        /// Record type's interval declares `lastDayField`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        last_day_field: Option<String>,
    },
}
registry_platform_yaml::tagged_union!(ConstraintSource);
serialize_tagged_union!(ConstraintSource, tag = "type");

// Removed legacy UniqueWhenPredicate and DisclosureWhenPredicate enums;
// replaced by registry_platform_predicate::PredicateExpr (#3522).

/// What a matching disclosure condition withholds from a profile it does not
/// exempt.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DisclosureWithholdSource {
    /// The whole record behaves as absent.
    Record,
    /// Every revision and snapshot of the record behaves as absent. The
    /// current record stays readable.
    History,
    /// The named `fields` are omitted from reads and history.
    Fields,
}

/// A rule that withholds a record, its history or named fields from every
/// access profile it does not exempt, while the record's current values match
/// `when`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DisclosureConditionSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// A predicate over the record's current values in the unified predicate language.
    pub when: registry_platform_predicate::PredicateExpr,
    pub withhold: DisclosureWithholdSource,
    /// The optional stored fields to omit. Required for `withhold: fields` and refused otherwise.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub fields: UniqueSet<String>,
    /// The access profiles that see the record whatever `when` says. At least one.
    #[serde(default)]
    pub exempt_profiles: UniqueSet<String>,
}

impl ConstraintSource {
    pub fn explicit_id(&self) -> Option<&str> {
        match self {
            Self::Unique { id, .. }
            | Self::Compare { id, .. }
            | Self::IntRange { id, .. }
            | Self::Vocabulary { id, .. }
            | Self::TemporalNonOverlap { id, .. } => id.as_deref(),
        }
    }
}

/// The period in which a Record holds true. Besides `startField`, write exactly one of
/// `endField` and `lastDayField`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TemporalSource {
    /// The date or timestamp field that holds when the period starts. It must be a
    /// required field.
    pub start_field: String,
    /// The exclusive end: the interval stops just before this value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub end_field: Option<String>,
    /// The inclusive last day of a date interval, named in place of
    /// `endField` when the source records the last day in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_day_field: Option<String>,
}

impl TemporalSource {
    /// The field that closes the interval, when exactly one of `endField`
    /// and `lastDayField` is named.
    pub fn closing_field(&self) -> Option<&str> {
        match (&self.end_field, &self.last_day_field) {
            (Some(field), None) | (None, Some(field)) => Some(field),
            _ => None,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ComparisonOperator {
    LessThan,
    LessThanOrEqual,
    GreaterThan,
    GreaterThanOrEqual,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IndexSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The stored fields of the index, at most 31. It helps a filter or a sort on its
    /// first field. An encrypted field is refused: give that field a `lookup` instead.
    #[cfg_attr(feature = "schema", schemars(length(max = 31)))]
    pub fields: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccessProfileSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(default, skip_serializing_if = "PresentationSource::is_empty")]
    pub display: PresentationSource,
    #[serde(default)]
    pub default: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_kind: Option<ActorKindSource>,
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub requester_clients: UniqueSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingForSource>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant: Option<CompiledTaskGrantSource>,
    /// The token claim that names the caller. Every profile serves
    /// authenticated callers, so every profile names one.
    pub principal_claim: String,
    #[serde(default)]
    /// All listed scopes must be present in the verified token.
    pub required_scopes: UniqueSet<String>,
    #[serde(default)]
    /// The verified token's purpose must match one listed value. Empty means no purpose restriction.
    pub required_purposes: UniqueSet<String>,
    pub operations: UniqueSet<Operation>,
    #[serde(default)]
    pub readable_fields: UniqueSet<String>,
    #[serde(skip)]
    pub(crate) readable_fields_ceiling: Option<ReadableFieldsCeiling>,
    /// Record attachment slots the profile may download. Requires `get`.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub readable_attachments: UniqueSet<String>,
    #[serde(default)]
    pub writable_fields: UniqueSet<String>,
    #[serde(default)]
    pub filterable_fields: UniqueSet<String>,
    /// Alternative search criteria; a `list` must satisfy at least one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_filters: Vec<RequiredFilterSource>,
    #[serde(default)]
    pub sortable_fields: UniqueSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spatial_queries: Option<SpatialQueryPermissionSource>,
    /// Compiled direct boundaries. An empty array imposes no direct restriction.
    pub row_boundaries: Vec<RowBoundarySource>,
    /// Current active membership required for each stored reference key.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub membership_boundaries: Vec<MembershipBoundarySource>,
    /// Current subject-issued consent required for each row, ANDed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub require_consent: Vec<ConsentRequirementSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub lookups: Vec<LookupPermissionSource>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub read_paths: Vec<ReadPathPermissionSource>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub allow_count: bool,
    #[serde(default)]
    pub revision_access: bool,
    #[serde(
        default,
        deserialize_with = "unique_items",
        skip_serializing_if = "Vec::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "UniqueSet<ProvenanceFieldSource>")
    )]
    pub provenance_fields: Vec<ProvenanceFieldSource>,
    #[serde(default)]
    pub allow_data_export: bool,
    /// Every request under the profile must carry a `Registry-Access-Reason` header.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_access_reason: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Operation {
    Create,
    Get,
    Lookup,
    List,
    Patch,
    Tombstone,
    Batch,
    Revisions,
    Snapshot,
    Invoke,
    Start,
    /// Create Records through a durable ingestion run, and nothing else. It works
    /// only while an operator has opened an import for the Record type and profile.
    // It declares no item route and no raw batch route, and change control does
    // not count it as a direct write.
    Import,
    /// Let the profile's direct writes name records of this Record type, and
    /// nothing else. A write naming a record reads it under this grant's row
    /// reach; the grant serves no route and reads no field.
    Reference,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActorKindSource {
    Human,
    Agent,
    Service,
}

/// One part of a revision's `changeContext`, which says how the change came about.
// Each value is spelled as the member it names is (CFG-NAME-2).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(extend("x-registry-member-names" = true))
)]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ProvenanceFieldSource {
    Kind,
    ReasonCode,
    ReasonText,
    SourceReferences,
    ActingFor,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RowBoundarySource {
    pub field: String,
    #[serde(flatten)]
    pub(crate) operand: RowBoundaryOperand,
    pub operator: BoundaryOperator,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(untagged)]
pub(crate) enum RowBoundaryOperand {
    Claim { claim: String },
    Fixed { value: RowBoundaryValue },
}

/// A fixed boundary uses a scalar in the Record field's JSON wire type.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(untagged)]
pub(crate) enum RowBoundaryValue {
    Boolean(bool),
    Integer(#[cfg_attr(feature = "schema", schemars(range(min = i64::MIN, max = i64::MAX)))] i64),
    String(String),
}

impl RowBoundaryValue {
    pub(crate) fn as_wire_value(&self) -> std::borrow::Cow<'_, str> {
        match self {
            Self::Boolean(value) => value.to_string().into(),
            Self::Integer(value) => value.to_string().into(),
            Self::String(value) => value.as_str().into(),
        }
    }
}

impl RowBoundarySource {
    pub(crate) fn for_claim(field: String, claim: String, operator: BoundaryOperator) -> Self {
        Self {
            field,
            operand: RowBoundaryOperand::Claim { claim },
            operator,
        }
    }

    pub fn claim(&self) -> Option<&str> {
        match &self.operand {
            RowBoundaryOperand::Claim { claim } => Some(claim),
            RowBoundaryOperand::Fixed { .. } => None,
        }
    }

    /// The authored value in the Record field's JSON type, or `None` for a claim.
    pub fn fixed_value(&self) -> Option<serde_json::Value> {
        match &self.operand {
            RowBoundaryOperand::Claim { .. } => None,
            RowBoundaryOperand::Fixed { value } => {
                Some(serde_json::to_value(value).expect("a row boundary scalar serializes"))
            }
        }
    }

    pub(crate) fn valid_operand_for(&self, field_type: &FieldTypeSource) -> bool {
        match &self.operand {
            RowBoundaryOperand::Claim { claim } => !claim.is_empty(),
            RowBoundaryOperand::Fixed { value } => {
                self.operator == BoundaryOperator::Equals
                    && crate::data::valid_authority_value(&value.as_wire_value())
                    && crate::data::validate_field_value(
                        crate::data::FieldValue::Json(
                            &serde_json::to_value(value).expect("a row boundary scalar serializes"),
                        ),
                        field_type,
                    )
            }
        }
    }
}

/// When a membership holds. Declare at least one of `from` and `until`. Each names a
/// timestamp field that is not encrypted.
// Both fields may be nullable.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("minProperties" = 1)))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MembershipValiditySource {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_local_id"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    pub from: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "optional_local_id"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Option<LocalId>"))]
    pub until: Option<String>,
}

/// Stored fields that establish a current membership fact.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MembershipDeclarationSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub key: String,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub principal: String,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub active: String,
    /// Access profiles that rows of this membership source may admit. Required;
    /// omitting or leaving empty is refused during project check.
    #[serde(default, deserialize_with = "unique_local_id_set")]
    #[cfg_attr(
        feature = "schema",
        schemars(required, !default, schema_with = "membership_profiles_schema")
    )]
    pub profiles: UniqueSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub validity: Option<MembershipValiditySource>,
}

#[cfg(feature = "schema")]
fn membership_profiles_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "uniqueItems": true,
        "items": generator.subschema_for::<LocalId>()
    })
}

/// Declares a Record type as a tree whose parent link is stored in `parent`.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HierarchyDeclarationSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub parent: String,
}

/// A membership check on one field of the protected Record type, or a `within`
/// hierarchy check over one or more fields anchored on a membership source.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct MembershipRowBoundarySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub field: String,
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub membership: String,
    /// When set, names a hierarchy Record type for a `within` row boundary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within: Option<String>,
    /// Target fields checked by a `within` boundary (any-of on reads; each
    /// changed field in reach before and after on updates).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
    /// Set internally when an authored `within` entry carries an invalid anchor
    /// so compilation emits `breg.access.within-anchor-invalid`.
    #[serde(skip)]
    pub invalid_anchor: bool,
}

impl MembershipRowBoundarySource {
    /// The fields of the protected row this entry reads.
    pub(crate) fn target_fields(&self) -> Vec<&str> {
        if self.fields.is_empty() {
            vec![self.field.as_str()]
        } else {
            self.fields.iter().map(String::as_str).collect()
        }
    }
}

/// Membership entries in the normalized profile, before and after expansion.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(with = "ExpandedMembershipBoundarySource")
)]
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum MembershipBoundarySource {
    Expanded(ExpandedMembershipBoundarySource),
    Declared(MembershipRowBoundarySource),
}

impl Serialize for MembershipBoundarySource {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            Self::Expanded(boundary) => boundary.serialize(serializer),
            Self::Declared(_) => Err(serde::ser::Error::custom(
                "a compiled access profile requires expanded membership entries",
            )),
        }
    }
}

impl<'de> Deserialize<'de> for MembershipBoundarySource {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        ExpandedMembershipBoundarySource::deserialize(deserializer).map(Self::Expanded)
    }
}

/// Logical membership fields carried in the compiled profile and inventory.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ExpandedMembershipBoundarySource {
    pub field: String,
    #[serde(rename = "membershipRecordType")]
    pub membership_entity: String,
    pub membership_key_field: String,
    pub principal_field: String,
    pub active_field: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_from_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub valid_until_field: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub within_hierarchy: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<String>,
}

impl MembershipBoundarySource {
    pub(crate) fn record_type(&self) -> &str {
        match self {
            Self::Expanded(boundary) => &boundary.membership_entity,
            Self::Declared(boundary) => &boundary.membership,
        }
    }

    pub(crate) fn target_fields(&self) -> Vec<&str> {
        match self {
            Self::Expanded(boundary) if !boundary.fields.is_empty() => {
                boundary.fields.iter().map(String::as_str).collect()
            }
            Self::Expanded(boundary) => vec![boundary.field.as_str()],
            Self::Declared(boundary) => boundary.target_fields(),
        }
    }

    pub(crate) fn entry(&self) -> MembershipRowBoundarySource {
        match self {
            Self::Expanded(boundary) => MembershipRowBoundarySource {
                field: boundary.field.clone(),
                membership: boundary.membership_entity.clone(),
                within: boundary.within_hierarchy.clone(),
                fields: boundary.fields.clone(),
                invalid_anchor: false,
            },
            Self::Declared(boundary) => boundary.clone(),
        }
    }
}

/// Compile-time requirements, not grants. Profiles must explicitly satisfy them.
///
/// This is the form the compiler holds and compiled artifacts carry, where an
/// empty member demands nothing. An author writes
/// `sentinel::AuthoredAccessRequirements`, which omits such a member.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct AccessRequirementsSource {
    /// Every profile must require all these scopes. Requirements never grant access.
    #[serde(default)]
    pub required_scopes: UniqueSet<String>,
    /// When nonempty, every profile must restrict purpose to a nonempty subset of these values. Empty imposes no purpose requirement.
    #[serde(default)]
    pub allowed_purposes: UniqueSet<String>,
    /// Every profile must include these exact field, operand, and operator bindings.
    #[serde(default)]
    pub row_boundaries: Vec<RowBoundarySource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum BoundaryOperator {
    Equals,
    In,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SystemValueSource {
    HumanIssuer,
    HumanPrincipalClaim,
    HumanSubject,
    RequestTime,
    PreviousRevision,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MissingInputSource {
    Clear,
}

/// Something to run after a Record of this type changes or is read. A hook without
/// a `handler` is recorded but sent nowhere, and production refuses it.
// The shape is [`registry_platform_hooks::HookDeclaration`] with `trigger`
// and `when` closed to the vocabulary this compiler validates, and with
// `handler` optional. Entity hooks run after the triggering transaction
// commits, so `phase` is written and the compiler refuses any value it cannot
// run.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HookSource {
    /// Stable hook contract identifier, sent as the envelope `type`. Use a new identifier for a breaking payload change.
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// When the hook runs relative to the triggering transaction.
    pub phase: HookPhase,
    /// The committed record change, or the logged read, that can produce this hook.
    #[serde(deserialize_with = "record_event_trigger")]
    pub trigger: EventTrigger,
    /// Optional field tests, combined with AND. Omit to run on every matching trigger.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub when: Option<EventConditionSource>,
    /// The access profile a proposal from this hook is applied under.
    /// Optional: a hook that declares none is a non-proposing hook, and a
    /// proposal from one is refused and dead-lettered at delivery time.
    /// Declaring none is not an authoring error.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal: Option<String>,
    /// The access profiles whose reads produce the event. Required for the read trigger and refused otherwise.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub profiles: UniqueSet<String>,
    /// Declared field identifiers to include in `values`. System event metadata is included separately.
    pub projection: UniqueSet<String>,
    /// What runs: a script in the project, or a call to an address the deployment binds
    /// to `destinationId`. The project holds no address and no secret.
    // Governed, destination-neutral delivery. Deployment configuration may tighten the
    // bounds it binds but cannot supply or widen this authority. Production compilation
    // requires a handler.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub handler: Option<HookHandlerSource>,
}

/// Which changes run the hook. Every test written here must hold. To test for a
/// missing value write `isNull`, never `null`.
// Closed Version 1 event selection language. A tagged shape leaves room for a
// later, separately governed rule ABI without turning fields into an ad hoc
// expression language. The shared reader's union helper decodes it, so an error
// inside a variant keeps its position (CFG-SCHEMA-8). An unset value is stated
// with `isNull` in `before` or `after`; `null` is never a comparison literal
// (CFG-EMPTY-1).
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct EventConditionSource {
    /// Fields whose values must change. Only valid with the patched trigger.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub changed: UniqueSet<String>,
    /// Fields of which at least one must change. Lists two or more fields and
    /// excludes `changed`. Only valid with the patched trigger.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub changed_any: UniqueSet<String>,
    /// Predicate tested against the snapshot before the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<registry_platform_predicate::PredicateExpr>,
    /// Predicate tested against the snapshot after the change.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub after: Option<registry_platform_predicate::PredicateExpr>,
}

/// A comparison literal: a boolean, a number, or text.
///
/// `null` is never one (CFG-EMPTY-1): an unset value is stated with `isNull`.
/// Objects and arrays are refused during source parsing. The compiler then
/// validates each scalar against the declared Registry field type. Schema name
/// `ScalarLiteral`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum EventScalarValue {
    Boolean(bool),
    Number(serde_json::Number),
    String(String),
}

const EXPECT_SCALAR_LITERAL: &str = "a boolean, a number, or text";

impl From<EventScalarValue> for Value {
    fn from(literal: EventScalarValue) -> Self {
        match literal {
            EventScalarValue::Boolean(value) => Value::Bool(value),
            EventScalarValue::Number(value) => Value::Number(value),
            EventScalarValue::String(value) => Value::String(value),
        }
    }
}

impl Serialize for EventScalarValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            EventScalarValue::Boolean(value) => serializer.serialize_bool(*value),
            EventScalarValue::Number(value) => value.serialize(serializer),
            EventScalarValue::String(value) => serializer.serialize_str(value),
        }
    }
}

impl<'de> Deserialize<'de> for EventScalarValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Literal;

        impl serde::de::Visitor<'_> for Literal {
            type Value = EventScalarValue;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(EXPECT_SCALAR_LITERAL)
            }

            fn visit_bool<E: serde::de::Error>(self, value: bool) -> Result<EventScalarValue, E> {
                Ok(EventScalarValue::Boolean(value))
            }

            fn visit_i64<E: serde::de::Error>(self, value: i64) -> Result<EventScalarValue, E> {
                Ok(EventScalarValue::Number(value.into()))
            }

            fn visit_u64<E: serde::de::Error>(self, value: u64) -> Result<EventScalarValue, E> {
                Ok(EventScalarValue::Number(value.into()))
            }

            fn visit_f64<E: serde::de::Error>(self, value: f64) -> Result<EventScalarValue, E> {
                serde_json::Number::from_f64(value)
                    .map(EventScalarValue::Number)
                    .ok_or_else(|| Invalid::expected(EXPECT_SCALAR_LITERAL, "").into_error())
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<EventScalarValue, E> {
                Ok(EventScalarValue::String(value.to_owned()))
            }
        }

        deserializer.deserialize_any(Literal)
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for EventScalarValue {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "ScalarLiteral".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "description": "A comparison literal: a boolean, a number, or text.",
            "type": ["boolean", "number", "string"]
        })
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookAuthenticationProfile {
    HmacSha256V1,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum HookDeadLetterMode {
    Required,
}

/// One access profile as a project writes it.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ProjectAccessProfileSource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The name people see. It changes no rule and grants nothing.
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub label: Option<String>,
    #[serde(
        default,
        deserialize_with = "registry_platform_yaml::optional_display_text",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::DisplayText>")
    )]
    pub description: Option<String>,
    /// Use this profile when a caller names none and more than one profile fits the
    /// request. Without a default, such a request is refused as ambiguous. A default
    /// grants nothing more: the caller must still meet everything the profile requires.
    /// Defaults to false.
    #[serde(default)]
    pub default: bool,
    /// The caller kind this profile serves. A token whose kind is another one,
    /// or that states none and has none declared for its issuer or client, is
    /// refused. Omit to serve callers of any kind that act for themselves. A
    /// delegated token needs `actorKind: agent`, and a token with a task grant
    /// needs a profile with `taskGrant`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actor_kind: Option<ActorKindSource>,
    /// The OAuth clients whose tokens may select this profile, with or without
    /// actorKind. Omit to accept every client an issuer entry of the runtime
    /// admits.
    // Held as the listed clients, so the empty set accepts every client.
    #[serde(
        default,
        deserialize_with = "sentinel::profile_clients",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "sentinel::Listed<UniqueSet<String>, sentinel::ProfileClients>")
    )]
    pub requester_clients: UniqueSet<String>,
    /// Serve only an agent whose token carries a signed task grant, and only within what
    /// that grant allows. Also needs `actorKind: agent`, `requesterClients` and
    /// `requiredPurposes`. Such a profile changes Records only through Actions and
    /// Proposals, never directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant: Option<TaskGrantSource>,
    /// The token claim that names the caller. Every profile serves authenticated callers, so every profile names one.
    pub principal_claim: String,
    /// The scopes the verified token must carry: `unrestricted`, or a list of at least one scope, all of which must be present.
    // Held as the listed scopes, so `unrestricted` is the empty set.
    #[serde(
        deserialize_with = "sentinel::required_scopes",
        serialize_with = "sentinel::serialize_required_scopes"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "sentinel::RequiredScopes"))]
    pub required_scopes: UniqueSet<String>,
    /// The verified token's purpose must match one listed value. Omit to accept every purpose.
    // Held as the listed purposes, so the empty set accepts every purpose.
    #[serde(
        default,
        deserialize_with = "sentinel::profile_purposes",
        skip_serializing_if = "UniqueSet::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "sentinel::Listed<UniqueSet<String>, sentinel::ProfilePurposes>")
    )]
    pub required_purposes: UniqueSet<String>,
    /// Every request under the profile must carry a `Registry-Access-Reason` header, which the subject access log records.
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_access_reason: bool,
    /// What the profile may do, grouped by what each permission names. Omit when the profile grants nothing.
    #[serde(default, deserialize_with = "sentinel::permissions")]
    #[cfg_attr(feature = "schema", schemars(with = "PermissionsSource"))]
    pub permissions: PermissionsSource,
}

impl registry_platform_yaml::Identified for ProjectAccessProfileSource {
    fn id(&self) -> &str {
        &self.id
    }
}

/// What an access profile may do. Each member lists the permissions that name
/// one kind of subject, and a member that is omitted or empty grants nothing.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct PermissionsSource {
    /// What the profile may do with Records directly: one permission for each Record type
    /// it names. Records of any other type cannot be read or changed directly.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Vec<sentinel::AuthoredEntityPermission>")
    )]
    #[serde(rename = "records")]
    pub entities: Vec<EntityPermissionSource>,
    /// What the profile may do with Proposals that already exist. This does not let a
    /// caller start one: grant that with `start` under `actions`.
    #[serde(default)]
    pub proposals: Vec<ProposalPermissionSource>,
    /// The Actions the profile may invoke, or start as a Proposal: one permission for
    /// each Action it names.
    #[serde(default)]
    pub actions: Vec<ActionPermissionSource>,
    /// What the profile may do with statistical datasets: one permission for each dataset it names.
    #[serde(default)]
    pub datasets: Vec<DatasetPermissionSource>,
    /// The external views the profile may read, one permission for each view. The profile
    /// also needs `get` on the view's `recordType`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_views: Vec<crate::external_views::ExternalViewPermissionSource>,
    /// The indexed external projections the caller may refresh from their source. Only a
    /// service profile with `requesterClients`, `requiredScopes` and `requiredPurposes`
    /// may hold this, and it also needs `list` on the Record type of the view.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub refresh_external_projections: UniqueSet<LocalId>,
    /// Membership Record types this service may check for mandates. Grants no Record access.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    pub mandate_checks: UniqueSet<LocalId>,
}

/// What a profile may do with one statistical dataset.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct DatasetPermissionSource {
    /// The statistical dataset the permission names.
    pub dataset: LocalId,
    /// What the profile may do with the dataset. A profile that holds `read-live` or `publish` on a dataset with a publisher also holds `read-releases`. `read-exact` needs the dataset's `exactReads` member.
    #[serde(deserialize_with = "dataset_operations")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub operations: UniqueSet<DatasetOperation>,
}

fn dataset_operations<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueSet<DatasetOperation>, D::Error> {
    let operations = UniqueSet::<DatasetOperation>::deserialize(deserializer)?;
    if operations.is_empty() {
        return Err(Invalid::expected(
            "at least one of read-live, read-exact, publish, or read-releases",
            "List read-live, read-exact, publish, or read-releases, or remove the dataset permission.",
        )
        .into_error());
    }
    Ok(operations)
}

/// One thing a profile may do with a statistical dataset.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DatasetOperation {
    /// Read the dataset's live counts.
    ReadLive,
    /// Read the dataset's exact values for ended periods, computed under the dataset's `exactReads` profile.
    ReadExact,
    /// Publish and withdraw the dataset's releases. One profile holds it per dataset.
    Publish,
    /// Read the dataset's releases.
    ReadReleases,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct TaskGrantSource {
    /// The authority whose task grants this profile accepts, such as Casework's
    /// `taskAuthority.issuer`. It is not the identity provider's issuer. The deployment
    /// must list it under `taskGrantStatus`, or BReg does not start.
    #[serde(deserialize_with = "url_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    pub source_issuer: String,
}

/// Always refused in an access profile of a Record type. Write `taskGrant` on a profile
/// under the top-level `accessProfiles` of registry.yaml instead.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledTaskGrantSource {
    /// Refused together with `taskGrant` here.
    #[serde(deserialize_with = "url_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    pub source_issuer: String,
    /// Refused together with `taskGrant` here.
    pub permissions: Vec<CompiledTaskGrantPermissionSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct CompiledTaskGrantPermissionSource {
    /// Refused together with `taskGrant` here.
    pub collection: String,
    /// Refused together with `taskGrant` here.
    pub operations: UniqueSet<Operation>,
}

/// Lets a service name the person it acts for in each request. That person's
/// memberships, not the service's own, then decide which rows it reaches.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActingForSource {
    /// Names where the calling service learned whom it acts for, such as a front desk.
    /// BReg records the label for audit and does not check the statement. At most 256
    /// bytes.
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub source_label: String,
}

/// What a profile may do with one entity.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    try_from = "sentinel::AuthoredEntityPermission",
    into = "sentinel::AuthoredEntityPermission",
    rename_all = "camelCase"
)]
pub struct EntityPermissionSource {
    #[serde(rename = "recordType")]
    pub entity: String,
    pub acting_for: Option<ActingForSource>,
    pub operations: UniqueSet<Operation>,
    pub readable_fields: UniqueSet<String>,
    #[serde(skip)]
    pub(crate) readable_fields_ceiling: Option<ReadableFieldsCeiling>,
    /// Record attachment slots the profile may download. Requires `get`.
    #[serde(skip_serializing_if = "UniqueSet::is_empty")]
    pub readable_attachments: UniqueSet<String>,
    pub writable_fields: UniqueSet<String>,
    pub filterable_fields: UniqueSet<String>,
    /// Alternative search criteria; a `list` must satisfy at least one.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub required_filters: Vec<RequiredFilterSource>,
    pub sortable_fields: UniqueSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub spatial_queries: Option<SpatialQueryPermissionSource>,
    /// Row reach, written as unrestricted when both lists are empty.
    pub row_boundaries: Vec<RowBoundarySource>,
    pub membership_row_boundaries: Vec<MembershipRowBoundarySource>,
    /// Current subject-issued consent required for each row, ANDed.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub require_consent: Vec<ConsentRequirementSource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lookups: Vec<LookupPermissionSource>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub read_paths: Vec<ReadPathPermissionSource>,
    #[serde(skip_serializing_if = "is_false")]
    pub allow_count: bool,
    pub revision_access: bool,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provenance_fields: Vec<ProvenanceFieldSource>,
    pub allow_data_export: bool,
}

/// What a profile may do with one action. An action has no rows of its own:
/// the row reach of what it touches is written on each target.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ActionPermissionSource {
    /// The Action this permission covers. Name an Action at most once in a profile.
    pub action: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingForSource>,
    /// `invoke` for an immediate Action, `start` for one that runs as a Proposal. Neither
    /// lets the caller read or change the same Records directly.
    pub operations: UniqueSet<Operation>,
    /// The rows the Action may reach under this profile, one permission for each Record
    /// type it creates, patches or references. The project is refused when one is missing
    /// or when one is named that the Action does not use.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    pub targets: Vec<ActionTargetPermissionSource>,
    /// The effects, by id, whose Record the answer identifies to the caller. An effect
    /// left out still happens, but the caller is not told about its Record.
    #[serde(default, skip_serializing_if = "UniqueSet::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    pub results: UniqueSet<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SpatialQueryPermissionSource {
    /// Let the caller ask for the Records inside a rectangle on the map, up to the size
    /// set here. Omit to refuse bounding box queries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bbox: Option<SpatialBboxPermissionSource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SpatialBboxPermissionSource {
    /// The widest rectangle the caller may ask for, in degrees of longitude. Above 0 and
    /// at most 360. A wider one is refused.
    pub maximum_longitude_span_degrees: serde_json::Number,
    /// The tallest rectangle the caller may ask for, in degrees of latitude. Above 0 and
    /// at most 180. A taller one is refused.
    pub maximum_latitude_span_degrees: serde_json::Number,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct LookupPermissionSource {
    /// Names one of the Record type's lookups.
    pub selector: String,
    /// Who supplies the values to match. With `request` the caller sends any value, so it
    /// can test whether a Record exists. With `verified-claim` they come from the
    /// caller's token and cannot be chosen.
    pub value_origin: LookupValueOrigin,
    /// The token claim that supplies each field of the lookup, written as field to claim.
    /// With `verified-claim` every field needs one. Refused with `request`.
    #[serde(default)]
    #[serde(deserialize_with = "local_id_map")]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "local_id_map_schema::<String>")
    )]
    pub claim_mapping: BTreeMap<String, String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LookupValueOrigin {
    Request,
    VerifiedClaim,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ReadPathPermissionSource<Fields: Default = UniqueSet<String>> {
    /// Names one of the Record type's `readPaths`. The permissions and row boundaries of
    /// the related Record type are not applied: the caller sees every related Record the
    /// path returns.
    pub path: String,
    /// The fields of the related Record type the caller receives, by field id. A field
    /// left out is never returned.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(extend("default" = [])))]
    pub readable_fields: Fields,
    #[serde(skip)]
    pub(crate) readable_fields_ceiling: Option<ReadableFieldsCeiling>,
    /// The related fields the caller may filter by. Each must also be readable through
    /// this path.
    #[serde(default)]
    pub filterable_fields: UniqueSet<String>,
    /// The related fields the caller may sort by. Each must also be readable through this
    /// path.
    #[serde(default)]
    pub sortable_fields: UniqueSet<String>,
    /// Return the total number of related Records when the caller asks for it. Defaults
    /// to false.
    #[serde(default)]
    pub allow_count: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(
    feature = "schema",
    schemars(with = "sentinel::AuthoredTargetPermission")
)]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(
    try_from = "sentinel::AuthoredTargetPermission",
    into = "sentinel::AuthoredTargetPermission"
)]
pub struct ActionTargetPermissionSource {
    pub entity: String,
    pub row_boundaries: Vec<RowBoundarySource>,
    pub membership_row_boundaries: Vec<MembershipRowBoundarySource>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VocabularySource {
    #[serde(deserialize_with = "local_id")]
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The accepted codes. Any other value is refused in a field or input that uses this
    /// vocabulary.
    pub values: Vec<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EventTrigger {
    Created,
    Patched,
    Tombstoned,
    /// A read by one of the hook's `profiles`, recorded in the subject access log.
    Read,
}

fn record_event_trigger<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<EventTrigger, D::Error> {
    let trigger = String::deserialize(deserializer)?;
    if trigger == "request-lifecycle" {
        return Err(Invalid::expected(
            "a committed Record event trigger",
            "Move this observer to the Action's `execution.proposal.hooks`, with optional `transitions` selecting the Proposal lifecycle events and the existing governed `handler`. Record hooks use `created`, `patched`, or `tombstoned`. See https://docs.registrystack.org/configure/breg-proposals/.",
        )
        .into_error());
    }
    EventTrigger::deserialize(serde::de::value::StringDeserializer::<D::Error>::new(
        trigger,
    ))
}

pub fn parse_project_json(bytes: &[u8]) -> Result<RegistryProject, CompileFailure> {
    parse_json_value(bytes, "project")?;
    read_project_yaml("registry.json", bytes)
        .map(|decoded| decoded.value)
        .map_err(|report| compile_failure_from_report("project", &report))
}

pub fn parse_module_json(bytes: &[u8]) -> Result<RegistryModule, CompileFailure> {
    parse_json_value(bytes, "module")?;
    read_module_yaml("module.json", bytes)
        .map(|decoded| decoded.value)
        .map_err(|report| compile_failure_from_report("module", &report))
}

/// The file name a project read from bytes alone is reported under.
pub const PROJECT_FILE: &str = "registry.yaml";

/// The file name a module read from bytes alone is reported under.
pub const MODULE_FILE: &str = "module.yaml";

/// The `apiVersion` every `module.yaml` opens with.
pub const MODULE_API_VERSION: &str = "id.registrystack.org/formats/breg/module/v1";

/// The `kind` every `module.yaml` opens with.
pub const MODULE_KIND: &str = "BRegModule";

const MODULE_API_VERSIONS: [ApiVersion<'static>; 1] = [ApiVersion::current(MODULE_API_VERSION)];

const PROJECT_API_VERSIONS: [ApiVersion<'static>; 1] =
    [ApiVersion::current(crate::compiler::AUTHORING_API_VERSION)];

pub(crate) const ALPHA_PROJECT_API_VERSION: &str =
    "id.registrystack.org/formats/breg/project/v1alpha1";
pub(crate) const ALPHA_MODULE_API_VERSION: &str =
    "id.registrystack.org/formats/breg/module/v1alpha1";
const RETIRED_REGISTRY_PROJECT_HEADER: RetiredApiVersion<'static> = RetiredApiVersion {
    api_version: "registry.registrystack.org/v1alpha1",
    replacement: "Write apiVersion id.registrystack.org/formats/breg/project/v1 and kind BRegProject, and rename the top-level registry block to project.",
};
const RETIRED_PROJECT_API_VERSIONS: &[RetiredApiVersion<'static>] = &[
    RetiredApiVersion {
        api_version: ALPHA_PROJECT_API_VERSION,
        replacement: "Write apiVersion id.registrystack.org/formats/breg/project/v1 and remove execution from derived declarations. Run bregctl check on the project and its modules.",
    },
    RETIRED_REGISTRY_PROJECT_HEADER,
];
const RETIRED_MODULE_API_VERSIONS: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
    api_version: ALPHA_MODULE_API_VERSION,
    replacement: "Write apiVersion id.registrystack.org/formats/breg/module/v1 and remove execution from derived declarations. Run bregctl check on the containing project.",
}];

/// `registry.yaml`, the authored project file.
pub const PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: crate::compiler::AUTHORING_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &PROJECT_API_VERSIONS,
        retired_api_versions: RETIRED_PROJECT_API_VERSIONS,
    },
    removed_keys: PROJECT_REMOVED_KEYS,
};

/// What replaces the `kind` member a hook or action handler was tagged by.
const HANDLER_TYPE_REPLACEMENT: &str =
    "Rename `kind` to `type`, keeping `type: rhai` or `type: url`.";

const CHANGE_REQUEST_REPLACEMENT: &str = "Declare one Action with `execution.mode: proposal` and its `execution.proposal` review, application and retention policy. Proposal state is owned by the Action, not a Record type. See https://docs.registrystack.org/configure/breg-proposals/.";
const CHANGE_CONTROL_REPLACEMENT: &str = "Replace `changeControl.requiredFor` with `mutationPolicy`, setting each governed operation (`create`, `patch`, or `tombstone`) to `proposal-required`. Declare Actions with `execution.mode: proposal` for those writes; keep their review and application policy under `execution.proposal`. See https://docs.registrystack.org/configure/breg-proposals/.";
const REQUEST_VISIBILITY_REPLACEMENT: &str = "Move Proposal authority into the profile's `permissions.proposals` entry for the Action. Use `party: owner` for owner-only access, and explicitly retain the required `operations` and target `rowBoundaries`. See https://docs.registrystack.org/configure/breg-proposals/.";
const READABLE_REQUEST_FIELDS_REPLACEMENT: &str = "Declare the profile's `permissions.proposals` entry for the Action with explicit `readableInputs`, `readableAttachments`, and `readableContextFields` for the disclosure it needs. Review status uses the separate `get-review-status` operation; do not widen Record or Proposal grants. See https://docs.registrystack.org/configure/breg-proposals/.";
const EQUALS_INPUT_REPLACEMENT: &str =
    "Replace `equalsInput` with `when: {field: <field>, equals: {input: <input>}}`.";
const FROM_FIELD_REPLACEMENT: &str =
    "Rename `fromField` to `fromInput`, keeping the same input reference.";
const PLAN_CAPABILITIES_REPLACEMENT: &str = "Remove `plan.capabilities`. Declare the Action's Evidence dependencies in `evidence`; a named Action Plan's `capabilities` list is only its ceiling.";
const RETIRED_ACTION_PLAN_KEYS: [RemovedKey<'static>; 2] = [
    RemovedKey {
        pointer: "/functions",
        replacement:
            "Rename `functions` to `actionPlans`, keeping the Action Plan IDs and declarations.",
    },
    RemovedKey {
        pointer: "/actions/*/plan/function",
        replacement: "Rename `plan.function` to `plan.actionPlan` and use `plan.type: scripted`.",
    },
];

/// Members `registry.yaml` no longer accepts, each with the member that
/// replaced it.
const MEMBERSHIP_BOUNDARIES_REPLACEMENT: &str = "Declare membership: {key, principal, active, profiles} on the membership Record type and write each boundary as a rowBoundaries entry {field, membership}.";

const RETIRED_PROPOSAL_OWNERSHIP: RemovedKey<'static> = RemovedKey {
    pointer: "/accessProfiles/*/permissions/proposals/*/ownership",
    replacement: "Replace `ownership: caller` with `party: owner`. See https://docs.registrystack.org/configure/breg-proposals/.",
};

const DERIVED_EXECUTION_REPLACEMENT: &str = "Remove `execution`. Derived SQL always runs live.";
const RETIRED_DERIVED_EXECUTION: RemovedKey<'static> = RemovedKey {
    pointer: "/recordTypes/*/derived/*/execution",
    replacement: DERIVED_EXECUTION_REPLACEMENT,
};

const PROJECT_REMOVED_KEYS: &[RemovedKey<'static>] = &[
    RETIRED_ACTION_PLAN_KEYS[0],
    RETIRED_ACTION_PLAN_KEYS[1],
    RETIRED_PROPOSAL_OWNERSHIP,
    RETIRED_DERIVED_EXECUTION,
    RemovedKey {
        pointer: "/datasets/*/id",
        replacement: "Write datasets as a mapping from each id to the rest of its entry, datasets: {DATASET_ID: {label: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/vocabularies/*/id",
        replacement: "Write vocabularies as a mapping from each id to the rest of its entry, vocabularies: {VOCABULARY_ID: {values: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/reviewAuthorities/*/id",
        replacement: "Write reviewAuthorities as a mapping from each id to the rest of its entry, reviewAuthorities: {AUTHORITY_ID: {protocol: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/statisticalDatasets/*/id",
        replacement: "Write statisticalDatasets as a mapping from each id to the rest of its entry, statisticalDatasets: {DATASET_ID: {recordType: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/evidenceProviders/*/id",
        replacement: "Write evidenceProviders as a mapping from each id to the rest of its entry, evidenceProviders: {PROVIDER_ID: {contracts: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/externalRecordTypes/*/id",
        replacement: "Write externalRecordTypes as a mapping from each id to the rest of its entry, externalRecordTypes: {RECORD_TYPE_ID: {authority: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/externalProjections/*/id",
        replacement: "Write externalProjections as a mapping from each id to the rest of its entry, externalProjections: {PROJECTION_ID: {recordType: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/externalViews/*/id",
        replacement: "Write externalViews as a mapping from each id to the rest of its entry, externalViews: {VIEW_ID: {recordType: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/actions/*/id",
        replacement: "Write actions as a mapping from each id to the rest of its entry, actions: {ACTION_ID: {execution: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/actionPlans/*/id",
        replacement: "Write actionPlans as a mapping from each id to the rest of its entry, actionPlans: {PLAN_ID: {runtime: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/id",
        replacement: "Write recordTypes as a mapping from each id to the rest of its entry, recordTypes: {RECORD_TYPE_ID: {route: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/modules/*/id",
        replacement: "Write modules as a mapping from each module id to its lock, modules: {MODULE_ID: {version: ..., digest: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/accessProfiles/*/id",
        replacement: "Write accessProfiles as a mapping from each id to the rest of its entry, accessProfiles: {PROFILE_ID: {principalClaim: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/id",
        replacement: "Write accessProfiles as a mapping from each id to the rest of its entry, accessProfiles: {PROFILE_ID: {principalClaim: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/disclosureConditions/*/id",
        replacement: "Write disclosureConditions as a mapping from each id to the rest of its entry, disclosureConditions: {CONDITION_ID: {when: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/changeControl",
        replacement: CHANGE_CONTROL_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/requestVisibility",
        replacement: REQUEST_VISIBILITY_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/readableRequestFields",
        replacement: READABLE_REQUEST_FIELDS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/accessProfiles/*/permissions/records/*/requestVisibility",
        replacement: REQUEST_VISIBILITY_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/accessProfiles/*/permissions/records/*/readableRequestFields",
        replacement: READABLE_REQUEST_FIELDS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/commitGuards/targets/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/commitGuards/evidence/*/requires/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/requires/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/plan/effects/*/set/*/fromField",
        replacement: FROM_FIELD_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/effects/*/set/*/fromField",
        replacement: FROM_FIELD_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/membershipBoundaries",
        replacement: MEMBERSHIP_BOUNDARIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/accessProfiles/*/permissions/records/*/membershipBoundaries",
        replacement: MEMBERSHIP_BOUNDARIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/entities",
        replacement: "Rename the top-level `entities` list to `recordTypes`.",
    },
    RemovedKey {
        pointer: "/accessProfiles/*/permissions/entities",
        replacement: "Use `permissions.records`, with `recordType` naming each governed Record type.",
    },
    RemovedKey {
        pointer: "/actions/*/requires",
        replacement: "Use `commitGuards` for conditions checked when the Action commits. Declare target revision guards under `commitGuards.targets`.",
    },
    RemovedKey {
        pointer: "/actions/*/plan/capabilities",
        replacement: PLAN_CAPABILITIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/effects",
        replacement: "Put effects under `plan: {type: fixed, effects: [...]}` and declare `execution.mode` as `immediate` or `proposal`.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/changeRequest",
        replacement: CHANGE_REQUEST_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/registry",
        replacement: "Rename the top-level `registry` block to `project`, keeping its members.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/hooks/*/handler/kind",
        replacement: HANDLER_TYPE_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/handler/kind",
        replacement: HANDLER_TYPE_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/statisticalDatasets/*/period/kind",
        replacement: "Rename `kind` to `type`, keeping its value: `type: flow` or `type: stock`.",
    },
    RemovedKey {
        pointer: "/statisticalDatasets/*/live",
        replacement: "Grant live counts in each profile instead: add `{dataset: <id>, operations: [read-live]}` to the profile's `permissions.datasets`, with `read-releases` beside it when a profile publishes the dataset.",
    },
    RemovedKey {
        pointer: "/statisticalDatasets/*/releases",
        replacement: "Grant releases in each profile instead: add `{dataset: <id>, operations: [publish, read-releases]}` to the publisher profile's `permissions.datasets` and `{dataset: <id>, operations: [read-releases]}` to each reader profile's.",
    },
    RemovedKey {
        pointer: "/accessProfiles/*/anonymous",
        replacement: ANONYMOUS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/anonymous",
        replacement: ANONYMOUS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/manifestProjection/vocabularies/*/externalRef",
        replacement: "Rename `externalRef` to `externalReference`, keeping its value.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/consentRecord/validity/maxDuration",
        replacement: MAXIMUM_DURATION_DAYS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
];

/// Members a module no longer accepts, each with the member that replaced it.
const MODULE_REMOVED_KEYS: &[RemovedKey<'static>] = &[
    RETIRED_ACTION_PLAN_KEYS[0],
    RETIRED_ACTION_PLAN_KEYS[1],
    RETIRED_DERIVED_EXECUTION,
    RemovedKey {
        pointer: "/extendRecordTypes/*/derived/*/execution",
        replacement: DERIVED_EXECUTION_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/id",
        replacement: "Write actions as a mapping from each id to the rest of its entry, actions: {ACTION_ID: {execution: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/actionPlans/*/id",
        replacement: "Write actionPlans as a mapping from each id to the rest of its entry, actionPlans: {PLAN_ID: {runtime: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/id",
        replacement: "Write recordTypes as a mapping from each id to the rest of its entry, recordTypes: {RECORD_TYPE_ID: {route: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/recordType",
        replacement: "Write extendRecordTypes as a mapping from the Record type each entry extends to the rest of the entry, extendRecordTypes: {RECORD_TYPE_ID: {fields: ...}}, with no recordType member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/id",
        replacement: "Write accessProfiles as a mapping from each id to the rest of its entry, accessProfiles: {PROFILE_ID: {principalClaim: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/disclosureConditions/*/id",
        replacement: "Write disclosureConditions as a mapping from each id to the rest of its entry, disclosureConditions: {CONDITION_ID: {when: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/accessProfiles/*/id",
        replacement: "Write accessProfiles as a mapping from each id to the rest of its entry, accessProfiles: {PROFILE_ID: {principalClaim: ...}}, with no id member.",
    },
    RemovedKey {
        pointer: "/actions/*/requires",
        replacement: "Use `commitGuards` for conditions checked when the Action commits. Declare target revision guards under `commitGuards.targets`.",
    },
    RemovedKey {
        pointer: "/actions/*/plan/capabilities",
        replacement: PLAN_CAPABILITIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/effects",
        replacement: "Put effects under `plan: {type: fixed, effects: [...]}` and declare `execution.mode` as `immediate` or `proposal`.",
    },
    RemovedKey {
        pointer: "/recordTypes/*/changeRequest",
        replacement: CHANGE_REQUEST_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/changeControl",
        replacement: CHANGE_CONTROL_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/requestVisibility",
        replacement: REQUEST_VISIBILITY_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/readableRequestFields",
        replacement: READABLE_REQUEST_FIELDS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/changeRequest",
        replacement: CHANGE_REQUEST_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/changeControl",
        replacement: CHANGE_CONTROL_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/accessProfiles/*/requestVisibility",
        replacement: REQUEST_VISIBILITY_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/accessProfiles/*/readableRequestFields",
        replacement: READABLE_REQUEST_FIELDS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/commitGuards/targets/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/commitGuards/evidence/*/requires/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/requires/*/equalsInput",
        replacement: EQUALS_INPUT_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/plan/effects/*/set/*/fromField",
        replacement: FROM_FIELD_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/effects/*/set/*/fromField",
        replacement: FROM_FIELD_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/membershipBoundaries",
        replacement: MEMBERSHIP_BOUNDARIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/accessProfiles/*/membershipBoundaries",
        replacement: MEMBERSHIP_BOUNDARIES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/hooks/*/handler/kind",
        replacement: HANDLER_TYPE_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/hooks/*/handler/kind",
        replacement: HANDLER_TYPE_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/handler/kind",
        replacement: HANDLER_TYPE_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/accessProfiles/*/anonymous",
        replacement: ANONYMOUS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/accessProfiles/*/anonymous",
        replacement: ANONYMOUS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/consentRecord/validity/maxDuration",
        replacement: MAXIMUM_DURATION_DAYS_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/recordTypes/*/derived/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/derived/*/fields/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/derived/*/fields/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/extendRecordTypes/*/derived/*/fields/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/minLength",
        replacement: MINIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/maxLength",
        replacement: MAXIMUM_LENGTH_REPLACEMENT,
    },
    RemovedKey {
        pointer: "/actions/*/inputs/*/maxBytes",
        replacement: MAXIMUM_BYTES_REPLACEMENT,
    },
];

/// A field or action input spells the name of each bound in full.
const MINIMUM_LENGTH_REPLACEMENT: &str =
    "Rename `minLength` to `minimumLength`, keeping its value.";
const MAXIMUM_LENGTH_REPLACEMENT: &str =
    "Rename `maxLength` to `maximumLength`, keeping its value.";
const MAXIMUM_BYTES_REPLACEMENT: &str = "Rename `maxBytes` to `maximumBytes`, keeping its value.";

/// A consent record states the longest a give lasts as an integer with its
/// unit in the key.
const MAXIMUM_DURATION_DAYS_REPLACEMENT: &str = "Replace `maxDuration` with \
     `maximumDurationDays`, a whole number of days from 1 to 3652: `P365D` becomes \
     `maximumDurationDays: 365`. Write a duration in years, months, or weeks as the days it \
     stands for.";

/// The registry serves authenticated callers only: no profile admits a
/// caller without a verified token.
const ANONYMOUS_REPLACEMENT: &str = "Delete `anonymous`: the registry serves authenticated \
     callers only. Give the profile the principalClaim and requiredScopes its callers' tokens \
     carry.";

/// A module's `module.yaml`. A module opens with its `apiVersion` and `kind`
/// like every authored file. The header is not part of the module its
/// project's module lock names by identifier, version, and digest. Its
/// diagnostics name the format's kind as their `artifact`.
pub const MODULE_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: MODULE_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &MODULE_API_VERSIONS,
        retired_api_versions: RETIRED_MODULE_API_VERSIONS,
    },
    removed_keys: MODULE_REMOVED_KEYS,
};

// Package readers accept the previous authoring envelopes after closure
// verification. Historical Action Plan and Proposal grant spellings are
// still restricted to predecessor planning and rehearsal.
const SEALED_PROJECT_FORMAT: FormatSpec<'static> = FormatSpec {
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[
            PROJECT_API_VERSIONS[0],
            ApiVersion::current(ALPHA_PROJECT_API_VERSION),
        ],
        retired_api_versions: &[RETIRED_REGISTRY_PROJECT_HEADER],
    },
    removed_keys: PROJECT_REMOVED_KEYS
        .split_at(RETIRED_ACTION_PLAN_KEYS.len() + 1)
        .1,
    ..PROJECT_FORMAT
};
const SEALED_MODULE_FORMAT: FormatSpec<'static> = FormatSpec {
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[
            MODULE_API_VERSIONS[0],
            ApiVersion::current(ALPHA_MODULE_API_VERSION),
        ],
        retired_api_versions: &[],
    },
    removed_keys: MODULE_REMOVED_KEYS
        .split_at(RETIRED_ACTION_PLAN_KEYS.len())
        .1,
    ..MODULE_FORMAT
};

/// Read an authored project through the shared reader. `file` is the name
/// diagnostics carry. Every diagnostic carries its code, path, line and
/// column, and the action that fixes it (CFG-DIAG-1), and none repeats a
/// value from the file.
pub fn read_project_yaml(file: &str, bytes: &[u8]) -> Result<Decoded<RegistryProject>, Report> {
    read_project(file, bytes, false, None).map(|(decoded, _)| decoded)
}

fn read_project(
    file: &str,
    bytes: &[u8],
    sealed: bool,
    predecessor_memberships: Option<&mut PredecessorMemberships>,
) -> Result<(Decoded<RegistryProject>, bool), Report> {
    let format = if sealed {
        &SEALED_PROJECT_FORMAT
    } else {
        &PROJECT_FORMAT
    };
    let (mut decoded, translated) = read_with_value_types::<RegistryProject>(
        file,
        bytes,
        format,
        sealed,
        predecessor_memberships,
    )?;
    if sealed {
        for dataset in &mut decoded.value.statistical_datasets {
            let path = format!("/statisticalDatasets/{}/unit", dataset.id);
            dataset.historical_statistics = decoded.document.span_of(&path).is_some();
        }
    }
    let errors = crate::authoring_integrity::project_diagnostics(&mut decoded);
    if errors.is_empty() {
        Ok((decoded, translated))
    } else {
        Err(decoded.document.report_with(errors))
    }
}

// Package replay starts from source bytes that have already passed integrity
// checks. Translate their historical Action Plan keys before typed decode.
fn normalize_sealed_action_plans(value: &mut Value, document: &Document) -> Result<bool, Report> {
    let Some(root) = value.as_object_mut() else {
        return Ok(false);
    };
    let mut current = root.contains_key("actionPlans");
    let mut translated = rename_sealed_key(root, "functions", "actionPlans", "", document)?;
    if let Some(actions) = root.get_mut("actions").and_then(Value::as_object_mut) {
        for (id, action) in actions {
            let Some(plan) = action.get_mut("plan").and_then(Value::as_object_mut) else {
                continue;
            };
            let plan_type = plan.get("type").and_then(Value::as_str);
            let legacy_reference = plan.contains_key("function");
            let current_reference = plan.contains_key("actionPlan");
            let legacy_plan = plan_type == Some("function") && legacy_reference;
            let current_plan = plan_type == Some("scripted") && current_reference;
            let duplicate_reference = legacy_reference && current_reference;
            if !legacy_plan && !current_plan && !duplicate_reference {
                continue;
            }
            let id = id.replace('~', "~0").replace('/', "~1");
            let pointer = format!("/actions/{id}/plan");
            if !duplicate_reference && ((legacy_plan && current) || (current_plan && translated)) {
                return Err(document.report_with([document.diagnostic_at_value(
                    Severity::Error,
                    "breg.action-plan.mixed-spelling",
                    &format!("{pointer}/type"),
                    "The sealed source mixes historical and current Action Plan spellings.",
                    "Use a package whose source uses one Action Plan spelling per file.",
                )]));
            }
            current |= current_plan;
            if (legacy_plan || duplicate_reference)
                && rename_sealed_key(plan, "function", "actionPlan", &pointer, document)?
            {
                plan.insert("type".to_owned(), Value::String("scripted".to_owned()));
                translated = true;
            }
        }
    }
    Ok(translated)
}

fn normalize_sealed_proposal_parties(
    value: &mut Value,
    document: &Document,
) -> Result<bool, Report> {
    let mut translated = false;
    for (profile_path, profile) in entries_mut(value, "accessProfiles", "") {
        let Some(permissions) = profile.get_mut("permissions") else {
            continue;
        };
        let permissions_path = format!("{profile_path}/permissions");
        for (path, entry) in entries_mut(permissions, "proposals", &permissions_path) {
            let Some(grant) = entry.as_object_mut() else {
                continue;
            };
            if rename_sealed_key(grant, "ownership", "party", &path, document)? {
                let Some(party) = current_party_from_legacy_ownership(&grant["party"]) else {
                    return Err(document.report_with([document.diagnostic_at_value(
                        Severity::Error,
                        "config.invalid-value",
                        &format!("{path}/ownership"),
                        "A historical Proposal ownership grant must be caller or null.",
                        "Use a package sealed by the previous release.",
                    )]));
                };
                grant.insert("party".to_owned(), party);
                translated = true;
            }
        }
    }
    Ok(translated)
}

/// The two ownership values written before Proposal grants used `party`.
pub(crate) fn current_party_from_legacy_ownership(ownership: &Value) -> Option<Value> {
    match ownership {
        Value::Null => Some(Value::Null),
        Value::String(party) if party == "caller" => Some(Value::String("owner".to_owned())),
        _ => None,
    }
}

// Statistical datasets live in the project document. Check for one spelling
// there before decoding either the historical list or the current map.
fn normalize_sealed_statistics(value: &mut Value, document: &Document) -> Result<bool, Report> {
    let mut historical_spelling = None;
    for (pointer, dataset) in entries_mut(value, "statisticalDatasets", "") {
        let Some(members) = dataset.as_object_mut() else {
            continue;
        };
        let historical = rename_sealed_key(members, "unit", "recordType", &pointer, document)?;
        if !members.contains_key("recordType") {
            continue;
        }
        let measures = members.get("measures");
        let conflict = if (historical && measures.is_some_and(Value::is_object))
            || (!historical && measures.is_some_and(Value::is_array))
        {
            "measures"
        } else if historical_spelling.is_some_and(|first| first != historical) {
            if historical {
                "unit"
            } else {
                "recordType"
            }
        } else {
            historical_spelling = Some(historical);
            continue;
        };
        return Err(document.report_with([document.diagnostic_at_value(
            Severity::Error,
            "breg.statistical-dataset.mixed-spelling",
            &format!("{pointer}/{conflict}"),
            "The sealed source mixes historical and current statistical dataset spellings.",
            "Use the original sources sealed by one release.",
        )]));
    }
    Ok(historical_spelling == Some(true))
}

fn rename_sealed_key(
    members: &mut serde_json::Map<String, Value>,
    old: &str,
    current: &str,
    pointer: &str,
    document: &Document,
) -> Result<bool, Report> {
    let Some(value) = members.remove(old) else {
        return Ok(false);
    };
    if members.contains_key(current) {
        return Err(document.report_with([document.diagnostic_at_key(
            Severity::Error,
            "yaml.duplicate-key",
            &format!("{pointer}/{old}"),
            &format!("The sealed source declares both `{old}` and `{current}`."),
            "Use a package whose source declares exactly one spelling of the key.",
        )]));
    }
    members.insert(current.to_owned(), value);
    Ok(true)
}

#[derive(Debug, Default)]
pub(crate) struct PredecessorMemberships {
    // Keep the full historical tuples for rehearsal and for reconstructing
    // module locks. Different grants could name different fields on one source.
    pub historical: BTreeMap<String, Vec<ExpandedMembershipBoundarySource>>,
    // Only an omitted field can be removed when reconstructing a v0.58 lock.
    // The typed declaration alone cannot distinguish omission from profiles: [].
    #[cfg(feature = "tooling")]
    pub unprofiled_declarations: Vec<String>,
    pub current_site: Option<String>,
    pub legacy_display: bool,
    // The populations that were filter text over API names, by dataset ID.
    pub legacy_populations: BTreeMap<String, registry_platform_predicate::PredicateExpr>,
    /// The conditions as an earlier release sealed them, for the module lock.
    #[cfg(feature = "tooling")]
    pub sealed_conditions: BTreeMap<String, Value>,
}

fn current_membership_site(value: &mut Value) -> Option<String> {
    let has_membership = |rows: Option<&Value>| {
        rows.and_then(Value::as_array)
            .is_some_and(|rows| rows.iter().any(|entry| entry.get("membership").is_some()))
    };
    for (path, rows) in entries_mut(value, "rowBoundarySets", "") {
        if has_membership(Some(rows)) {
            return Some(path);
        }
    }
    for (profile_path, profile) in entries_mut(value, "accessProfiles", "") {
        let Some(permissions) = profile.get_mut("permissions") else {
            continue;
        };
        let permissions_path = format!("{profile_path}/permissions");
        for (path, grant) in entries_mut(permissions, "records", &permissions_path) {
            if has_membership(grant.get("rowBoundaries")) {
                return Some(format!("{path}/rowBoundaries"));
            }
        }
        for surface in ["actions", "proposals"] {
            for (grant_path, grant) in entries_mut(permissions, surface, &permissions_path) {
                for (path, target) in entries_mut(grant, "targets", &grant_path) {
                    if has_membership(target.get("rowBoundaries")) {
                        return Some(format!("{path}/rowBoundaries"));
                    }
                }
            }
        }
    }
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (path, record_type) in entries_mut(value, collection, "") {
            if record_type.get("membership").is_some() {
                return Some(format!("{path}/membership"));
            }
            for (path, grant) in entries_mut(record_type, "accessProfiles", &path) {
                if has_membership(grant.get("rowBoundaries")) {
                    return Some(format!("{path}/rowBoundaries"));
                }
            }
        }
    }
    None
}

fn normalize_predecessor_memberships(
    value: &mut Value,
    document: &Document,
    memberships: &mut PredecessorMemberships,
) -> Result<(), Report> {
    memberships.current_site = current_membership_site(value);
    for (profile_path, profile) in entries_mut(value, "accessProfiles", "") {
        let Some(permissions) = profile.get_mut("permissions") else {
            continue;
        };
        for (path, grant) in entries_mut(
            permissions,
            "records",
            &format!("{profile_path}/permissions"),
        ) {
            normalize_predecessor_membership_grant(grant, &path, document, memberships)?;
        }
    }
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (path, record_type) in entries_mut(value, collection, "") {
            #[cfg(feature = "tooling")]
            if record_type.get("membership").is_some_and(|declaration| {
                declaration.get("profiles").is_none() && declaration.get("validity").is_none()
            }) {
                memberships
                    .unprofiled_declarations
                    .push(format!("{path}/membership"));
            }
            for (path, grant) in entries_mut(record_type, "accessProfiles", &path) {
                normalize_predecessor_membership_grant(grant, &path, document, memberships)?;
            }
        }
    }
    if let Some(site) = memberships
        .current_site
        .as_deref()
        .filter(|_| !memberships.historical.is_empty())
    {
        return Err(document.report_with([document.diagnostic_at_value(
            Severity::Error,
            "breg.membership.mixed-spelling",
            site,
            "The sealed source mixes historical and current membership declarations.",
            "Use the original sources sealed by one release.",
        )]));
    }
    Ok(())
}

fn normalize_predecessor_membership_grant(
    grant: &mut Value,
    path: &str,
    document: &Document,
    memberships: &mut PredecessorMemberships,
) -> Result<(), Report> {
    let Some(grant) = grant.as_object_mut() else {
        return Ok(());
    };
    if !grant.contains_key("membershipBoundaries") {
        return Ok(());
    }
    let site = format!("{path}/membershipBoundaries");
    let refuse = |code, site, message| {
        document.report_with([document.diagnostic_at_value(
            Severity::Error,
            code,
            site,
            message,
            "Use the original sources sealed by the previous release.",
        )])
    };
    let boundaries: Vec<ExpandedMembershipBoundarySource> = document.decode_at(&site)?;
    if boundaries.len() > 8 {
        return Err(refuse(
            "breg.access.membership-limit",
            &site,
            "Declare at most eight membership boundaries.",
        ));
    }
    for (index, boundary) in boundaries.iter().enumerate() {
        let entry_site = format!("{site}/{index}");
        if boundaries[..index].contains(boundary) {
            return Err(refuse(
                "breg.access.membership-duplicate",
                &entry_site,
                "Each membership boundary must be unique.",
            ));
        }
        for field in ["membershipKeyField", "principalField", "activeField"] {
            document.decode_at::<LocalId>(&format!("{entry_site}/{field}"))?;
        }
        if boundary.field == crate::membership::CANONICAL_ID {
            return Err(refuse(
                "breg.access.membership-key-type",
                &format!("{entry_site}/field"),
                "A historical membership boundary requires a stored reference field.",
            ));
        }
    }
    if !boundaries.is_empty() {
        let operations: UniqueSet<Operation> = document.decode_at(&format!("{path}/operations"))?;
        if operations.iter().any(|operation| {
            !matches!(
                operation,
                Operation::Get
                    | Operation::Lookup
                    | Operation::List
                    | Operation::Revisions
                    | Operation::Snapshot
            )
        }) || grant
            .get("writableFields")
            .and_then(Value::as_array)
            .is_some_and(|fields| !fields.is_empty())
        {
            return Err(refuse(
                "breg.access.membership-read-only",
                &site,
                "Historical membership boundaries grant reads only.",
            ));
        }
        if grant
            .get("spatialQueries")
            .is_some_and(|queries| !queries.is_null())
        {
            return Err(refuse(
                "breg.access.membership-spatial-unsupported",
                &site,
                "Historical membership boundaries do not grant spatial queries.",
            ));
        }
    }
    let row_site = format!("{path}/rowBoundaries");
    let Some(rows) = grant.get_mut("rowBoundaries") else {
        return Err(refuse(
            "config.missing-key",
            path,
            "The historical grant requires rowBoundaries.",
        ));
    };
    if rows.as_array().is_some_and(|entries| {
        entries
            .iter()
            .any(|entry| entry.get("membership").is_some())
    }) {
        return Err(refuse(
            "breg.membership.mixed-spelling",
            &site,
            "The sealed grant declares both historical and current membership boundaries.",
        ));
    }
    if !boundaries.is_empty() {
        if rows.as_str() == Some("unrestricted") {
            *rows = Value::Array(Vec::new());
        } else if rows.as_array().is_none_or(Vec::is_empty) {
            return Err(refuse("config.invalid-value", &row_site, "Historical rowBoundaries must be unrestricted or a nonempty list of claim boundaries."));
        }
        rows.as_array_mut()
            .expect("historical row boundaries checked")
            .extend(boundaries.iter().map(|boundary| {
                serde_json::json!({
                    "field": boundary.field,
                    "membership": boundary.membership_entity,
                })
            }));
    }
    grant.remove("membershipBoundaries");
    memberships.historical.insert(site, boundaries);
    Ok(())
}

// These changes preserve compiler input meaning for byte-for-byte package
// derivation. The exact captured bytes still carry the previous envelope.
fn normalize_sealed_authoring_version(
    value: &mut Value,
    document: &Document,
    report: Option<Report>,
) -> (Option<Report>, bool) {
    let Some(header) = value.get_mut("apiVersion") else {
        return (report, false);
    };
    let current = match header.as_str() {
        Some(ALPHA_PROJECT_API_VERSION) => crate::compiler::AUTHORING_API_VERSION,
        Some(ALPHA_MODULE_API_VERSION) => MODULE_API_VERSION,
        _ => return (report, false),
    };
    *header = Value::String(current.to_owned());

    let Some(report) = report else {
        return (None, true);
    };
    // The previous envelope had one execution mode. Keep other values
    // and other removed keys for the normal positioned refusal.
    let mut removed = BTreeSet::new();
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (record_path, record) in entries_mut(value, collection, "") {
            for (derived_path, derived) in entries_mut(record, "derived", &record_path) {
                let Some(members) = derived.as_object_mut() else {
                    continue;
                };
                if members.get("execution").and_then(Value::as_str) == Some("live") {
                    members.remove("execution");
                    removed.insert(format!("{derived_path}/execution"));
                }
            }
        }
    }
    let diagnostics = report
        .into_diagnostics()
        .into_iter()
        .filter(|diagnostic| !removed.contains(&diagnostic.path))
        .collect::<Vec<_>>();
    (
        (!diagnostics.is_empty()).then(|| document.report_with(diagnostics)),
        true,
    )
}

fn read_with_value_types<T: DeserializeOwned>(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'_>,
    sealed: bool,
    mut predecessor_memberships: Option<&mut PredecessorMemberships>,
) -> Result<(Decoded<T>, bool), Report> {
    let (
        Decoded {
            mut value,
            document,
        },
        removed_error,
    ) = match read_authored::<Value>(file, bytes, format) {
        Ok(decoded) => (decoded, None),
        Err(report)
            if report
                .diagnostics()
                .iter()
                .all(|diagnostic| diagnostic.code == "config.removed-key") =>
        {
            let without_removed = FormatSpec {
                removed_keys: &[],
                ..*format
            };
            (
                read_authored::<Value>(file, bytes, &without_removed)?,
                Some(report),
            )
        }
        Err(report) => return Err(report),
    };
    let translated_display = match presentation::read_display_sites(
        &mut value,
        &document,
        predecessor_memberships.is_some(),
    ) {
        Ok(translated) => translated,
        Err(report) => {
            let removed = removed_error.into_iter().flat_map(Report::into_diagnostics);
            return Err(document.report_with(removed.chain(report.into_diagnostics())));
        }
    };
    let normalized_statistics = if sealed {
        format.kind == PROJECT_FORMAT.kind && normalize_sealed_statistics(&mut value, &document)?
    } else {
        let mut statistical_errors = Vec::new();
        for (pointer, dataset) in entries_mut(&mut value, "statisticalDatasets", "") {
            let Some(members) = dataset.as_object() else {
                continue;
            };
            for (invalid, member, next) in [
                (
                    members.contains_key("unit"),
                    "unit",
                    "Rename `unit` to `recordType`, keeping the Record type ID.",
                ),
                (
                    members.get("measures").is_some_and(Value::is_array),
                    "measures",
                    "Write a map keyed by each measure ID and remove the inline `id` members.",
                ),
            ] {
                if invalid {
                    statistical_errors.push(document.diagnostic_at_value(
                        Severity::Error,
                        "config.removed-key",
                        &format!("{pointer}/{member}"),
                        "This statistical dataset member uses a retired authoring spelling.",
                        next,
                    ));
                }
            }
        }
        if !statistical_errors.is_empty() {
            let removed = removed_error.into_iter().flat_map(Report::into_diagnostics);
            return Err(document.report_with(removed.chain(statistical_errors)));
        }
        false
    };
    let mut translated = if sealed {
        let action_plans = normalize_sealed_action_plans(&mut value, &document)?;
        let proposal_parties = normalize_sealed_proposal_parties(&mut value, &document)?;
        #[cfg(feature = "tooling")]
        if let Some(memberships) = &mut predecessor_memberships {
            memberships.sealed_conditions = crate::sealed_predicates::sealed_conditions(&value);
        }
        let populations = take_populations(&mut value);
        let predicates = rewrite_sources(&mut value) || !populations.is_empty();
        if let Some(memberships) = &mut predecessor_memberships {
            memberships.legacy_populations = populations;
        }
        action_plans || proposal_parties || predicates
    } else {
        // The key `type` is still valid. The removed-key table can only
        // refuse members, so report the retired tag at its value here.
        let diagnostics: Vec<_> = value
            .get("actions")
            .and_then(Value::as_object)
            .into_iter()
            .flatten()
            .filter(|(_, action)| {
                action.pointer("/plan/type").and_then(Value::as_str) == Some("function")
            })
            .map(|(id, _)| {
                let id = id.replace('~', "~0").replace('/', "~1");
                document.diagnostic_at_value(
                    Severity::Error,
                    "config.removed-key",
                    &format!("/actions/{id}/plan/type"),
                    "The Action plan type `function` was renamed to `scripted`.",
                    "Write `plan.type: scripted` and name the Action Plan under `plan.actionPlan`.",
                )
            })
            .collect();
        if !diagnostics.is_empty() {
            let removed = removed_error.into_iter().flat_map(Report::into_diagnostics);
            return Err(document.report_with(removed.chain(diagnostics)));
        }
        false
    };
    translated |= translated_display;
    let option_errors = field_option_diagnostics(&document, &value);
    if !option_errors.is_empty() {
        let removed = removed_error.into_iter().flat_map(Report::into_diagnostics);
        return Err(document.report_with(removed.chain(option_errors)));
    }
    let has_value_types = value.get("valueTypes").is_some();
    let has_row_boundary_sets = value.get("rowBoundarySets").is_some();
    // Validate declarations at their authored sites before copying them into
    // use sites. A bad named set or type must point to its declaration.
    if value.get("rowBoundarySets").is_some() {
        let _: BTreeMap<LocalId, RowBoundarySetSource> = document.decode_at("/rowBoundarySets")?;
    }
    let resolved_sets = resolve_row_boundary_sets(&mut value).map_err(|(path, message)| {
        Report::new(vec![document.diagnostic_at_value(
            Severity::Error,
            "breg.row-boundary-set.reference-invalid",
            &path,
            message,
            "Declare the set under rowBoundarySets in this file and reference it by its identifier, with no other member.",
        )])
    })?;
    let (removed_error, normalized_authoring_version) = if sealed {
        normalize_sealed_authoring_version(&mut value, &document, removed_error)
    } else {
        (removed_error, false)
    };
    let removed_error = if let Some(memberships) = predecessor_memberships {
        memberships.legacy_display = translated_display;
        normalize_predecessor_memberships(&mut value, &document, memberships)?;
        translated |= !memberships.historical.is_empty();
        let diagnostics: Vec<_> = removed_error
            .into_iter()
            .flat_map(Report::into_diagnostics)
            .filter(|diagnostic| !memberships.historical.contains_key(&diagnostic.path))
            .collect();
        (!diagnostics.is_empty()).then(|| document.report_with(diagnostics))
    } else {
        removed_error
    };
    let mut requirement_errors = Vec::new();
    for collection in ["recordTypes", "extendRecordTypes"] {
        for (pointer, entity) in entries_mut(&mut value, collection, "") {
            let Some(rows) = entity
                .pointer_mut("/accessRequirements/rowBoundaries")
                .and_then(Value::as_array_mut)
            else {
                continue;
            };
            for (index, row) in rows.iter_mut().enumerate() {
                if serde_json::from_value::<MembershipRowBoundarySource>(row.clone()).is_ok() {
                    let base = format!("{pointer}/accessRequirements/rowBoundaries");
                    let site = format!("{base}/{index}");
                    requirement_errors.push(document.diagnostic_at_value(
                        Severity::Error,
                        "breg.access.membership-access-requirement-unsupported",
                        if document.span_of(&site).is_some() {
                            &site
                        } else {
                            &base
                        },
                        "Record type accessRequirements.rowBoundaries accepts claim and fixed-value entries.",
                        "Use a membership entry in rowBoundaries on a grant.",
                    ));
                    // Keep the item index while decoding the rest of the document.
                    // The requirement diagnostic prevents this placeholder from escaping.
                    *row = serde_json::json!({"field":"id","claim":"sub","operator":"equals"});
                }
            }
        }
    }
    if requirement_errors.is_empty() {
        if let Some(report) = removed_error {
            return Err(report);
        }
        if !translated
            && !normalized_statistics
            && !normalized_authoring_version
            && !has_value_types
            && !resolved_sets
            && !has_row_boundary_sets
        {
            return document
                .decode()
                .map(|value| (Decoded { value, document }, false));
        }
    }
    // Every reference is expanded, so the read file holds the boundaries
    // inline and no set: it serializes to source that reads back the same.
    if let Some(root) = value.as_object_mut() {
        root.remove("rowBoundarySets");
    }
    if has_value_types {
        let _: BTreeMap<LocalId, FieldTypeSource> = document.decode_at("/valueTypes")?;
        resolve_local_value_types(&mut value).map_err(|(path, message)| {
            Report::new(vec![document.diagnostic_at_value(
                Severity::Error,
                "breg.value-type.reference-invalid",
                &path,
                message,
                "Name a declared value type and keep its constraints at that declaration.",
            )])
        })?;
    }
    let normalized = serde_json::to_vec(&value).expect("normalized authoring value serializes");
    match read_authored::<T>(file, &normalized, format) {
        Ok(decoded) if requirement_errors.is_empty() => Ok((
            Decoded {
                value: decoded.value,
                document,
            },
            translated,
        )),
        Ok(_) => Err(document.report_with(requirement_errors)),
        Err(report) => {
            let diagnostics = report
                .into_diagnostics()
                .into_iter()
                .map(|diagnostic| {
                    let mut site = diagnostic.path.as_str();
                    while document.span_of(site).is_none() && !site.is_empty() {
                        site = site.rsplit_once('/').map_or("", |(parent, _)| parent);
                    }
                    let place = if diagnostic.code == "config.unknown-key" {
                        registry_platform_yaml::Document::diagnostic_at_key
                    } else {
                        registry_platform_yaml::Document::diagnostic_at_value
                    };
                    let mut placed = place(
                        &document,
                        diagnostic.severity,
                        &diagnostic.code,
                        site,
                        &diagnostic.message,
                        &diagnostic.suggested_action,
                    );
                    placed.path = diagnostic.path;
                    placed.related = diagnostic
                        .related
                        .into_iter()
                        .map(|mut related| {
                            if related.file == file {
                                let mut site = related.path.as_str();
                                while document.span_of(site).is_none() && !site.is_empty() {
                                    site = site.rsplit_once('/').map_or("", |(parent, _)| parent);
                                }
                                let first = document.diagnostic_at_value(
                                    diagnostic.severity,
                                    &diagnostic.code,
                                    site,
                                    &related.message,
                                    "",
                                );
                                if let Some(source) = first.source {
                                    related.line = source.line;
                                    related.column = source.column;
                                }
                            }
                            related
                        })
                        .collect();
                    placed
                })
                .chain(requirement_errors)
                .collect();
            Err(Report::new(diagnostics))
        }
    }
}

/// Type names and option names here come from the closed field grammar.
/// Values, including invalid bound values, are never rendered.
fn field_option_diagnostics(
    document: &registry_platform_yaml::Document,
    value: &Value,
) -> Vec<registry_platform_yaml::Diagnostic> {
    const OPTIONS: [&str; 13] = [
        "minimumLength",
        "maximumLength",
        "precision",
        "scale",
        "minimum",
        "maximum",
        "vocabulary",
        "values",
        "target",
        "onDelete",
        "bbox",
        "maximumBytes",
        "schema",
    ];

    let mut errors = Vec::new();
    let mut check = |field: &Value, path: String| {
        let Some(kind) = field.get("type").and_then(Value::as_str) else {
            return;
        };
        let Some(allowed) = RawFieldKind::from_name(kind).map(RawFieldKind::option_allowances)
        else {
            return;
        };
        for option in OPTIONS {
            if field.get(option).is_some() && !allowed.allows(option) {
                errors.push(document.diagnostic_at_key(
                    Severity::Error,
                    "config.invalid-value",
                    &format!("{path}/{option}"),
                    &format!("option `{option}` is incompatible with field type `{kind}`"),
                    &format!("Remove `{option}` or choose a field type that accepts it."),
                ));
            }
        }
    };
    for (collection, fields) in [
        ("recordTypes", "fields"),
        ("actions", "inputs"),
        ("extendRecordTypes", "fields"),
    ] {
        // Record types, extensions and Actions are keyed by id.
        let items: Vec<(String, &Value)> = match value.get(collection) {
            Some(Value::Object(items)) => items
                .iter()
                .map(|(key, item)| (key.replace('~', "~0").replace('/', "~1"), item))
                .collect(),
            Some(Value::Array(items)) => items
                .iter()
                .enumerate()
                .map(|(index, item)| (index.to_string(), item))
                .collect(),
            _ => Vec::new(),
        };
        for (item_key, item) in items {
            if let Some(items) = item.get(fields).and_then(Value::as_array) {
                for (field_index, field) in items.iter().enumerate() {
                    check(
                        field,
                        format!("/{collection}/{item_key}/{fields}/{field_index}"),
                    );
                }
            }
            if collection == "actions" {
                if let Some(forms) = item
                    .pointer("/execution/proposal/additionalForms")
                    .and_then(Value::as_object)
                {
                    for (id, form) in forms {
                        if let Some(inputs) = form.get("inputs").and_then(Value::as_array) {
                            let id = registry_platform_yaml::escape_pointer_segment(id);
                            for (index, input) in inputs.iter().enumerate() {
                                check(input, format!("/actions/{item_key}/execution/proposal/additionalForms/{id}/inputs/{index}"));
                            }
                        }
                    }
                }
            }
        }
    }
    if let Some(types) = value.get("valueTypes").and_then(Value::as_object) {
        for (name, field) in types {
            check(
                field,
                format!("/valueTypes/{}", name.replace('~', "~0").replace('/', "~1")),
            );
        }
    }
    errors
}

/// Read an authored module through the shared reader, as
/// [`read_project_yaml`] reads a project.
pub fn read_module_yaml(file: &str, bytes: &[u8]) -> Result<Decoded<RegistryModule>, Report> {
    read_module(file, bytes, false, None).map(|(decoded, _)| decoded)
}

fn read_module(
    file: &str,
    bytes: &[u8],
    sealed: bool,
    predecessor_memberships: Option<&mut PredecessorMemberships>,
) -> Result<(Decoded<RegistryModule>, bool), Report> {
    let format = if sealed {
        &SEALED_MODULE_FORMAT
    } else {
        &MODULE_FORMAT
    };
    let (mut decoded, translated) =
        read_with_value_types(file, bytes, format, sealed, predecessor_memberships)?;
    let errors = crate::authoring_integrity::module_diagnostics(&mut decoded);
    if errors.is_empty() {
        Ok((decoded, translated))
    } else {
        Err(decoded.document.report_with(errors))
    }
}

fn read_authored<T: DeserializeOwned>(
    file: &str,
    bytes: &[u8],
    format: &FormatSpec<'_>,
) -> Result<Decoded<T>, Report> {
    let mut hook = AuthoredExpressions;
    Reader::new(file)
        .with_hook(&mut hook)
        .decode::<T>(bytes, &Expect::one(format))
}

pub fn parse_project_yaml(bytes: &[u8]) -> Result<RegistryProject, CompileFailure> {
    read_project_yaml(PROJECT_FILE, bytes)
        .map(|decoded| decoded.value)
        .map_err(|report| compile_failure_from_report("project", &report))
}

pub fn parse_module_yaml(bytes: &[u8]) -> Result<RegistryModule, CompileFailure> {
    read_module_yaml(MODULE_FILE, bytes)
        .map(|decoded| decoded.value)
        .map_err(|report| compile_failure_from_report("module", &report))
}

#[cfg(feature = "runtime")]
pub(crate) fn parse_sealed_project_yaml(
    bytes: &[u8],
) -> Result<(RegistryProject, bool), CompileFailure> {
    read_project(PROJECT_FILE, bytes, true, None)
        .map(|(decoded, translated)| (decoded.value, translated))
        .map_err(|report| compile_failure_from_report("project", &report))
}

#[cfg(feature = "runtime")]
pub(crate) fn parse_sealed_module_yaml(
    bytes: &[u8],
) -> Result<(RegistryModule, bool), CompileFailure> {
    read_module(MODULE_FILE, bytes, true, None)
        .map(|(decoded, translated)| (decoded.value, translated))
        .map_err(|report| compile_failure_from_report("module", &report))
}

#[cfg(feature = "runtime")]
pub(crate) fn parse_predecessor_project_yaml(
    bytes: &[u8],
) -> Result<(RegistryProject, PredecessorMemberships), CompileFailure> {
    let mut memberships = PredecessorMemberships::default();
    read_project(PROJECT_FILE, bytes, true, Some(&mut memberships))
        .map(|(decoded, _)| (decoded.value, memberships))
        .map_err(|report| compile_failure_from_report("project", &report))
}

#[cfg(feature = "runtime")]
pub(crate) fn parse_predecessor_module_yaml(
    bytes: &[u8],
) -> Result<(RegistryModule, PredecessorMemberships), CompileFailure> {
    let mut memberships = PredecessorMemberships::default();
    read_module(MODULE_FILE, bytes, true, Some(&mut memberships))
        .map(|(decoded, _)| (decoded.value, memberships))
        .map_err(|report| compile_failure_from_report("module", &report))
}

fn parse_json_value(bytes: &[u8], root: &str) -> Result<serde_json::Value, CompileFailure> {
    parse_json_strict(bytes).map_err(|error| {
        CompileFailure::from_one(Diagnostic::error(
            "breg.source.json-invalid",
            root,
            &format!(
                "the JSON source is structurally invalid: {}",
                redact_authored_values(&error.to_string())
            ),
        ))
    })
}

/// The shared reader's refusal of an authored file as compiler diagnostics:
/// each error keeps the reader's code, its path in the compiler's
/// `root.member[index]` form, and its message followed by the action that
/// fixes it.
pub fn compile_failure_from_report(root: &str, report: &Report) -> CompileFailure {
    CompileFailure::from_errors(
        report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == Severity::Error)
            .map(|diagnostic| {
                let position = diagnostic
                    .source
                    .as_ref()
                    .and_then(|source| Some((source.line?, source.column?)))
                    .map(|(line, column)| format!(" (line {line}, column {column})"))
                    .unwrap_or_default();
                Diagnostic::error(
                    &diagnostic.code,
                    compiler_path(root, &diagnostic.path),
                    &format!(
                        "{}{position}; next: {}",
                        diagnostic.message.trim_end_matches('.'),
                        diagnostic.suggested_action
                    ),
                )
            })
            .collect(),
    )
}

/// `${...}` substitution belongs to `runtime.yaml`; an authored project or
/// module is reviewed and packaged as written, so an environment expression
/// in a key or a text value of one is refused where it is written.
struct AuthoredExpressions;

impl AuthoredExpressions {
    fn check(text: &str) -> Result<(), Refusal> {
        if contains_environment_expression(text) {
            return Err(Refusal {
                code: "config.substitution-not-allowed".to_owned(),
                message: "a `${...}` expression is written in an authored file; substitution \
                          applies to runtime.yaml only"
                    .to_owned(),
                suggested_action: "Write the value in the authored file directly.".to_owned(),
            });
        }
        Ok(())
    }
}

impl ScalarHook for AuthoredExpressions {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        Self::check(site.text)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        Self::check(site.text).map(|()| None)
    }
}

/// Render an RFC 6901 pointer in the `root.member[index]` form the
/// compiler's other diagnostics use. A numeric segment is a list index.
pub fn compiler_path(root: &str, pointer: &str) -> String {
    let mut path = root.to_owned();
    let Some(rest) = pointer.strip_prefix('/') else {
        return path;
    };
    for segment in rest.split('/') {
        let segment = segment.replace("~1", "/").replace("~0", "~");
        if !segment.is_empty() && segment.bytes().all(|byte| byte.is_ascii_digit()) {
            path.push('[');
            path.push_str(&segment);
            path.push(']');
        } else {
            path.push('.');
            path.push_str(&segment);
        }
    }
    path
}

/// Keep the parts of a deserialization message an adopter needs, the member
/// name, the closed list of alternatives, and the source location, while the
/// authored value stays out of the diagnostic.
///
/// serde reports the offending value inside an `invalid type:` or
/// `invalid value:` clause. Only the shape word that opens such a clause
/// survives, so the message still says a string arrived where a sequence was
/// required without repeating the string.
///
/// A refusal a source type writes for the shared reader carries the reader's
/// markers after its sentence; only the sentence is kept.
pub(crate) fn redact_authored_values(message: &str) -> String {
    const CLAUSES: [&str; 2] = ["invalid type: ", "invalid value: "];
    let message = message.split('\u{1f}').next().unwrap_or(message);
    let mut redacted = String::with_capacity(message.len());
    let mut rest = message;
    loop {
        let Some((start, len)) = CLAUSES
            .iter()
            .filter_map(|clause| rest.find(clause).map(|start| (start, clause.len())))
            .min_by_key(|(start, _)| *start)
        else {
            redacted.push_str(rest);
            return redacted;
        };
        let opened = start + len;
        redacted.push_str(&rest[..opened]);
        let (shape, tail) = split_unexpected_value(&rest[opened..]);
        redacted.push_str(shape);
        rest = tail;
    }
}

/// Split one serde `Unexpected` rendering into its shape word and the text that
/// follows the clause, dropping any quoted or backticked authored value.
fn split_unexpected_value(clause: &str) -> (&str, &str) {
    let bytes = clause.as_bytes();
    let mut index = 0;
    let mut shape_end = None;
    while index < bytes.len() {
        match bytes[index] {
            b'"' => {
                shape_end.get_or_insert(index);
                index = skip_quoted(bytes, index, b'"');
            }
            b'`' => {
                shape_end.get_or_insert(index);
                index = skip_quoted(bytes, index, b'`');
            }
            b',' => break,
            _ => index += 1,
        }
    }
    let shape_end = shape_end.unwrap_or(index);
    (clause[..shape_end].trim_end(), &clause[index..])
}

/// Return the offset just past the delimited run that opens at `open`.
///
/// serde renders a string value with `Debug`, so a delimiter inside the value
/// arrives escaped and must not end the run.
fn skip_quoted(bytes: &[u8], open: usize, delimiter: u8) -> usize {
    let mut index = open + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            byte if byte == delimiter => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

// A member the published schema types as `Url` (CFG-VAL-7) or `Digest`
// (CFG-VAL-6) is checked by the shared type and kept as the text written, so
// the serialized source a digest covers is unchanged.
fn url_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    Url::deserialize(deserializer).map(Url::into_string)
}

fn optional_url_text<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    url_text(deserializer).map(Some)
}

fn optional_digest_text<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Digest::deserialize(deserializer).map(|digest| Some(digest.into_string()))
}

// An integer member the published schema bounds (CFG-QTY-4) is read through
// the shared bounded type and kept as the plain integer, so the serialized
// source a digest covers is unchanged.
pub(crate) fn bounded_u32<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<u32, D::Error> {
    BoundedU32::<MIN, MAX>::deserialize(deserializer).map(BoundedU32::get)
}

pub(crate) fn bounded_u64<'de, D: Deserializer<'de>, const MIN: u64, const MAX: u64>(
    deserializer: D,
) -> Result<u64, D::Error> {
    BoundedU64::<MIN, MAX>::deserialize(deserializer).map(BoundedU64::get)
}

pub(crate) fn bounded_u16<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<u16, D::Error> {
    const { assert!(MAX <= u16::MAX as u32) };
    bounded_u32::<D, MIN, MAX>(deserializer).map(|value| value as u16)
}

/// A local identifier the file defines (CFG-ID-1), refused at its own
/// position unless it is a `LocalId` and kept as text in the model.
pub(crate) fn local_id<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    LocalId::deserialize(deserializer).map(LocalId::into_string)
}

/// A [`local_id`] the file may leave out.
pub(crate) fn optional_local_id<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    Ok(Option::<LocalId>::deserialize(deserializer)?.map(LocalId::into_string))
}

/// A duplicate-free list of local identifiers (CFG-ID-1, CFG-ID-6).
pub(crate) fn unique_local_id_set<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<UniqueSet<String>, D::Error> {
    Ok(UniqueSet::<LocalId>::deserialize(deserializer)?
        .into_iter()
        .map(LocalId::into_string)
        .collect())
}

/// A mapping keyed by local identifiers the file defines (CFG-ID-1): each
/// key is refused at its own position unless it is a `LocalId`, and the model
/// keeps the keys as text.
pub(crate) fn local_id_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    let map = BTreeMap::<registry_platform_yaml::LocalId, V>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .map(|(key, value)| (key.into_string(), value))
        .collect())
}

/// A mapping keyed by identifiers another system issues (CFG-ID-2): each key
/// is refused at its own position unless it is an `ExternalId`, and the model
/// keeps the keys exactly as written.
pub(crate) fn external_id_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    let map = BTreeMap::<registry_platform_yaml::ExternalId, V>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .map(|(key, value)| (key.into_string(), value))
        .collect())
}

/// The schema of a [`local_id_map`] member: an object whose property names
/// are `LocalId` and whose values are `V`.
#[cfg(feature = "schema")]
pub(crate) fn local_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let names = generator.subschema_for::<registry_platform_yaml::LocalId>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": names,
        "additionalProperties": generator.subschema_for::<V>(),
    })
}

#[cfg(feature = "schema")]
struct ReusableValueTypeSchema;

#[cfg(feature = "schema")]
impl schemars::JsonSchema for ReusableValueTypeSchema {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("ReusableValueTypeSource")
    }

    fn schema_id() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed(concat!(module_path!(), "::ReusableValueTypeSchema"))
    }

    /// Derive reusable scalar branches from the one field-type schema, then
    /// remove only the use-site-specific compound variants.
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut value_type = <FieldTypeSource as schemars::JsonSchema>::json_schema(generator);
        let branches = value_type
            .as_object_mut()
            .and_then(|schema| schema.get_mut("oneOf"))
            .and_then(Value::as_array_mut)
            .expect("the field type schema is a tagged union");
        branches.retain(|branch| {
            !matches!(
                branch
                    .pointer("/properties/type/const")
                    .and_then(Value::as_str),
                Some("reference" | "crs84-point" | "crs84-polygon" | "structured")
            )
        });
        value_type
    }
}

/// The schema of an [`external_id_map`] member: an object whose property
/// names are `ExternalId` and whose values are `V`.
#[cfg(feature = "schema")]
pub(crate) fn external_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    let names = generator.subschema_for::<registry_platform_yaml::ExternalId>();
    schemars::json_schema!({
        "type": "object",
        "propertyNames": names,
        "additionalProperties": generator.subschema_for::<V>(),
    })
}

pub(crate) fn bounded_u8<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<u8, D::Error> {
    const { assert!(MAX <= u8::MAX as u32) };
    bounded_u32::<D, MIN, MAX>(deserializer).map(|value| value as u8)
}

#[cfg(feature = "runtime")]
pub(crate) fn bounded_usize<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<usize, D::Error> {
    bounded_u32::<D, MIN, MAX>(deserializer).map(|value| value as usize)
}

pub(crate) fn optional_bounded_u32<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<Option<u32>, D::Error> {
    bounded_u32::<D, MIN, MAX>(deserializer).map(Some)
}

#[cfg(feature = "runtime")]
pub(crate) fn optional_bounded_u64<'de, D: Deserializer<'de>, const MIN: u64, const MAX: u64>(
    deserializer: D,
) -> Result<Option<u64>, D::Error> {
    bounded_u64::<D, MIN, MAX>(deserializer).map(Some)
}

fn optional_bounded_u8<'de, D: Deserializer<'de>, const MIN: u32, const MAX: u32>(
    deserializer: D,
) -> Result<Option<u8>, D::Error> {
    const { assert!(MAX <= u8::MAX as u32) };
    bounded_u32::<D, MIN, MAX>(deserializer).map(|value| Some(value as u8))
}

// An omitted predicate differs from an explicit JSON null equality literal.
pub(crate) fn present_json_value<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<Value>, D::Error> {
    Value::deserialize(deserializer).map(Some)
}

// A member that states a fact by being written reads only `true`: leaving the
// key out is how a file states nothing about the field.
pub(crate) fn only_true<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<bool, D::Error> {
    if bool::deserialize(deserializer)? {
        Ok(true)
    } else {
        Err(Invalid::expected(
            "true",
            "Write true, or remove the key to state nothing about the field.",
        )
        .into_error())
    }
}

#[cfg(feature = "schema")]
fn only_true_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({"type": "boolean", "const": true})
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sealed_formats_skip_only_translated_retired_keys() {
        for (authored, sealed, legacy_ownership) in [
            (&PROJECT_FORMAT, &SEALED_PROJECT_FORMAT, true),
            (&MODULE_FORMAT, &SEALED_MODULE_FORMAT, false),
        ] {
            let expected = authored
                .removed_keys
                .iter()
                .map(|entry| entry.pointer)
                .filter(|pointer| {
                    let action_plan = RETIRED_ACTION_PLAN_KEYS
                        .iter()
                        .any(|entry| entry.pointer == *pointer);
                    let proposal_ownership =
                        legacy_ownership && *pointer == RETIRED_PROPOSAL_OWNERSHIP.pointer;
                    !(action_plan || proposal_ownership)
                })
                .collect::<Vec<_>>();
            let observed = sealed
                .removed_keys
                .iter()
                .map(|entry| entry.pointer)
                .collect::<Vec<_>>();
            assert_eq!(observed, expected);
            assert_eq!(
                authored.removed_keys.len() - observed.len(),
                2 + usize::from(legacy_ownership)
            );
        }
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn sealed_statistics_preserve_historical_measure_order_and_identity() {
        use crate::compiler::{compile_project, CompileProfile};

        let mut base = registry_platform_yaml::Reader::new("registry.yaml")
            .scan(include_bytes!(
                "../../../products/breg/fixtures/authoring-display/registry.yaml"
            ))
            .unwrap()
            .unwrap()
            .to_json_value();
        base["recordTypes"]["entry"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id": "amount", "type": "int64", "classification": "internal"}));
        let permissions = &mut base["accessProfiles"]["directory-editor"]["permissions"];
        permissions["records"][0]["readableFields"]
            .as_array_mut()
            .unwrap()
            .push(json!("amount"));
        permissions["datasets"][0]["operations"] = json!(["read-live"]);

        let historical = |measures: Value| {
            let mut source = base.clone();
            let dataset = source["statisticalDatasets"]["entry-counts"]
                .as_object_mut()
                .unwrap();
            let unit = dataset.remove("recordType").unwrap();
            dataset.insert("unit".to_owned(), unit);
            dataset.insert("measures".to_owned(), measures);
            serde_norway::to_string(&source).unwrap()
        };
        let count = json!({"id": "z-count", "type": "count"});
        let mean = json!({"id": "a-mean", "type": "mean", "field": "amount", "scale": 2});
        let old_order = historical(json!([count, mean]));
        let alpha_order = old_order.replacen(
            crate::compiler::AUTHORING_API_VERSION,
            ALPHA_PROJECT_API_VERSION,
            1,
        );
        let old_sorted = historical(json!([mean, count]));
        base["statisticalDatasets"]["entry-counts"]["measures"] = json!({
            "z-count": {"type": "count"},
            "a-mean": {"type": "mean", "field": "amount", "scale": 2}
        });
        let current = serde_norway::to_string(&base).unwrap();

        assert!(parse_project_yaml(old_order.as_bytes()).is_err());
        let compile = |bytes: &str| {
            let (project, translated) = parse_sealed_project_yaml(bytes.as_bytes()).unwrap();
            assert!(
                !translated,
                "the historical source can verify a sealed artifact"
            );
            let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
            registry.statistical_datasets()["entry-counts"].clone()
        };
        let old = compile(&old_order);
        assert_ne!(alpha_order, old_order);
        let alpha = compile(&alpha_order);
        assert_eq!(alpha.measures, old.measures);
        assert_eq!(alpha.definition_digest, old.definition_digest);
        let sorted = compile(&old_sorted);
        let current = compile(&current);
        assert_eq!(
            old.measures
                .iter()
                .map(crate::statistics::Measure::id)
                .collect::<Vec<_>>(),
            ["z-count", "a-mean"]
        );
        assert_eq!(sorted.measures, current.measures);
        assert_eq!(sorted.definition_digest, current.definition_digest);
        assert_ne!(old.definition_digest, current.definition_digest);
    }

    #[cfg(feature = "runtime")]
    #[test]
    fn only_a_sealed_project_translates_historical_proposal_ownership() {
        let current = include_str!("../../../products/breg/examples/minimal/registry.yaml");
        let old = current.replace("party: owner", "ownership: caller");
        let parsed = parse_project_yaml(current.as_bytes()).unwrap();
        assert_eq!(
            parse_sealed_project_yaml(old.as_bytes()).unwrap(),
            (parsed, true)
        );
        assert_eq!(
            parse_project_yaml(old.as_bytes())
                .unwrap_err()
                .diagnostics()[0]
                .code,
            "config.removed-key"
        );
        for invalid in [
            "party: subject\n          ownership: caller",
            "ownership: owner",
        ] {
            let ambiguous = current.replace("party: owner", invalid);
            assert!(parse_sealed_project_yaml(ambiguous.as_bytes()).is_err());
        }
    }

    #[test]
    fn a_field_type_writes_each_bound_under_its_one_name() {
        let string = FieldTypeSource::String {
            min_length: 1,
            max_length: 64,
        };
        assert_eq!(
            json!(string),
            json!({"type": "string", "minimumLength": 1, "maximumLength": 64})
        );

        // The schema of a structured field is a JSON Schema: a member of it is
        // never a bound of the field type, whatever it is called.
        let schema = json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {"fieldType": {"type": "string", "maximumLength": 8, "maxLength": 16}}
        });
        let structured = FieldTypeSource::Structured {
            max_bytes: 512,
            schema: schema.clone(),
        };
        assert_eq!(
            json!(structured),
            json!({"type": "structured", "maximumBytes": 512, "schema": schema})
        );
    }

    #[test]
    fn crs84_polygon_authoring_requires_bounded_maximum_positions() {
        let polygon: FieldTypeSource = serde_json::from_value(json!({
            "type": "crs84-polygon",
            "precision": 6,
            "maximumPositions": 32,
            "bbox": {"west": "100.000000", "south": "10.000000", "east": "110.000000", "north": "20.000000"}
        }))
        .expect("bounded polygon type parses");
        assert_eq!(
            polygon,
            FieldTypeSource::Crs84Polygon {
                precision: 6,
                bbox: Some(Crs84BboxSource {
                    west: "100.000000".to_owned(),
                    south: "10.000000".to_owned(),
                    east: "110.000000".to_owned(),
                    north: "20.000000".to_owned(),
                }),
                max_positions: 32,
            }
        );
        for invalid in [
            json!({"type": "crs84-polygon", "precision": 6}),
            json!({"type": "crs84-polygon", "precision": 6, "maximumPositions": 3}),
            json!({"type": "crs84-polygon", "precision": 6, "maximumPositions": 10001}),
        ] {
            assert!(
                serde_json::from_value::<FieldTypeSource>(invalid).is_err(),
                "an absent or out-of-range maximumPositions must be refused"
            );
        }
    }

    #[test]
    fn crs84_polygon_validator_accepts_both_kinds_without_rewriting_json() {
        let polygon = json!({
            "type": "Polygon",
            "coordinates": [[
                [100.000000, 10.000000],
                [101.000000, 10.000000],
                [101.000000, 11.000000],
                [100.000000, 10.000000]
            ]]
        });
        let multi = json!({
            "type": "MultiPolygon",
            "coordinates": [
                [[
                    [-1.000000, 50.000000],
                    [0.000000, 50.000000],
                    [0.000000, 51.000000],
                    [-1.000000, 50.000000]
                ]],
                [[
                    [1.000000, 50.000000],
                    [2.000000, 50.000000],
                    [2.000000, 51.000000],
                    [1.000000, 50.000000]
                ]]
            ]
        });
        let original = polygon.clone();
        assert!(valid_crs84_polygon(&polygon, 6, None, 4));
        assert_eq!(polygon, original, "validation preserves authored JSON");
        assert!(valid_crs84_polygon(&multi, 6, None, 8));
    }

    #[test]
    fn crs84_point_validates_near_zero_coordinates() {
        let point = json!({"type":"Point","coordinates":[0.000000001,-0.000000001]});
        assert!(!valid_crs84_point(&point, 8, None));
        let outside = json!({"type":"Point","coordinates":[0.000000001,91]});
        assert!(!valid_crs84_point(&outside, 9, None));
        assert!(valid_crs84_point(&point, 9, None));
    }

    #[test]
    fn crs84_polygon_validator_accepts_nine_place_near_zero_wire_coordinates() {
        let polygon: Value = serde_json::from_str(
            r#"{"type":"Polygon","coordinates":[[[0.000000001,0.000000001],[0.000000002,0.000000001],[0.000000001,0.000000002],[0.000000001,0.000000001]]]}"#,
        )
        .expect("wire polygon parses");
        assert!(valid_crs84_polygon(&polygon, 9, None, 4));
        assert!(!valid_crs84_polygon(&polygon, 8, None, 4));
        let mut outside = polygon;
        outside["coordinates"][0][1][1] = json!(91);
        assert!(!valid_crs84_polygon(&outside, 9, None, 4));
    }

    #[test]
    fn crs84_polygon_validator_refuses_structural_and_coordinate_violations() {
        let invalid = [
            json!({"type":"Point","coordinates":[100.000000, 10.000000]}),
            json!({"type":"Polygon","coordinates":[]}),
            json!({"type":"Polygon","coordinates":[[]]}),
            json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[100.000000,10.000000]]]}),
            json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[101.000000,11.000000],[100.000001,10.000000]]]}),
            json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[101.000000,11.000000],[100.000000,10.000000,0]]]}),
            json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[101.000000,11.000000],[100.000000,10.000000]]],"bbox":[100,10,101,11]}),
            json!({"type":"Polygon","coordinates":[[[179.000000,10.000000],[-179.000000,10.000000],[-179.000000,11.000000],[179.000000,10.000000]]]}),
        ];
        for value in invalid {
            assert!(!valid_crs84_polygon(&value, 6, None, 10));
        }
        let too_many = json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[101.000000,11.000000],[100.000000,10.000000]]]});
        assert!(!valid_crs84_polygon(&too_many, 6, None, 3));
        let out_of_bbox = json!({"type":"Polygon","coordinates":[[[100.000000,10.000000],[101.000000,10.000000],[101.000000,11.000000],[100.000000,10.000000]]]});
        let bbox = Crs84BboxSource {
            west: "100.000000".to_owned(),
            south: "10.000000".to_owned(),
            east: "100.500000".to_owned(),
            north: "11.000000".to_owned(),
        };
        assert!(!valid_crs84_polygon(&out_of_bbox, 6, Some(&bbox), 10));
    }
}
