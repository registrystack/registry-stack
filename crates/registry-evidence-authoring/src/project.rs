//! One normalized Evidence project. This module only transforms supplied values.
use std::collections::{BTreeMap, BTreeSet};

use registry_platform_yaml::{
    duplicate_display_text_diagnostics, local_id_collision_diagnostics, lookalike_local_id_pairs,
    ApiVersion, AuthoredDisplayText, AuthoredId, BoundedU32, BoundedU64, Decoded, Diagnostic,
    DisplayText, Document, EnvelopeRule, Expect, ExternalId, FormatSpec, LocalId, LocalizedText,
    LocalizedTextError, ProjectIdentity, Reader, Refusal, RemovedKey, Report, ScalarHook,
    ScalarSite, Severity, UniqueList, Url,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::{
    finding::{FieldPath, Finding},
    formats::{finding_action, finding_code, finding_diagnostic, AuthoredExpressions},
};

/// The longest validity window an assertion definition may declare: ten years.
pub const MAX_VALIDITY_SECONDS: u64 = 315_360_000;
/// The longest validity window a definition may declare without
/// `credentialStatus`: one year. A credential valid for longer must be
/// revocable.
pub const LONG_VALIDITY_THRESHOLD_SECONDS: u64 = 31_536_000;
pub const MAX_OUTPUTS_PER_ASSERTION: usize = 16;

pub const PROJECT_FILE: &str = "evidence.yaml";
pub const PROJECT_API_VERSION: &str = "id.registrystack.org/formats/evidence/project/v1alpha1";
pub const PROJECT_KIND: &str = "EvidenceProject";
pub const PROJECT_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/evidence/project/project.v1alpha1.schema.json";
pub const PROJECT: FormatSpec<'static> = FormatSpec {
    kind: PROJECT_KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(PROJECT_API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/label",
            replacement: "Move label to project.label.",
        },
        RemovedKey {
            pointer: "/description",
            replacement: "Move description to project.description.",
        },
        RemovedKey {
            pointer: "/functions",
            replacement: "Rename functions to derivations.",
        },
        RemovedKey {
            pointer: "/assertionDefinitions/*/derive/function",
            replacement: "Rename derive.function to derive.derivation.",
        },
    ],
};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct EvidenceProject {
    /// The shared identity: `project.id` names this project and
    /// `project.version` is a human release label. The compiled bundle carries
    /// only the id. The optional `project.label` and `project.description` are
    /// presentation for authors and reviewers: stable references use the
    /// identifier, and neither enters a behavior revision.
    pub project: ProjectIdentity,
    #[serde(rename = "lookups")]
    pub selector_profiles: BTreeMap<LocalId, SelectorProfile>,
    #[serde(rename = "derivations")]
    pub functions: BTreeMap<LocalId, Function>,
    pub sources: BTreeMap<LocalId, Source>,
    pub assertion_definitions: BTreeMap<LocalId, AssertionDefinition>,
    /// Maximum assertions released together in one holder-bound batch; omission means one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_holder_bound_batch_size: Option<BoundedU64<1, 16>>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SelectorProfile {
    /// Optional presentation label. Stable references use the identifier.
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
    /// Human explanation for authors and reviewers; excluded from behavior revisions.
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
    pub maximum_aggregate_bytes: BoundedU64<1, 8192>,
    pub fields: BTreeMap<LocalId, crate::selector::Field>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "Derivation"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Function {
    /// Optional presentation label. Stable references use the identifier.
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
    /// Human explanation for authors and reviewers; excluded from behavior revisions.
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
    pub interface: FunctionInterface,
    pub source: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DerivationInterface"))]
pub enum FunctionInterface {
    #[serde(rename = "assertion-derive/v1")]
    AssertionDerive,
}
impl FunctionInterface {
    pub const fn entry_point(self) -> (&'static str, &'static [usize]) {
        match self {
            Self::AssertionDerive => ("derive", &[3]),
        }
    }
    pub const fn capabilities(self) -> &'static [&'static str] {
        match self {
            Self::AssertionDerive => &["declared-outputs"],
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DeriveSelectorInput {
    pub role: LocalId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 8)))]
    pub alternatives: Vec<SelectorAlternative>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SelectorAlternative {
    pub profile: LocalId,
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
    pub fields: UniqueList<LocalId>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DerivationCall"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionCall {
    #[serde(rename = "derivation")]
    pub function: LocalId,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-passthrough" = "Literal reviewed Derivation parameter bindings, checked at the named Derivation call site.")))]
    pub parameters: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub selector_inputs: Vec<DeriveSelectorInput>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct AssertionDefinition {
    /// Optional presentation label as plain text or translations by language tag.
    /// Stable references use the identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<LocalizedText>,
    /// Optional wallet presentation for this definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display: Option<DefinitionDisplay>,
    /// Human explanation for authors and reviewers; excluded from behavior revisions.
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
    #[serde(deserialize_with = "registry_platform_yaml::display_text")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "registry_platform_yaml::DisplayText")
    )]
    pub question: String,
    pub semantics: Semantics,
    pub purpose: String,
    pub grant_ceiling: GrantCeiling,
    pub subjects: Vec<Subject>,
    pub acquisition: Acquisition,
    pub derive: FunctionCall,
    #[cfg_attr(
        feature = "schema",
        schemars(extend(
            "minProperties" = 1,
            "maxProperties" = MAX_OUTPUTS_PER_ASSERTION
        ))
    )]
    pub outputs: BTreeMap<LocalId, Output>,
    pub validity_seconds: BoundedU64<1, MAX_VALIDITY_SECONDS>,
    pub subject_binding: BindingMode,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub representations: UniqueList<Representation>,
    #[serde(default = "utc")]
    pub observation_timezone: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixtures: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disclosure_guard: Option<Value>,
    #[serde(default = "collapse_unresolved")]
    pub existence_disclosure: String,
    /// Experimental (`v1alpha1`). Declares that this definition may answer the
    /// unauthenticated public certificate check once a target authority
    /// activates it. Declaring it grants nothing by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_check: Option<PublicCheck>,
    /// Declares that every SD-JWT VC issued for this definition carries a
    /// status list reference, so its issuer can suspend or revoke it. Written
    /// `{}`. `representations` may then list only `sd-jwt-vc` and
    /// `sd-jwt-vc-batch`: the definition offers no other representation, so
    /// every answer it issues can be withdrawn.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<CredentialStatus>,
}

/// An assertion definition's `credentialStatus` declaration, written `{}`
/// when only operators change status.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialStatus {
    /// How signed record changes from one publisher move the status of this
    /// definition's credentials. Absent, only operators change status.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_changes: Option<SourceChanges>,
}

/// The source-change mapping of one definition. A record change names the
/// subject through `fields`, and its `statusField` value maps through
/// `statusValues`; a value the mapping does not name changes nothing. A
/// tombstoned record suspends and never revokes, and no source change
/// reinstates a credential.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceChanges {
    /// The absolute URI the publisher's hooks carry as their source. The
    /// runtime file's `credentialStatus.hookSources` lists its keys.
    pub publisher: ExternalId,
    /// Raised on every change to this mapping.
    pub mapping_version: BoundedU32<1, 2_147_483_647>,
    /// The source record type, as the publisher's hooks carry it.
    pub record_type: ExternalId,
    /// Every selector field of the definition's lookup, each named by the
    /// source field that carries it.
    pub fields: BTreeMap<LocalId, ExternalId>,
    /// The source field that carries the record's status.
    pub status_field: ExternalId,
    /// What each named source status value means: valid, suspended or
    /// revoked. Each source value is 1 to 256 bytes of UTF-8 with no control
    /// characters.
    #[cfg_attr(
        feature = "schema",
        schemars(extend("minProperties" = 1, "maxProperties" = 64))
    )]
    pub status_values: BTreeMap<ExternalId, SourceStatus>,
    /// The reconciliation guard, in percent of live entries. Defaults to 5.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_change_percent: Option<BoundedU32<1, 100>>,
}

/// The credential status a source status value maps to.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum SourceStatus {
    Valid,
    Suspended,
    Revoked,
}

/// Whether a definition valid for `validity_seconds` and declaring no
/// `credentialStatus` earns the long-validity warning under `threshold`: a
/// credential valid that long cannot be withdrawn before it expires. The
/// author keeps the choice, so checks warn and never refuse. Checks apply it
/// with [`LONG_VALIDITY_THRESHOLD_SECONDS`].
#[must_use]
pub fn long_validity_without_status(validity_seconds: u64, threshold: u64) -> bool {
    validity_seconds > threshold
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("dependentRequired" = {
    "backgroundColor": ["textColor"], "textColor": ["backgroundColor"]
})))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DefinitionDisplay {
    /// List each preferred output once. Remaining outputs follow in name order.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(extend("uniqueItems" = true, "maxItems" = MAX_OUTPUTS_PER_ASSERTION)))]
    pub order: Option<Vec<LocalId>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logo: Option<DisplayLogo>,
    /// Card background, paired with textColor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = "^#[0-9A-Fa-f]{6}$")))]
    pub background_color: Option<String>,
    /// Card text, paired with backgroundColor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(regex(pattern = "^#[0-9A-Fa-f]{6}$")))]
    pub text_color: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DisplayLogo {
    /// Public HTTPS URL without a user name or password. A query is allowed.
    #[cfg_attr(feature = "schema", schemars(with = "Url", extend("pattern" = "^[Hh][Tt][Tt][Pp][Ss]://")))]
    pub uri: String,
    /// Plain text or translations in languages used by the accompanying label.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt_text: Option<LocalizedText>,
}

/// The public certificate check's view of one assertion definition: where the
/// stored check code is read from, and which two outputs form the answer. Other
/// outputs of the definition stay on the relying-service path.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublicCheck {
    /// Name of a string fact of the acquiring Source holding the stored check
    /// code. The code is compared and then removed; no Output can carry it.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub check_code_fact: String,
    /// Output id of a controlled category whose values lie within `valid`,
    /// `suspended`, `revoked` and `expired`.
    pub status_output: LocalId,
    /// Output id of a reviewed structured value whose `fields` object is the
    /// printed content of the answer.
    pub fields_output: LocalId,
}

/// The only statuses a public check answer may carry.
pub const PUBLIC_CHECK_STATUSES: [&str; 4] = ["valid", "suspended", "revoked", "expired"];
fn utc() -> String {
    "UTC".to_owned()
}
fn collapse_unresolved() -> String {
    "collapse-unresolved".to_owned()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Semantics {
    pub requirement: String,
    pub kind: String,
    pub evidence_type: String,
    pub reference_frameworks: UniqueList<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AuthorityKind {
    Statutory,
    Organizational,
    Consent,
    Delegated,
    ExplicitRequest,
}
impl AuthorityKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Statutory => "statutory",
            Self::Organizational => "organizational",
            Self::Consent => "consent",
            Self::Delegated => "delegated",
            Self::ExplicitRequest => "explicit-request",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ActorKind {
    Human,
    Agent,
    Service,
}
impl ActorKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Human => "human",
            Self::Agent => "agent",
            Self::Service => "service",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ValueOrigin {
    Request,
    AuthenticatedContext,
    AuthenticatedGrant,
}
impl ValueOrigin {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Request => "request",
            Self::AuthenticatedContext => "authenticated-context",
            Self::AuthenticatedGrant => "authenticated-grant",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct GrantCeiling {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub authorities: UniqueList<AuthorityKind>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub actor_kinds: UniqueList<ActorKind>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub value_origins: UniqueList<ValueOrigin>,
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub audiences: UniqueList<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub role: LocalId,
    pub selectors: UniqueList<LocalId>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Representation {
    SignedJws,
    SdJwtVc,
    UnsignedJson,
    SdJwtVcBatch,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum BindingMode {
    AudienceScoped,
    HolderBound,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Acquisition {
    /// One reviewed route owns the complete bounded provider interaction for
    /// the selector profiles that `holderPresented` does not claim. Optional
    /// only when `holderPresented` lists every profile the subject roles allow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<LocalId>,
    /// A wallet presentation Source for the selector profiles it lists. A
    /// request on one of those profiles acquires only through this Source.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub holder_presented: Option<HolderPresented>,
}

/// The holder-presented acquisition beside a definition's source.
///
/// When `comparedClaim` is present, the protocol verifier compares the named
/// credential claim against the selector value at the host boundary. Omitting
/// it means the definition uses `possession` subject linking and no comparison
/// runs.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HolderPresented {
    pub source: LocalId,
    #[serde(rename = "lookups")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
    pub selector_profiles: UniqueList<LocalId>,
    /// The credential claim compared against the selector value during
    /// attribute-match subject linking. Must name one of the wallet
    /// presentation protocol's `disclosedClaims` and must not name a
    /// reserved claim. Accepted as an external identifier (1 to 128 bytes,
    /// no control characters). Omit for `possession` subject linking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub compared_claim: Option<String>,
    /// The selector field whose resolved value is the expected comparison
    /// operand, read from the authorized subject. Required when
    /// `comparedClaim` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compared_selector: Option<ComparedSelectorRef>,
    /// The name normalisation profile applied to both comparison operands
    /// before constant-time comparison (e.g. `name-match-v1`). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 64)))]
    pub normalisation_profile: Option<String>,
}

/// A selector field reference for the compared value.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ComparedSelectorRef {
    pub role: LocalId,
    pub profile: LocalId,
    pub field: LocalId,
}

impl Acquisition {
    pub fn derivation_source_ids(&self) -> Vec<&LocalId> {
        self.source_ids()
    }

    pub fn source_ids(&self) -> Vec<&LocalId> {
        self.source
            .iter()
            .chain(self.holder_presented.iter().map(|block| &block.source))
            .collect()
    }

    /// Whether `id` is acquired through for a request on `profile`.
    pub fn serves(&self, id: &LocalId, profile: &LocalId) -> bool {
        let claimed = self
            .holder_presented
            .as_ref()
            .is_some_and(|block| block.selector_profiles.iter().any(|p| p == profile));
        match &self.holder_presented {
            Some(block) if block.source == *id => claimed,
            _ => self.source.as_ref() == Some(id) && !claimed,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutputProjection {
    #[cfg_attr(
        feature = "schema",
        schemars(
            length(min = 1, max = 64),
            regex(pattern = "^[A-Za-z][A-Za-z0-9_]{0,63}$")
        )
    )]
    pub claim: String,
    pub disclosure: ProjectionDisclosure,
}
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum ProjectionDisclosure {
    TopLevel,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Output {
    /// Optional presentation label as plain text or translations by language tag.
    /// Stable references use the identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<LocalizedText>,
    /// Human explanation for authors and reviewers; excluded from behavior revisions.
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
    pub concept: String,
    #[serde(rename = "type")]
    #[cfg_attr(feature = "schema", schemars(extend("enum" = ["boolean","controlled-code","controlled-category","bounded-identifier","bounded-integer","bounded-decimal","date-bucket","time-bucket","audience-scoped-entity-reference","controlled-code-list","entity-reference-list","reviewed-structured-value"])))]
    pub value_type: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum: Option<crate::output::Bound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum: Option<crate::output::Bound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prefix: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_bytes: Option<BoundedU64<1, 1024>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_bytes: Option<BoundedU64<1, 8192>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minimum_items: Option<BoundedU64<1, 64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<BoundedU64<1, 64>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_serialized_bytes: Option<BoundedU64<1, 65536>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sd_jwt_vc: Option<OutputProjection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codelist: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codelist_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub category_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bucket_scheme: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scheme_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_scale: Option<BoundedU64<0, 9>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unique: Option<bool>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Source {
    /// Optional presentation label. Stable references use the identifier.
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
    /// Human explanation for authors and reviewers; excluded from behavior revisions.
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
    pub pack: PackReference,
    pub route: LocalId,
    pub connection: LocalId,
    #[serde(
        default,
        deserialize_with = "external_id_map",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "external_id_map_schema::<SourceInput>")
    )]
    pub inputs: BTreeMap<String, SourceInput>,
    pub acquisition_posture: AcquisitionPosture,
    /// Optional project-owned projection of matched native facts. Acquisition
    /// and lookup classification remain in the reusable pack.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projection: Option<SourceProjection>,
}

/// A reviewed source-facts projection and its versioned output JSON Schema.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceProjection {
    pub source: String,
    pub entrypoint: String,
    pub schema: String,
    /// The exact reviewed AdapterMapping that generated this projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mapping: Option<ProjectionMapping>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProjectionMapping {
    pub file: String,
    pub digest: registry_platform_yaml::Digest,
}

impl SourceProjection {
    /// Only the paths named by the project can supply bytes to the compiler.
    pub fn assets(&self) -> impl Iterator<Item = (&str, &'static str, u64)> {
        [
            (
                self.source.as_str(),
                "rhai",
                crate::layout::MAX_DERIVATION_BYTES,
            ),
            (self.schema.as_str(), "json", 256 * 1024),
        ]
        .into_iter()
        .chain(self.mapping.iter().map(|pin| {
            (
                pin.file.as_str(),
                "mapping.yaml",
                crate::layout::MAX_DERIVATION_BYTES,
            )
        }))
    }
}

fn external_id_map<'de, D, V>(deserializer: D) -> Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    let map = BTreeMap::<ExternalId, V>::deserialize(deserializer)?;
    Ok(map
        .into_iter()
        .map(|(key, value)| (key.into_string(), value))
        .collect())
}

#[cfg(feature = "schema")]
fn external_id_map_schema<V: schemars::JsonSchema>(
    generator: &mut schemars::SchemaGenerator,
) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": generator.subschema_for::<ExternalId>(),
        "additionalProperties": generator.subschema_for::<V>(),
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PackReference {
    pub id: LocalId,
    pub version: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceInput {
    pub selector: SourceInputSelector,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash, Ord, PartialOrd)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum AcquisitionPosture {
    SourceDerived,
    FieldProjected,
    RecordTransformed,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SourceInputSelector {
    pub role: LocalId,
    pub profile: LocalId,
    pub field: LocalId,
}

const RETIRED_ACQUISITION_CODE: &str = "evidence.project.source-acquisition-retired";
const RETIRED_ACQUISITION_ACTION: &str = "Move preparation and extraction into a reviewed Adapter pack, retain assertion-derive/v1 Derivations, and replace the Source with pack, route, connection and inputs. Import current exports with evidencectl source import --export EXPORT PROJECT. It does not convert retired projects. See https://docs.registrystack.org/products/registry-evidence/authoring-form/#migrate-a-retired-source-project.";
const RETIRED_ACQUISITION_AGAIN: &str = "Migrate this site with the rest of the project, as the first evidence.project.source-acquisition-retired diagnostic describes.";

/// Project-specific scalar refusals reuse the shared authored-file rules and
/// retain the reader's exact source location. A retired acquisition interface
/// never suggests rewriting acquisition as assertion derivation. The migration
/// paragraph goes on the first retired site only; later sites point back to it.
struct ProjectScalars {
    authored: AuthoredExpressions,
    retired_reported: bool,
}

impl ScalarHook for ProjectScalars {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        self.authored.key(site)
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        self.authored.value(site)?;
        let message = if matches!(site.keys, ["functions" | "derivations", _, "interface"])
            && matches!(site.text, "source-prepare/v1" | "source-extract/v1")
        {
            Some("The source-prepare/v1 and source-extract/v1 interfaces are retired; reviewed Adapter pack routes own source acquisition.")
        } else if matches!(site.keys, ["sources", _, "type"])
            && matches!(site.text, "http-json" | "sqlite-extract")
        {
            Some("The tagged Source transport form is retired; Sources bind a reviewed Adapter pack route.")
        } else if matches!(
            site.keys,
            ["assertionDefinitions", _, "acquisition", "type"]
        ) {
            Some("The acquisition program form is retired; a definition names its Source with `acquisition: {source: <source-id>}`.")
        } else {
            None
        };
        match message {
            Some(message) => {
                let action = if self.retired_reported {
                    RETIRED_ACQUISITION_AGAIN
                } else {
                    RETIRED_ACQUISITION_ACTION
                };
                self.retired_reported = true;
                Err(Refusal {
                    code: RETIRED_ACQUISITION_CODE.to_owned(),
                    message: message.to_owned(),
                    suggested_action: action.to_owned(),
                })
            }
            None => Ok(None),
        }
    }
}

const DISPLAY_COLOR_MESSAGE: &str = "write backgroundColor and textColor together, each in quotes as # followed by six hexadecimal digits";

/// Typed reader shared by CLI and unsaved editor buffers.
pub fn read_project(file: &str, bytes: &[u8]) -> Result<Decoded<EvidenceProject>, Report> {
    let mut hook = ProjectScalars {
        authored: AuthoredExpressions,
        retired_reported: false,
    };
    let mut decoded = Reader::new(file)
        .with_hook(&mut hook)
        .decode::<EvidenceProject>(bytes, &Expect::one(&PROJECT))
        .map_err(|mut report| {
            // An unquoted YAML colour starts a comment, leaving a null member.
            for diagnostic in report.diagnostics_mut() {
                if diagnostic.code == "config.null-value"
                    && matches!(
                        diagnostic
                            .path
                            .strip_prefix("/assertionDefinitions/")
                            .and_then(|path| path.split_once('/')),
                        Some((_, "display/backgroundColor" | "display/textColor"))
                    )
                {
                    diagnostic.code = finding_code("project", "display-color");
                    diagnostic.message = DISPLAY_COLOR_MESSAGE.to_owned();
                    diagnostic.suggested_action = finding_action("display-color").to_owned();
                }
            }
            report
        })?;
    let integrity = project_integrity_diagnostics(&mut decoded);
    let mut findings = validate_project_without_id_collisions(&decoded.value);
    findings.extend(check_project_display(
        &decoded.value,
        Some(&mut decoded.document),
    ));
    let document = &decoded.document;
    let diagnostics = findings
        .iter()
        .map(|finding| authored_diagnostic(document, "project", finding));
    let report = document.report_with(diagnostics.chain(integrity));
    if report.has_errors() {
        return Err(report);
    }
    Ok(decoded)
}

pub(crate) fn authored_diagnostic(
    document: &Document,
    area: &str,
    finding: &Finding,
) -> Diagnostic {
    match finding.code {
        "display-label" | "display-locale" => document.diagnostic_at_key(
            Severity::Error,
            &finding_code(area, finding.code),
            &finding.field.to_json_pointer(),
            &finding.message,
            finding_action(finding.code),
        ),
        _ => finding_diagnostic(document, area, finding),
    }
}

type ProjectIdNamespace<'a> = (&'static str, bool, Vec<(&'a str, FieldPath)>);

fn project_id_namespaces(project: &EvidenceProject) -> Vec<ProjectIdNamespace<'_>> {
    fn map_ids<'a, T>(
        key: &'static str,
        values: &'a BTreeMap<LocalId, T>,
    ) -> Vec<(&'a str, FieldPath)> {
        values
            .keys()
            .map(|id| {
                (
                    id.as_str(),
                    FieldPath::root().key(key).map_key(id.to_string()),
                )
            })
            .collect()
    }

    let mut namespaces = vec![
        (
            "selector-profile-id-collision",
            true,
            map_ids("lookups", &project.selector_profiles),
        ),
        (
            "source-id-collision",
            true,
            map_ids("sources", &project.sources),
        ),
        (
            "assertion-definition-id-collision",
            true,
            map_ids("assertionDefinitions", &project.assertion_definitions),
        ),
        (
            "derivation-id-collision",
            true,
            map_ids("derivations", &project.functions),
        ),
    ];
    for (profile_id, profile) in &project.selector_profiles {
        let base = FieldPath::root()
            .key("lookups")
            .map_key(profile_id.to_string())
            .key("fields");
        namespaces.push((
            "selector-field-id-collision",
            true,
            profile
                .fields
                .keys()
                .map(|id| (id.as_str(), base.clone().map_key(id.to_string())))
                .collect(),
        ));
    }
    for (source_id, source) in &project.sources {
        let base = FieldPath::root()
            .key("sources")
            .map_key(source_id.to_string());
        namespaces.push((
            "source-input-id-collision",
            true,
            source
                .inputs
                .keys()
                .map(|id| {
                    (
                        id.as_str(),
                        base.clone().key("inputs").map_key(id.to_string()),
                    )
                })
                .collect(),
        ));
    }
    for (assertion_id, assertion) in &project.assertion_definitions {
        let base = FieldPath::root()
            .key("assertionDefinitions")
            .map_key(assertion_id.to_string());
        namespaces.push((
            "output-id-collision",
            true,
            assertion
                .outputs
                .keys()
                .map(|id| {
                    (
                        id.as_str(),
                        base.clone().key("outputs").map_key(id.to_string()),
                    )
                })
                .collect(),
        ));
        namespaces.push((
            "subject-role-collision",
            false,
            assertion
                .subjects
                .iter()
                .enumerate()
                .map(|(index, subject)| {
                    (
                        subject.role.as_str(),
                        base.clone().key("subjects").index(index).key("role"),
                    )
                })
                .collect(),
        ));
    }
    namespaces
}

fn project_id_collision_findings(project: &EvidenceProject) -> Vec<Finding> {
    project_id_namespaces(project)
        .into_iter()
        .flat_map(|(code, _, values)| {
            lookalike_local_id_pairs(values.iter().map(|(id, _)| *id))
                .into_iter()
                .map(move |(first, second)| {
                    Finding::new(
                        values[second].1.clone(),
                        code,
                        format!(
                            "local identifiers `{}` and `{}` differ only by `-` versus `_`",
                            values[first].0, values[second].0
                        ),
                    )
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

fn project_id_collision_diagnostics(
    document: &registry_platform_yaml::Document,
    project: &EvidenceProject,
) -> Vec<Diagnostic> {
    project_id_namespaces(project)
        .into_iter()
        .flat_map(|(code, ids_are_keys, values)| {
            let pointers = values
                .iter()
                .map(|(_, path)| path.to_json_pointer())
                .collect::<Vec<_>>();
            let entries = values
                .iter()
                .zip(&pointers)
                .map(|((id, _), pointer)| {
                    if ids_are_keys {
                        AuthoredId::at_key(id, pointer)
                    } else {
                        AuthoredId::at_value(id, pointer)
                    }
                })
                .collect::<Vec<_>>();
            local_id_collision_diagnostics(document, &format!("evidence.project.{code}"), &entries)
        })
        .collect()
}

fn label_warnings(
    document: &Document,
    code: &str,
    kind: &str,
    values: &[(String, String, String)],
) -> Vec<Diagnostic> {
    let entries = values
        .iter()
        .map(|(id, text, pointer)| AuthoredDisplayText { id, text, pointer })
        .collect::<Vec<_>>();
    duplicate_display_text_diagnostics(document, code, kind, &entries)
}

fn project_integrity_diagnostics(decoded: &mut Decoded<EvidenceProject>) -> Vec<Diagnostic> {
    let project = &decoded.value;
    let document = &decoded.document;
    let errors = project_id_collision_diagnostics(document, project);

    let mut found_warnings = Vec::new();
    let top_groups = [
        (
            "evidence.project.duplicate-selector-profile-label",
            "selector profiles",
            project
                .selector_profiles
                .iter()
                .filter_map(|(id, item)| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/lookups/{}/label",
                            registry_platform_yaml::escape_pointer_segment(id.as_str())
                        );
                        (id.as_str().to_owned(), label.clone(), pointer)
                    })
                })
                .collect::<Vec<_>>(),
        ),
        (
            "evidence.project.duplicate-derivation-label",
            "derivations",
            project
                .functions
                .iter()
                .filter_map(|(id, item)| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/derivations/{}/label",
                            registry_platform_yaml::escape_pointer_segment(id.as_str())
                        );
                        (id.as_str().to_owned(), label.clone(), pointer)
                    })
                })
                .collect(),
        ),
        (
            "evidence.project.duplicate-source-label",
            "sources",
            project
                .sources
                .iter()
                .filter_map(|(id, item)| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/sources/{}/label",
                            registry_platform_yaml::escape_pointer_segment(id.as_str())
                        );
                        (id.as_str().to_owned(), label.clone(), pointer)
                    })
                })
                .collect(),
        ),
    ];
    for (code, kind, values) in &top_groups {
        found_warnings.extend(label_warnings(document, code, kind, values));
    }
    for (profile_id, profile) in &project.selector_profiles {
        let values = profile
            .fields
            .iter()
            .filter_map(|(id, field)| {
                field.label().map(|label| {
                    let pointer = format!(
                        "/lookups/{}/fields/{}/label",
                        registry_platform_yaml::escape_pointer_segment(profile_id.as_str()),
                        registry_platform_yaml::escape_pointer_segment(id.as_str())
                    );
                    (id.as_str().to_owned(), label.to_owned(), pointer)
                })
            })
            .collect::<Vec<_>>();
        found_warnings.extend(label_warnings(
            document,
            "evidence.project.duplicate-selector-field-label",
            "selector fields",
            &values,
        ));
    }
    for (id, definition) in &project.assertion_definitions {
        let seconds = definition.validity_seconds.get();
        if definition.credential_status.is_none()
            && long_validity_without_status(seconds, LONG_VALIDITY_THRESHOLD_SECONDS)
        {
            let pointer = format!(
                "/assertionDefinitions/{}/validitySeconds",
                registry_platform_yaml::escape_pointer_segment(id.as_str())
            );
            // Only a definition that offers SD-JWT VC alone may declare
            // status, so only it is told to.
            let can_declare_status = definition.representations.iter().all(|representation| {
                matches!(
                    representation,
                    Representation::SdJwtVc | Representation::SdJwtVcBatch
                )
            });
            let action = if can_declare_status {
                "Declare credentialStatus: {} on the definition, or lower validitySeconds to 31536000 or less."
            } else {
                "Lower validitySeconds to 31536000 or less."
            };
            found_warnings.push(document.diagnostic_at_value(
                Severity::Warning,
                "evidence.project.credential-status-long-validity",
                &pointer,
                &format!(
                    "assertion definition `{id}` is valid for {seconds} seconds and declares no credentialStatus, so a credential it issues cannot be suspended or revoked before it expires"
                ),
                action,
            ));
        }
    }
    for warning in found_warnings {
        decoded.document.push_warning(warning);
    }
    errors
}

pub fn validate_project(project: &EvidenceProject) -> Vec<Finding> {
    let mut findings = validate_project_without_id_collisions(project);
    findings.extend(check_project_display(project, None));
    findings.extend(project_id_collision_findings(project));
    findings
}

fn validate_project_without_id_collisions(project: &EvidenceProject) -> Vec<Finding> {
    let mut findings = validate_project_display_text(project);
    findings.extend(
        project
            .selector_profiles
            .iter()
            .flat_map(|(id, profile)| {
                crate::selector::validate(
                    profile,
                    &FieldPath::root().key("lookups").map_key(id.to_string()),
                )
            })
            .collect::<Vec<_>>(),
    );
    let mut comparison_findings = Vec::new();
    {
        let mut push = |path, code, message| findings.push(Finding::new(path, code, message));
        let functions = &project.functions;
        if project.assertion_definitions.is_empty() || project.assertion_definitions.len() > 128 {
            push(
                FieldPath::root().key("assertionDefinitions"),
                "definition-count",
                "declare between one and 128 assertion definitions",
            );
        }
        for (id, function) in &project.functions {
            if !valid_asset(&function.source, "rhai") {
                push(
                    FieldPath::root()
                        .key("derivations")
                        .map_key(id.to_string())
                        .key("source"),
                    "derivation-source",
                    "name one project-relative .rhai Derivation asset without traversal",
                );
            }
        }
        let mut requirements = BTreeSet::new();
        for (id, definition) in &project.assertion_definitions {
            let at = FieldPath::root()
                .key("assertionDefinitions")
                .map_key(id.to_string());
            let purpose = definition.purpose.as_bytes();
            if purpose.is_empty()
                || purpose.len() > 128
                || !purpose[0].is_ascii_lowercase()
                || !purpose.iter().skip(1).all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"._:-".contains(byte)
                })
            {
                push(
                    at.clone().key("purpose"),
                    "definition-purpose",
                    "declare a bounded lowercase purpose code",
                );
            }
            if definition.question.trim().is_empty()
                || definition.question.len() > 1024
                || DisplayText::new(definition.question.as_str()).is_err()
            {
                push(
                    at.clone().key("question"),
                    "definition-question",
                    "write one bounded human-readable question",
                );
            }
            if !requirements.insert(&definition.semantics.requirement) {
                push(
                    at.clone().key("semantics").key("requirement"),
                    "requirement-unique",
                    "each definition must have a distinct Requirement URI",
                );
            }
            if !absolute_uri(&definition.semantics.requirement)
                || !absolute_uri(&definition.semantics.evidence_type)
                || definition.semantics.reference_frameworks.is_empty()
                || definition
                    .semantics
                    .reference_frameworks
                    .iter()
                    .any(|uri| !absolute_uri(uri))
            {
                push(
                    at.clone().key("semantics"),
                    "semantic-uri",
                    "declare absolute Requirement, Evidence Type and reference-framework URIs",
                );
            }
            if !matches!(
                definition.semantics.kind.as_str(),
                "criterion" | "information-requirement" | "constraint"
            ) {
                push(
                    at.clone().key("semantics").key("kind"),
                    "requirement-kind",
                    "kind must be criterion, information-requirement or constraint",
                );
            }
            if definition.grant_ceiling.authorities.is_empty()
                || definition.grant_ceiling.actor_kinds.is_empty()
                || definition.grant_ceiling.value_origins.is_empty()
                || definition.grant_ceiling.audiences.is_empty()
                || definition.representations.is_empty()
            {
                push(at.clone().key("grantCeiling"), "grant-ceiling-empty", "declare complete, nonempty authority, actor, value-origin, audience and representation ceilings");
            }
            if definition.grant_ceiling.authorities.len() > 5
                || definition.grant_ceiling.actor_kinds.len() > 3
                || definition.grant_ceiling.value_origins.len() > 3
                || definition.grant_ceiling.audiences.len() > 32
            {
                push(at.clone().key("grantCeiling"),"grant-ceiling-bounds","keep each complete ceiling within the retained authority, actor, value-origin and audience bounds");
            }
            // The runtime applies the same ceiling to the compiled definition.
            let permitted = |representation: &Representation| {
                let batch = matches!(representation, Representation::SdJwtVcBatch);
                let sd_jwt_vc = matches!(representation, Representation::SdJwtVc);
                match definition.subject_binding {
                    BindingMode::HolderBound => sd_jwt_vc || batch,
                    BindingMode::AudienceScoped => !batch,
                }
            };
            if !definition.representations.iter().all(permitted) {
                push(
                    at.clone().key("representations"),
                    "representation-binding",
                    "subjectBinding does not permit every listed representation: holder-bound offers sd-jwt-vc and sd-jwt-vc-batch, and audience-scoped offers signed-jws, unsigned-json and sd-jwt-vc",
                );
            }
            if definition.credential_status.is_some()
                && !definition.representations.iter().all(|representation| {
                    matches!(
                        representation,
                        Representation::SdJwtVc | Representation::SdJwtVcBatch
                    )
                })
            {
                push(
                    at.clone().key("credentialStatus"),
                    "credential-status-representation",
                    "a definition declaring credentialStatus must offer only sd-jwt-vc and sd-jwt-vc-batch, so every answer it issues can be withdrawn: list only those in representations, or remove credentialStatus",
                );
            }
            if let Some(mapping) = definition
                .credential_status
                .as_ref()
                .and_then(|status| status.source_changes.as_ref())
            {
                let at = at.clone().key("credentialStatus").key("sourceChanges");
                if !absolute_uri(mapping.publisher.as_str()) {
                    push(
                        at.clone().key("publisher"),
                        "credential-status-source-publisher",
                        "sourceChanges.publisher must be an absolute URI",
                    );
                }
                let profile = match definition.subjects.as_slice() {
                    [subject] if subject.selectors.len() == 1 => subject
                        .selectors
                        .first()
                        .and_then(|profile| project.selector_profiles.get(profile)),
                    _ => None,
                };
                match profile {
                    None => push(
                        at.clone(),
                        "credential-status-source-subject",
                        "sourceChanges requires a definition with one subject role and one lookup",
                    ),
                    Some(profile) if !profile.fields.keys().eq(mapping.fields.keys()) => push(
                        at.clone().key("fields"),
                        "credential-status-source-fields",
                        "sourceChanges.fields must name exactly the selector fields of the definition's lookup",
                    ),
                    Some(_) => {}
                }
                if mapping.status_values.is_empty() || mapping.status_values.len() > 64 {
                    push(
                        at.clone().key("statusValues"),
                        "credential-status-source-values",
                        "sourceChanges.statusValues must name between 1 and 64 source values",
                    );
                } else if mapping
                    .status_values
                    .keys()
                    .any(|value| value.as_str().len() > 256)
                {
                    push(
                        at.clone().key("statusValues"),
                        "credential-status-source-values",
                        "a sourceChanges.statusValues source value must be 1 to 256 bytes with no control characters",
                    );
                }
            }
            for (index, audience) in definition.grant_ceiling.audiences.iter().enumerate() {
                if audience.is_empty()
                    || audience.len() > 2048
                    || audience
                        .chars()
                        .any(|c| c.is_control() || c.is_whitespace())
                    || !absolute_uri(audience)
                {
                    push(
                        at.clone().key("grantCeiling").key("audiences").index(index),
                        "grant-ceiling-audience",
                        "declare a bounded absolute audience URI without whitespace",
                    );
                }
            }
            if definition.subjects.is_empty() || definition.subjects.len() > 8 {
                push(
                    at.clone().key("subjects"),
                    "subject-count",
                    "declare between one and eight subject roles",
                );
            }
            let mut roles = BTreeSet::new();
            for (index, subject) in definition.subjects.iter().enumerate() {
                if !roles.insert(&subject.role) || subject.selectors.is_empty() {
                    push(
                        at.clone().key("subjects").index(index),
                        "subject-selectors",
                        "declare distinct roles and existing selector profiles",
                    );
                }
                for (profile_index, profile) in subject.selectors.iter().enumerate() {
                    if !project.selector_profiles.contains_key(profile) {
                        push(
                            at.clone()
                                .key("subjects")
                                .index(index)
                                .key("selectors")
                                .index(profile_index),
                            "subject-selectors",
                            "name an existing selector profile",
                        );
                    }
                }
            }
            let acquisition_at = at.clone().key("acquisition");
            if definition.acquisition.source.is_none()
                && definition.acquisition.holder_presented.is_none()
            {
                push(
                    acquisition_at.clone(),
                    "acquisition-source",
                    "acquisition must name a source or a holderPresented block",
                );
            }
            if let Some(source) = &definition.acquisition.source {
                if !project.sources.contains_key(source) {
                    push(
                        acquisition_at.clone().key("source"),
                        "acquisition-source",
                        "acquisition must name an existing pack Source",
                    );
                }
            }
            if let Some(block) = &definition.acquisition.holder_presented {
                let block_at = acquisition_at.clone().key("holderPresented");
                if !project.sources.contains_key(&block.source) {
                    push(
                        block_at.clone().key("source"),
                        "acquisition-source",
                        "acquisition must name an existing pack Source",
                    );
                }
                if definition.acquisition.source.as_ref() == Some(&block.source) {
                    push(
                        block_at.clone().key("source"),
                        "acquisition-channel-source",
                        "the holder-presented Source must differ from acquisition.source",
                    );
                }
                let allowed: BTreeSet<&LocalId> = definition
                    .subjects
                    .iter()
                    .flat_map(|subject| subject.selectors.iter())
                    .collect();
                for (index, profile) in block.selector_profiles.iter().enumerate() {
                    if !allowed.contains(profile) {
                        push(
                            block_at.clone().key("lookups").index(index),
                            "acquisition-channel-profile",
                            "list only a selector profile the subject roles allow",
                        );
                    }
                }
                if definition.acquisition.source.is_none()
                    && allowed
                        .iter()
                        .any(|profile| !block.selector_profiles.iter().any(|p| p == *profile))
                {
                    push(
                    block_at.clone().key("lookups"),
                    "acquisition-channel-profile",
                    "without acquisition.source, list every selector profile the subject roles allow",
                );
                }
                if definition
                    .representations
                    .iter()
                    .any(|representation| !matches!(representation, Representation::SignedJws))
                {
                    push(
                    at.clone().key("representations"),
                    "acquisition-channel-representation",
                    "a definition with holder-presented acquisition must offer only the signed JWS representation (signed-jws)",
                );
                }
                comparison_findings.extend(validate_comparison_fields(
                    project,
                    block,
                    &definition.subjects,
                    &block_at,
                ));
            }
            // A selector profile selects one channel, so a Source reads only the
            // profiles of its own channel.
            for source_id in definition.acquisition.source_ids() {
                let Some(source) = project.sources.get(source_id) else {
                    continue;
                };
                if source.inputs.values().any(|input| {
                    !definition
                        .acquisition
                        .serves(source_id, &input.selector.profile)
                }) {
                    push(
                    acquisition_at.clone(),
                    "acquisition-channel-profile",
                    "a Source must read only selector profiles that select its own acquisition channel",
                );
                }
            }
            if functions
                .get(&definition.derive.function)
                .is_none_or(|f| f.interface != FunctionInterface::AssertionDerive)
            {
                push(
                    at.clone().key("derive").key("derivation"),
                    "derivation-interface",
                    "derive must name an assertion-derive/v1 Derivation",
                );
            }
            if definition.outputs.is_empty() || definition.outputs.len() > MAX_OUTPUTS_PER_ASSERTION
            {
                push(
                    at.clone().key("outputs"),
                    "output-count",
                    "declare between one and 16 public Outputs",
                );
            }
            let mut selector_roles = BTreeSet::new();
            if definition.derive.selector_inputs.len() > 8 {
                push(
                    at.clone().key("derive").key("selectorInputs"),
                    "derive-selectors",
                    "declare at most eight typed selector inputs",
                );
            }
            for (index, input) in definition.derive.selector_inputs.iter().enumerate() {
                let input_at = at.clone().key("derive").key("selectorInputs").index(index);
                if !selector_roles.insert(&input.role)
                    || !definition
                        .subjects
                        .iter()
                        .any(|subject| subject.role == input.role)
                    || input.alternatives.is_empty()
                    || input.alternatives.len() > 8
                {
                    push(
                    input_at.clone(),
                    "derive-selectors",
                    "declare distinct subject roles with one to eight allowed profile alternatives",
                );
                }
                let mut alternatives = BTreeSet::new();
                for (alt_index, alternative) in input.alternatives.iter().enumerate() {
                    if !alternatives.insert(&alternative.profile)
                        || alternative.fields.is_empty()
                        || alternative.fields.len() > 16
                        || !definition.subjects.iter().any(|subject| {
                            subject.role == input.role
                                && subject.selectors.contains(&alternative.profile)
                        })
                        || project
                            .selector_profiles
                            .get(&alternative.profile)
                            .is_none_or(|profile| {
                                alternative
                                    .fields
                                    .iter()
                                    .any(|name| !profile.fields.contains_key(name))
                            })
                    {
                        push(
                            input_at.clone().key("alternatives").index(alt_index),
                            "derive-selector-profile",
                            "name an allowed profile and one to 16 distinct declared fields",
                        );
                    }
                }
            }
            let mut projected_claims = BTreeSet::new();
            for (name, output) in &definition.outputs {
                if let Some(projection) = &output.sd_jwt_vc {
                    if output.value_type != "reviewed-structured-value" {
                        push(
                            at.clone()
                                .key("outputs")
                                .map_key(name.to_string())
                                .key("sdJwtVc"),
                            "output-projection-type",
                            "SD-JWT VC field projection requires a reviewed structured value",
                        );
                    }
                    if !crate::validate::validate_sd_jwt_claim_name(&projection.claim).is_empty()
                        || !projected_claims.insert(&projection.claim)
                    {
                        push(
                            at.clone()
                                .key("outputs")
                                .map_key(name.to_string())
                                .key("sdJwtVc")
                                .key("claim"),
                            "output-projection-claim",
                            "declare a distinct bounded SD-JWT VC claim name",
                        );
                    }
                }

                if !crate::output::valid(output) {
                    push(
                        at.clone().key("outputs").map_key(name.to_string()),
                        "output-bounds",
                        "declare exactly the finite bounds required by this Output type",
                    );
                }
                if !absolute_uri(&output.concept) {
                    push(
                        at.clone()
                            .key("outputs")
                            .map_key(name.to_string())
                            .key("concept"),
                        "output-concept",
                        "an Output concept must be an absolute URI",
                    );
                }
                if !crate::output::TYPES.contains(&output.value_type.as_str()) {
                    push(
                        at.clone()
                            .key("outputs")
                            .map_key(name.to_string())
                            .key("type"),
                        "output-type",
                        "declare a bounded Evidence output type",
                    );
                }
            }
        }
        for (id, source) in &project.sources {
            let at = FieldPath::root().key("sources").map_key(id.to_string());
            if let Some(projection) = &source.projection {
                if source.acquisition_posture != AcquisitionPosture::RecordTransformed {
                    push(
                        at.clone().key("acquisitionPosture"),
                        "source-projection-posture",
                        "a project-owned facts projection requires record-transformed posture",
                    );
                }
                if projection
                    .assets()
                    .any(|(path, extension, _)| !valid_asset(path, extension))
                {
                    push(
                        at.clone().key("projection"),
                        "source-projection-asset",
                        "name project-relative Rhai, JSON Schema and any .mapping.yaml assets without traversal",
                    );
                }
                if projection.entrypoint.is_empty()
                    || projection.entrypoint.len() > 128
                    || !projection
                        .entrypoint
                        .bytes()
                        .enumerate()
                        .all(|(index, byte)| {
                            byte == b'_'
                                || byte.is_ascii_alphabetic()
                                || (index > 0 && byte.is_ascii_digit())
                        })
                {
                    push(
                        at.clone().key("projection").key("entrypoint"),
                        "source-projection-entrypoint",
                        "name one bounded Rhai function identifier",
                    );
                }
            }
            if source.pack.version.trim().is_empty()
                || source.pack.version.len() > 128
                || source.pack.version.chars().any(char::is_whitespace)
            {
                push(
                    at.clone().key("pack").key("version"),
                    "source-pack-version",
                    "name one bounded pack version without whitespace",
                );
            }
            for (input_name, input) in &source.inputs {
                let input_at = at.clone().key("inputs").map_key(input_name.to_string());
                if input_name.is_empty()
                    || input_name.len() > 128
                    || !input_name
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_alphabetic())
                    || !input_name
                        .bytes()
                        .skip(1)
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
                {
                    push(
                        input_at.clone(),
                        "source-input-name",
                        "name one bounded route input using letters, digits, underscore or hyphen",
                    );
                }
                let selector = &input.selector;
                if project
                    .selector_profiles
                    .get(&selector.profile)
                    .is_none_or(|profile| !profile.fields.contains_key(&selector.field))
                {
                    push(
                        input_at.clone().key("selector"),
                        "source-input-selector",
                        "name an existing selector profile and field",
                    );
                }
                for definition in project.assertion_definitions.values() {
                    if definition.acquisition.source_ids().contains(&id)
                        && !definition.subjects.iter().any(|subject| {
                            subject.role == selector.role
                                && subject.selectors.contains(&selector.profile)
                        })
                    {
                        push(
                        input_at.clone().key("selector"),
                        "source-input-authorization",
                        "every definition using this Source must authorize the selector role and profile",
                    );
                    }
                }
            }
        }
    }
    findings.extend(comparison_findings);
    for (id, definition) in &project.assertion_definitions {
        if let Some(public_check) = &definition.public_check {
            let at = FieldPath::root()
                .key("assertionDefinitions")
                .map_key(id.to_string())
                .key("publicCheck");
            findings.extend(validate_public_check(
                project,
                definition,
                public_check,
                &at,
            ));
        }
    }
    findings
}

/// The maximum byte length of a credential claim name in the wallet
/// presentation protocol. Matches `MAXIMUM_CLAIM_NAME_BYTES` in the runtime.
const MAXIMUM_COMPARED_CLAIM_BYTES: usize = 128;

/// Claim names `comparedClaim` may not name. Mirrors the wallet presentation
/// protocol's reserved claims (protocol members and the members of the closed
/// `verification` object), which the runtime refuses too; a cross-crate test
/// holds the two lists equal.
pub const RESERVED_COMPARED_CLAIMS: [&str; 11] = [
    "iss",
    "vct",
    "iat",
    "nbf",
    "exp",
    "cnf",
    "status",
    "_sd",
    "_sd_alg",
    "verification",
    "values",
];

/// The largest selector value, in bytes, the comparison can carry. Mirrors the
/// host access attribution bound the runtime hands the expected value through,
/// so a selector field that admits a longer value would fail at run time.
pub const MAXIMUM_COMPARED_VALUE_BYTES: u64 = 512;

/// The only accepted normalisation profile names, matching the runtime's
/// closed profile set.
const KNOWN_NORMALISATION_PROFILES: [&str; 1] = ["name-match-v1"];

fn validate_comparison_fields(
    project: &EvidenceProject,
    block: &HolderPresented,
    subjects: &[Subject],
    block_at: &FieldPath,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let has_claim = block.compared_claim.is_some();
    let has_selector = block.compared_selector.is_some();
    let has_profile = block.normalisation_profile.is_some();

    if has_claim != has_selector {
        let key = if has_claim {
            "comparedSelector"
        } else {
            "comparedClaim"
        };
        findings.push(Finding::new(
            block_at.clone().key(key),
            "comparison-paired",
            "comparedClaim and comparedSelector must both be present or both absent",
        ));
    }
    if has_profile && !has_claim {
        findings.push(Finding::new(
            block_at.clone().key("normalisationProfile"),
            "comparison-paired",
            "normalisationProfile requires comparedClaim and comparedSelector",
        ));
    }

    if let Some(claim) = &block.compared_claim {
        if claim.trim().is_empty()
            || claim.len() > MAXIMUM_COMPARED_CLAIM_BYTES
            || claim.chars().any(char::is_control)
        {
            findings.push(Finding::new(
                block_at.clone().key("comparedClaim"),
                "comparison-claim-name",
                "comparedClaim must be 1 to 128 bytes, not only whitespace, with no control characters",
            ));
        } else if RESERVED_COMPARED_CLAIMS.contains(&claim.as_str()) {
            findings.push(Finding::new(
                block_at.clone().key("comparedClaim"),
                "comparison-claim-reserved",
                format!(
                    "comparedClaim names the reserved claim `{claim}`, which the wallet presentation protocol never discloses; name a subject claim the credential discloses instead (reserved: {})",
                    RESERVED_COMPARED_CLAIMS.join(", ")
                ),
            ));
        }
    }

    if let Some(profile) = &block.normalisation_profile {
        if !KNOWN_NORMALISATION_PROFILES.contains(&profile.as_str()) {
            findings.push(Finding::new(
                block_at.clone().key("normalisationProfile"),
                "comparison-normalisation-profile",
                "normalisationProfile must be a known Evidence normalisation profile (name-match-v1)",
            ));
        }
    }

    if let Some(selector) = &block.compared_selector {
        let selector_at = block_at.clone().key("comparedSelector");
        let matching_subject = subjects.iter().find(|s| s.role == selector.role);
        if matching_subject.is_none() {
            findings.push(Finding::new(
                selector_at.clone().key("role"),
                "comparison-selector-role",
                "comparedSelector.role must name a subject role on this definition",
            ));
        }
        if let Some(subject) = matching_subject {
            if !subject.selectors.iter().any(|p| p == &selector.profile) {
                findings.push(Finding::new(
                    selector_at.clone().key("profile"),
                    "comparison-selector-profile",
                    "comparedSelector.profile must be a selector profile allowed by the named role",
                ));
            }
            let listed = block
                .selector_profiles
                .iter()
                .any(|p| p == &selector.profile);
            if !listed {
                findings.push(Finding::new(
                    selector_at.clone().key("profile"),
                    "comparison-selector-channel",
                    "comparedSelector.profile must be listed in holderPresented.lookups",
                ));
            }
            // Every holder-presented request on this role compares, and only
            // the compared profile supplies the expected value, so it must be
            // the role's only holder-presented lookup.
            let others = block
                .selector_profiles
                .iter()
                .filter(|p| *p != &selector.profile && subject.selectors.contains(*p))
                .map(LocalId::as_str)
                .collect::<Vec<_>>();
            if listed && !others.is_empty() {
                findings.push(Finding::new(
                    selector_at.clone().key("profile"),
                    "comparison-selector-coverage",
                    format!(
                        "holderPresented.lookups also lists {others} for role `{role}`, but only `{profile}` supplies the compared value, so a request on another lookup fails at run time; list only `{profile}` for this role, or move the other lookups to a separate definition",
                        others = others.join(", "),
                        role = selector.role,
                        profile = selector.profile,
                    ),
                ));
            }
        }
        if let Some(field) = project
            .selector_profiles
            .get(&selector.profile)
            .map(|profile| profile.fields.get(&selector.field))
        {
            match field {
                None => findings.push(Finding::new(
                    selector_at.clone().key("field"),
                    "comparison-selector-field",
                    format!(
                        "comparedSelector.field must name a field of the selector profile `{}`",
                        selector.profile
                    ),
                )),
                Some(field) => {
                    findings.extend(compared_field_findings(field, &selector_at.key("field")));
                }
            }
        }
    }
    findings
}

/// The refusals of a selector field used as the comparison operand: the
/// runtime carries only a text value of at most
/// [`MAXIMUM_COMPARED_VALUE_BYTES`] bytes.
fn compared_field_findings(field: &crate::selector::Field, at: &FieldPath) -> Vec<Finding> {
    use crate::selector::Field;
    let maximum_bytes = match field {
        Field::String { maximum_bytes, .. } | Field::ControlledCode { maximum_bytes, .. } => {
            maximum_bytes.get()
        }
        Field::Uuid { .. } => return Vec::new(),
        Field::Date { .. } | Field::Integer { .. } | Field::Boolean { .. } => {
            return vec![Finding::new(
                at.clone(),
                "comparison-selector-field-type",
                "comparedSelector.field must be a string, uuid, or controlled-code selector field; the comparison carries only a text value",
            )];
        }
    };
    if maximum_bytes > MAXIMUM_COMPARED_VALUE_BYTES {
        return vec![Finding::new(
            at.clone(),
            "comparison-selector-field-bytes",
            format!(
                "comparedSelector.field admits values up to {maximum_bytes} bytes, but the comparison carries at most {MAXIMUM_COMPARED_VALUE_BYTES}; lower the field's maximumBytes to {MAXIMUM_COMPARED_VALUE_BYTES} or less"
            ),
        )];
    }
    Vec::new()
}

/// The offline refusals of a `publicCheck` declaration that need no Source
/// facts schema. The code fact is checked against that schema when the project
/// compiles.
fn validate_public_check(
    project: &EvidenceProject,
    definition: &AssertionDefinition,
    public_check: &PublicCheck,
    at: &FieldPath,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    let status = definition.outputs.get(&public_check.status_output);
    if !status.is_some_and(|output| {
        output.value_type == "controlled-category"
            && !output.values.is_empty()
            && output
                .values
                .iter()
                .all(|value| PUBLIC_CHECK_STATUSES.contains(&value.as_str()))
    }) {
        findings.push(Finding::new(
            at.clone().key("statusOutput"),
            "public-check-status-output",
            "statusOutput must name an Output of type controlled-category with inline values drawn only from valid, suspended, revoked and expired",
        ));
    }
    let fields = definition.outputs.get(&public_check.fields_output);
    if fields.is_none_or(|output| output.value_type != "reviewed-structured-value") {
        findings.push(Finding::new(
            at.clone().key("fieldsOutput"),
            "public-check-fields-output",
            "fieldsOutput must name an Output of type reviewed-structured-value",
        ));
    }
    if public_check.status_output == public_check.fields_output {
        findings.push(Finding::new(
            at.clone().key("fieldsOutput"),
            "public-check-same-output",
            "statusOutput and fieldsOutput must name two different Outputs",
        ));
    }
    if definition.outputs.values().any(|output| {
        matches!(
            output.value_type.as_str(),
            "audience-scoped-entity-reference" | "entity-reference-list"
        )
    }) {
        findings.push(Finding::new(
            at.clone().key("outputs"),
            "public-check-entity-reference-output",
            "a public check answers with no audience, so an Output of type audience-scoped-entity-reference or entity-reference-list cannot be released: remove it from the definition",
        ));
    }
    let one_number = definition.subjects.len() == 1
        && definition.subjects[0].selectors.len() == 1
        && project
            .selector_profiles
            .get(&definition.subjects[0].selectors[0])
            .is_some_and(|profile| {
                // The route always presents the number as text.
                profile.fields.len() == 1
                    && profile.fields.values().all(|field| {
                        !matches!(
                            field,
                            crate::selector::Field::Integer { .. }
                                | crate::selector::Field::Boolean { .. }
                        )
                    })
            });
    if !one_number {
        findings.push(Finding::new(
            at.clone(),
            "public-check-subject-shape",
            "a public check takes one certificate number as text: declare exactly one subject role with one selector profile that has exactly one field of type string, uuid, date or controlled-code",
        ));
    }
    if definition.existence_disclosure != "collapse-unresolved" {
        findings.push(Finding::new(
            at.clone(),
            "public-check-existence-disclosure",
            "a public check requires existenceDisclosure collapse-unresolved so that a wrong number and a wrong code answer alike",
        ));
    }
    if definition.acquisition.source.is_none() || definition.acquisition.holder_presented.is_some()
    {
        findings.push(Finding::new(
            at.clone(),
            "public-check-acquisition",
            "a public check reads one record through exactly one Source: declare acquisition.source and remove acquisition.holderPresented",
        ));
    }
    findings
}

fn validate_project_display_text(project: &EvidenceProject) -> Vec<Finding> {
    let mut findings = Vec::new();
    validate_presentation(
        project.project.label.as_deref(),
        project.project.description.as_deref(),
        &FieldPath::root().key("project"),
        &mut findings,
    );
    for (id, function) in &project.functions {
        validate_presentation(
            function.label.as_deref(),
            function.description.as_deref(),
            &FieldPath::root().key("derivations").map_key(id.to_string()),
            &mut findings,
        );
    }
    for (id, definition) in &project.assertion_definitions {
        let at = FieldPath::root()
            .key("assertionDefinitions")
            .map_key(id.to_string());
        validate_presentation(None, definition.description.as_deref(), &at, &mut findings);
        for (id, output) in &definition.outputs {
            validate_presentation(
                None,
                output.description.as_deref(),
                &at.clone().key("outputs").map_key(id.to_string()),
                &mut findings,
            );
        }
    }
    for (id, source) in &project.sources {
        validate_presentation(
            source.label.as_deref(),
            source.description.as_deref(),
            &FieldPath::root().key("sources").map_key(id.to_string()),
            &mut findings,
        );
    }
    findings
}

const UNSAFE_DISPLAY_TEXT: &str = "display text contains a character that cannot be shown safely";

fn check_project_display(
    project: &EvidenceProject,
    document: Option<&mut Document>,
) -> Vec<Finding> {
    type LabelGroups = BTreeMap<Option<String>, Vec<(String, String, String)>>;

    let mut findings = Vec::new();
    let mut warnings = Vec::new();
    let check = |groups: &mut LabelGroups, id: &LocalId, label: &LocalizedText, path: FieldPath| {
        if let Err(error) = label.validate() {
            return Some(label_finding(document.as_deref(), path, error));
        }
        document.as_deref()?;
        let pointer = path.to_json_pointer();
        match label {
            LocalizedText::Plain(text) => {
                groups
                    .entry(None)
                    .or_default()
                    .push((id.to_string(), text.clone(), pointer))
            }
            LocalizedText::Localized(translations) => {
                for (tag, text) in translations {
                    let segment = registry_platform_yaml::escape_pointer_segment(tag);
                    groups
                        .entry(Some(tag.to_ascii_lowercase()))
                        .or_default()
                        .push((id.to_string(), text.clone(), format!("{pointer}/{segment}")));
                }
            }
        }
        None
    };

    let mut definitions = LabelGroups::new();
    for (id, definition) in &project.assertion_definitions {
        let base = FieldPath::root()
            .key("assertionDefinitions")
            .map_key(id.to_string());
        if let Some(label) = &definition.label {
            findings.extend(check(
                &mut definitions,
                id,
                label,
                base.clone().key("label"),
            ));
        } else if document.is_some() {
            definitions.entry(None).or_default().push((
                id.to_string(),
                definition.question.clone(),
                base.clone().key("question").to_json_pointer(),
            ));
        }
        if let Some(display) = &definition.display {
            display.validate(
                definition,
                document.as_deref(),
                base.clone().key("display"),
                &mut findings,
            );
        }
        let mut outputs = LabelGroups::new();
        for (name, output) in &definition.outputs {
            if let Some(label) = &output.label {
                let path = base
                    .clone()
                    .key("outputs")
                    .map_key(name.to_string())
                    .key("label");
                findings.extend(check(&mut outputs, name, label, path));
            }
        }
        if let Some(document) = document.as_deref() {
            for values in outputs.values() {
                warnings.extend(label_warnings(
                    document,
                    "evidence.project.duplicate-output-label",
                    "assertion outputs",
                    values,
                ));
            }
        }
    }
    if let Some(document) = document {
        for values in definitions.values() {
            warnings.extend(label_warnings(
                document,
                "evidence.project.duplicate-assertion-label",
                "assertion definitions",
                values,
            ));
        }
        for warning in warnings {
            document.push_warning(warning);
        }
    }
    findings
}

impl DefinitionDisplay {
    fn validate(
        &self,
        definition: &AssertionDefinition,
        document: Option<&Document>,
        at: FieldPath,
        findings: &mut Vec<Finding>,
    ) {
        if let Some(order) = &self.order {
            let mut seen = BTreeSet::new();
            if let Some(index) = order
                .iter()
                .position(|name| !definition.outputs.contains_key(name) || !seen.insert(name))
            {
                findings.push(Finding::new(
                    at.clone().key("order").index(index),
                    "display-order",
                    "display.order must name outputs of this definition, each once",
                ));
            }
        }
        if let Some(logo) = &self.logo {
            logo.validate(
                document,
                definition.label.as_ref(),
                at.clone().key("logo"),
                findings,
            );
        }
        let background = self.background_color.as_deref();
        let text = self.text_color.as_deref();
        for (field, color, other) in [
            ("backgroundColor", background, text),
            ("textColor", text, background),
        ] {
            let Some(color) = color else { continue };
            let valid = color.strip_prefix('#').is_some_and(|hex| {
                hex.len() == 6 && hex.bytes().all(|byte| byte.is_ascii_hexdigit())
            });
            if other.is_none() || !valid {
                findings.push(Finding::new(
                    at.clone().key(field),
                    "display-color",
                    DISPLAY_COLOR_MESSAGE,
                ));
            }
        }
    }
}

impl DisplayLogo {
    pub(crate) fn validate(
        &self,
        document: Option<&Document>,
        label: Option<&LocalizedText>,
        at: FieldPath,
        findings: &mut Vec<Finding>,
    ) {
        // Check the shared URL rules here so even malformed URLs get the logo diagnostic.
        if !Url::new(&self.uri).is_ok_and(|url| url.is_https()) {
            findings.push(Finding::new(
                at.clone().key("uri"),
                "display-logo",
                "write the logo as an https URL without a user name or password",
            ));
        }
        let Some(alt) = &self.alt_text else {
            return;
        };
        let path = at.key("altText");
        if let Err(error) = alt.validate() {
            findings.push(label_finding(document, path, error));
        } else if let LocalizedText::Localized(translations) = alt {
            let covered = match label {
                Some(LocalizedText::Localized(names)) => translations
                    .keys()
                    .all(|tag| names.keys().any(|name| name.eq_ignore_ascii_case(tag))),
                _ => false,
            };
            if !covered {
                findings.push(Finding::new(
                    path,
                    "display-translation",
                    "translate altText only into the languages of the label beside it",
                ));
            }
        }
    }
}

pub(crate) fn label_finding(
    document: Option<&Document>,
    path: FieldPath,
    error: LocalizedTextError<'_>,
) -> Finding {
    let locale = |tag: &str| {
        Finding::new(
            path.clone().map_key(tag),
            "display-locale",
            "write each language as a language tag such as en or pt-BR, once",
        )
    };
    match error {
        LocalizedTextError::Bounds => Finding::new(
            path,
            "display-label",
            "write a label of 1 to 256 characters, in at most 32 languages",
        ),
        LocalizedTextError::Locale(tag) => locale(tag),
        LocalizedTextError::DuplicateLocale(first, second) => {
            // The map orders tags by spelling. Blame the later spelling in the file.
            let position = |tag: &str| {
                document?
                    .key_span_of(&path.clone().map_key(tag).to_json_pointer())
                    .map(|span| span.start)
            };
            locale(if position(first) > position(second) {
                first
            } else {
                second
            })
        }
        LocalizedTextError::DisplayText(tag) => {
            let field = match tag {
                Some(tag) => path.map_key(tag),
                None => path,
            };
            Finding::new(field, "display-text", UNSAFE_DISPLAY_TEXT)
        }
    }
}

pub(crate) fn validate_presentation(
    label: Option<&str>,
    description: Option<&str>,
    at: &FieldPath,
    findings: &mut Vec<Finding>,
) {
    for (field, value) in [("label", label), ("description", description)] {
        if value.is_some_and(|value| DisplayText::new(value).is_err()) {
            findings.push(Finding::new(
                at.clone().key(field),
                "display-text",
                UNSAFE_DISPLAY_TEXT,
            ));
        }
    }
}

pub fn valid_asset(path: &str, extension: &str) -> bool {
    !path.starts_with('/')
        && !path.contains('\\')
        && path
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        && path.ends_with(&format!(".{extension}"))
}
fn absolute_uri(uri: &str) -> bool {
    uri.len() <= 2048
        && !uri
            .chars()
            .any(|character| character.is_control() || character.is_whitespace())
        && url::Url::parse(uri).is_ok()
}

/// JSON Schema normalization for the bounded field vocabulary shared by facts
/// and response properties. This does not perform I/O or inspect source values.
pub fn value_schema(value: &Value) -> Value {
    let mut result = value.clone();
    if let Some(map) = result.as_object_mut() {
        let temporal_format = map
            .get("type")
            .and_then(Value::as_str)
            .filter(|kind| matches!(*kind, "date" | "date-time" | "uuid"))
            .map(str::to_owned);
        if let Some(value) = map.remove("minimumBytes") {
            map.insert("minLength".to_owned(), value);
        }
        if let Some(value) = map.remove("maximumBytes") {
            map.insert("maxLength".to_owned(), value);
        }
        if let Some(value) = map.remove("values") {
            map.insert("enum".to_owned(), value);
        }
        if let Some(Value::String(kind)) = map.get_mut("type") {
            match kind.as_str() {
                "controlled-category" | "bounded-identifier" | "date" | "date-time" | "uuid" => {
                    *kind = "string".to_owned()
                }
                "bounded-integer" => *kind = "integer".to_owned(),
                _ => {}
            }
        }
        if let Some(format) = temporal_format {
            map.insert("format".to_owned(), Value::String(format));
        }
        if map.get("type").and_then(Value::as_str) == Some("object") {
            map.entry("additionalProperties").or_insert(json!(false));
        }
        if let Some(Value::Object(properties)) = map.get_mut("properties") {
            for property in properties.values_mut() {
                *property = value_schema(property);
            }
        }
        if let Some(items) = map.get_mut("items") {
            *items = value_schema(items);
        }
    }
    result
}

/// Generated project result types use the same closed output declaration.
pub use crate::types::{python, typescript};
