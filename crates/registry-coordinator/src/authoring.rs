// SPDX-License-Identifier: Apache-2.0
//! One canonical portable Workflow model and staged schema resolution.

mod activities;
mod output;
pub(crate) use output::{is_project, save};
pub(crate) mod planner;
mod promotion;
#[cfg(feature = "schema")]
pub use planner::service_schema;
pub(crate) use promotion::{interrupted, promote, Lock};
mod procedure;
#[cfg(feature = "schema")]
pub use procedure::packs::{dependencies_schema, pack_schema};
pub(crate) use procedure::packs::{lock, retained_release};

use crate::{
    definition::{
        self, ActingFor, Call, CallAs, CompletionDefinition, CompletionKind, CompletionReference,
        FunctionDefinition, FunctionLimits, Mapping, Meaning, Presentation, ResolvedOperation,
        RunLimit, Step, Workflow,
    },
    functions::{
        MAXIMUM_FUNCTION_ARRAY_ITEMS, MAXIMUM_FUNCTION_CALL_LEVELS,
        MAXIMUM_FUNCTION_EXPRESSION_DEPTH, MAXIMUM_FUNCTION_MAP_ENTRIES,
        MAXIMUM_FUNCTION_OPERATIONS, MAXIMUM_FUNCTION_SOURCE_BYTES, MAXIMUM_FUNCTION_STRING_BYTES,
    },
    protocol::Operation,
    CoordinatorError, Result,
};
use registry_platform_config::AuthoredExpressions;
#[cfg(feature = "schema")]
use registry_platform_yaml::DisplayText;
use registry_platform_yaml::{
    duplicate_display_text_diagnostics, local_id_collision_diagnostics, optional_display_text,
    ApiVersion, AuthoredDisplayText, AuthoredId, BoundedU32, Diagnostic, Document, EnvelopeRule,
    Expect, ForeignValue, FormatSpec, Invalid, LocalId, ProjectIdentity, Reader, RemovedKey,
    RetiredApiVersion, Severity,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Component, Path},
};

pub const API_VERSION: &str = "id.registrystack.org/formats/coordinator/project/v1";
pub const KIND: &str = "CoordinatorProject";
pub const SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/coordinator/project/project.v1.schema.json";
pub(crate) const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[RetiredApiVersion {
            api_version: "id.registrystack.org/formats/coordinator/project/v1alpha1",
            replacement: "Set apiVersion to id.registrystack.org/formats/coordinator/project/v1.",
        }],
    },
    removed_keys: &[
        RemovedKey { pointer: "/input", replacement: "Move input to workflow.input." },
        RemovedKey { pointer: "/title", replacement: "Write project.label." },
        RemovedKey { pointer: "/label", replacement: "Move label to project.label." },
        RemovedKey { pointer: "/description", replacement: "Move description to project.description." },
        RemovedKey { pointer: "/functions", replacement: "Rename functions to transforms, then replace each type: function and function member with type: transform and transform." },
        RemovedKey { pointer: "/transforms/*/title", replacement: "Write label." },
        RemovedKey { pointer: "/workflow/steps/*/*/function", replacement: "Write type: transform and name the Transform in the transform member." },
        RemovedKey { pointer: "/workflow/eventTriggers/*/input/function", replacement: "Write type: transform and name the Transform in the transform member." },
        RemovedKey { pointer: "/operations/*/title", replacement: "Write label." },
        RemovedKey { pointer: "/workflow/steps/*/title", replacement: "Write label." },
        RemovedKey { pointer: "/connections", replacement: "Declare logical connections on Operation aliases under operations, then bind them in runtime.yaml." },
        RemovedKey { pointer: "/functionsFile", replacement: "Declare named typed Transforms under transforms, each with its source asset." },
        RemovedKey { pointer: "/deadlineSeconds", replacement: "Move deadlineSeconds to workflow.deadlineSeconds." },
        RemovedKey { pointer: "/start", replacement: "Move start to workflow.start." },
        RemovedKey { pointer: "/steps", replacement: "Move steps to workflow.steps and use Operation aliases." },
        RemovedKey { pointer: "/outcomes", replacement: "Move outcomes to workflow.outcomes." },
        RemovedKey { pointer: "/workflow/steps/*/*/arguments", replacement: "Use inputs with the Transform signature's named references." },
    ],
};

/// A project contains one finite Workflow and its reusable typed assets.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CoordinatorProject {
    /// The shared identity: project.id identifies this Workflow and project.version is a human release label.
    /// The optional project.label and project.description are for readers; they change neither stable identity nor behavior revision and have no execution or authorization effect.
    pub project: ProjectIdentity,
    /// References for revising a procedure with its original local installation.
    /// These do not grant access or select execution paths.
    #[serde(rename = "authoring")]
    _authoring: Option<planner::Authoring>,
    /// Generated local public product contracts imported at compile time; no runtime discovery occurs.
    #[serde(default)]
    contracts: BTreeMap<LocalId, ImportedContract>,
    /// Reusable named JSON Schemas, referenced with typeRef in whole-schema positions.
    #[serde(default)]
    types: BTreeMap<LocalId, Schema>,
    /// Named typed bounded pure computations over one object of named inputs.
    #[serde(default)]
    transforms: BTreeMap<LocalId, AuthoredTransform>,
    /// Local aliases for exact versioned host Operations and logical deployment connections.
    #[serde(default)]
    operations: BTreeMap<LocalId, AuthoredOperation>,
    /// The one finite acyclic Workflow graph this project defines.
    workflow: AuthoredWorkflow,
}

/// A whole JSON Schema or one compile-time schema reference. Schema keywords
/// retain their independently owned JSON Schema spelling.
#[derive(Debug, Deserialize)]
#[serde(transparent)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Schema(
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-foreign" = "json-schema-2020-12")))]
    ForeignValue,
);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ImportedContract {
    /// The producer of this generated public contract artifact.
    #[serde(rename = "type")]
    product: ContractProduct,
    /// A generated JSON artifact inside the project directory.
    source: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum ContractProduct {
    Breg,
    Messaging,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ActionReference {
    /// The local generated contract import that owns this definition.
    contract: LocalId,
    /// The exact definition ID within that generated contract.
    id: LocalId,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct RecordReference {
    /// The local generated BReg record schema import.
    contract: LocalId,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct TemplateReference {
    /// The local generated Messaging template contract import.
    contract: LocalId,
    /// The exact template ID in the imported contract.
    id: LocalId,
    /// The exact template version label, quoted when numeric.
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredOperation {
    /// One exact versioned host catalog contract.
    #[cfg_attr(feature = "schema", schemars(with = "Operation"))]
    uses: String,
    /// The logical deployment connection. It grants no authority.
    connection: LocalId,
    /// The reviewed two-subject question. Selectors and pins stay with the institution.
    #[serde(default)]
    evidence: Option<crate::evidence::Question>,
    /// An exact BReg Action specialization from one generated contract import.
    #[serde(default)]
    action: Option<ActionReference>,
    /// Limit BReg read replies to the imported record schema's API field names.
    /// Fields may be hidden by access policy, and their value types remain open.
    #[serde(default)]
    record: Option<RecordReference>,
    /// Fix a Messaging template version, its locales and its data schema.
    #[serde(default)]
    template: Option<TemplateReference>,
    /// The one service function `service.invoke-function/v1` calls. Required
    /// on, and accepted only on, that Operation. `check` matches it against
    /// the function the runtime connection binds; `rstack dev` also checks it
    /// against `service.yaml`. The runtime connection binds the host and
    /// credential, and the workflow supplies neither.
    #[serde(default)]
    service_function: Option<LocalId>,
    /// Marks a question that the owner of this procedure wrote, on
    /// `casework.submit-review-request/v1` only. The engine then sends the
    /// procedure and step it is for and the digest of its subject. The request
    /// names neither.
    #[serde(default)]
    own_work: bool,
    /// An optional typed response specialization for the bounded external GET
    /// or external command Operation, or the service function Operation.
    #[serde(default)]
    response_schema: Option<Schema>,
    /// `declared` keeps only the fields of a reply that `responseSchema` names,
    /// and drops the rest before a Transform or the case sees it. The whole
    /// reply may then have more than the bounded value limits allow. Every part
    /// of the schema has to name its fields.
    #[serde(default)]
    keep: Option<crate::kept::Keep>,
    /// The typed pure Transform that interprets an external command's provider
    /// response into an accepted result, a declared refusal or an uncertain
    /// outcome. Required on, and accepted only on, `external.command/v1` and
    /// `service.invoke-function/v1`.
    #[serde(default)]
    interpret: Option<LocalId>,
    /// Named bounded completion contracts; the host enforces their observation semantics.
    #[serde(default)]
    completions: BTreeMap<LocalId, AuthoredCompletion>,
    /// An optional human label; it changes neither stable identity nor behavior revision.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    label: Option<String>,
    /// An optional explanation for readers; it has no execution or authorization effect.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredCompletion {
    /// Repeats the accepted read under host-owned transport and credentials.
    BoundedPoll {
        /// The typed pure Transform that turns the saved command and response into an observation.
        interpret: LocalId,
        /// Seconds between pending observations; the host may impose a stricter minimum.
        interval_seconds:
            BoundedU32<{ crate::operations::MINIMUM_OBSERVATION_INTERVAL_SECONDS }, 86_400>,
    },
}
registry_platform_yaml::tagged_union!(AuthoredCompletion);

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredTransform {
    /// The pinned pure runtime; rhai has no clock, network, database or credential capability.
    runtime: TransformRuntime,
    /// A local reviewed source asset inside the project directory.
    source: String,
    /// One public source function taking exactly one named-input object.
    entrypoint: String,
    /// Named input schemas or references; every declared input is required exactly once.
    inputs: BTreeMap<LocalId, Schema>,
    /// The declared result schema or mapping; Transforms and the host enforce it.
    output: Schema,
    /// Optional narrowing of the bounded pure profile; omitted limits retain the default ceiling.
    #[serde(default)]
    limits: NarrowedLimits,
    /// An optional human label; it changes neither stable identity nor behavior revision.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    label: Option<String>,
    /// An optional explanation for readers; it has no execution or authorization effect.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum TransformRuntime {
    Rhai,
}

/// Omitted limits use the bounded pure default; explicit values only narrow it.
#[derive(Debug, Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct NarrowedLimits {
    /// Maximum interpreter operations, from 1 to the 100000-operation profile ceiling.
    #[serde(default)]
    operations: Option<BoundedU32<1, MAXIMUM_FUNCTION_OPERATIONS>>,
    /// Maximum nested calls, from 1 to the 32-level profile ceiling.
    #[serde(default)]
    call_levels: Option<BoundedU32<1, MAXIMUM_FUNCTION_CALL_LEVELS>>,
    /// Maximum expression nesting, from 1 to the 64-level profile ceiling.
    #[serde(default)]
    expression_depth: Option<BoundedU32<1, MAXIMUM_FUNCTION_EXPRESSION_DEPTH>>,
    /// Maximum string bytes, from 1 to the 16384-byte profile ceiling.
    #[serde(default)]
    string_bytes: Option<BoundedU32<1, MAXIMUM_FUNCTION_STRING_BYTES>>,
    /// Maximum array entries, from 1 to the 256-entry profile ceiling.
    #[serde(default)]
    array_items: Option<BoundedU32<1, MAXIMUM_FUNCTION_ARRAY_ITEMS>>,
    /// Maximum object entries, from 1 to the 256-entry profile ceiling.
    #[serde(default)]
    map_entries: Option<BoundedU32<1, MAXIMUM_FUNCTION_MAP_ENTRIES>>,
    /// Maximum source bytes, from 1 to the 65536-byte profile ceiling.
    #[serde(default)]
    source_bytes: Option<BoundedU32<1, MAXIMUM_FUNCTION_SOURCE_BYTES>>,
}
impl NarrowedLimits {
    fn effective(self) -> FunctionLimits {
        let defaults = FunctionLimits::default();
        FunctionLimits {
            operations: self
                .operations
                .map_or(defaults.operations, |v| u64::from(v.get())),
            call_levels: self
                .call_levels
                .map_or(defaults.call_levels, |v| v.get() as usize),
            expression_depth: self
                .expression_depth
                .map_or(defaults.expression_depth, |v| v.get() as usize),
            string_bytes: self
                .string_bytes
                .map_or(defaults.string_bytes, |v| v.get() as usize),
            array_items: self
                .array_items
                .map_or(defaults.array_items, |v| v.get() as usize),
            map_entries: self
                .map_entries
                .map_or(defaults.map_entries, |v| v.get() as usize),
            source_bytes: self
                .source_bytes
                .map_or(defaults.source_bytes, |v| v.get() as usize),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredWorkflow {
    /// Where the verified actor and party come from. Omit for service calls only.
    #[serde(default)]
    acting_for: Option<AuthoredActingFor>,
    /// Optional reviewed monthly starts keyed by stable trigger ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    calendar_triggers: BTreeMap<LocalId, AuthoredCalendarTrigger>,
    /// Optional authenticated product-event starts keyed by stable trigger ID.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    event_triggers: BTreeMap<LocalId, AuthoredEventTrigger>,
    /// The typed Workflow start input, or a mapping supplying the called Operation input.
    input: Schema,
    /// The field of the start by which the operators of this workflow know a case. Without it, a case has no reference.
    #[serde(default)]
    case_reference: Option<crate::case_reference::CaseReferenceField>,
    /// Maximum seconds from Run admission to expiry, from 1 to 31536000. Use exactly one of deadlineSeconds and limit.
    #[serde(default)]
    deadline_seconds: Option<BoundedU32<1, 31_536_000>>,
    /// Calendar days, months or years for the whole case, to the end of the last day. Use exactly one of deadlineSeconds and limit.
    #[serde(default)]
    limit: Option<RunLimit>,
    /// Named IANA time zone of the institution. Every limit in calendar days, months or years ends at midnight there.
    #[serde(default)]
    timezone: Option<String>,
    /// Elapsed seconds from Run admission before a waiting Run takes onDeadline.
    #[serde(default)]
    service_deadline_seconds: Option<BoundedU32<1, 31_535_999>>,
    /// Entry to a separate path for a Run still waiting at its service deadline.
    #[serde(default)]
    on_deadline: Option<LocalId>,
    /// First Step of an inline workflow. Omit when using a BPMN procedure.
    #[serde(default)]
    start: Option<LocalId>,
    /// Inline Steps keyed by stable ID. Use either start and steps or procedure and bindings.
    #[serde(default)]
    steps: Option<BTreeMap<LocalId, AuthoredStep>>,
    /// The project's executable BPMN 2.0 source file, procedure.bpmn.
    #[serde(default)]
    procedure: Option<String>,
    /// Identify the exact process used by the activity bindings.
    #[serde(default)]
    process_id: Option<String>,
    /// Named work over explicit BPMN steps, by placement identifier.
    #[serde(default)]
    activities: BTreeMap<LocalId, activities::Activity>,
    /// Prepared operator lists for follow-up work.
    #[serde(default)]
    work_lists: BTreeMap<LocalId, procedure::WorkList>,
    /// Work remaining at the outer run limit.
    #[serde(default)]
    deadline_follow_up: Option<procedure::Handover>,
    /// Typed data for each bound BPMN node, keyed by its stable identifier.
    #[serde(default)]
    bindings: Option<BTreeMap<LocalId, procedure::Binding>>,
    /// Named terminal result schemas used by finish Steps.
    outcomes: BTreeMap<LocalId, Schema>,
}

#[derive(Debug, Deserialize)]
#[serde(remote = "Self", rename_all = "kebab-case", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredActingFor {
    /// The verified starter acts for the party named in the input.
    Starter {
        /// Set `party.input` to a JSON Pointer to the party's canonical, non-nil UUID in the Workflow input.
        party: PartyInput,
    },
    /// The verified Session context supplies both the actor and the party.
    Context {},
}
registry_platform_yaml::tagged_union!(AuthoredActingFor);

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct PartyInput {
    /// JSON Pointer to the party's canonical UUID in the Workflow input.
    input: JsonPointer,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredCalendarTrigger {
    /// Five-field cron restricted to `MIN HOUR 1|L * *` in Version 1.
    cron: String,
    /// Named IANA timezone used to interpret the local month, day and time.
    timezone: String,
    /// Optional human label; it changes neither stable identity nor behavior revision.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    label: Option<String>,
    /// Optional explanation for readers; it has no execution or authorization effect.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredEventTrigger {
    /// Logical producer binding declared in runtime eventSources.
    source: LocalId,
    /// Exact producer event type accepted by this trigger.
    event_type: registry_platform_yaml::ExternalId,
    /// Exact producer data-schema identifier accepted by this trigger.
    data_schema: registry_platform_yaml::ExternalId,
    /// Schema for the complete authenticated event envelope before input mapping.
    event: Schema,
    /// Ordinary typed Mapping from the event envelope to Workflow start input.
    input: AuthoredMapping,
    /// An optional human label for this start; it changes neither stable identity nor behavior revision.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    label: Option<String>,
    /// An optional explanation of when this start fires; it has no execution or authorization effect.
    #[serde(default, deserialize_with = "optional_display_text")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum Reference {
    /// Reads the Workflow input.
    Input {
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Reads an earlier accepted call or completed wait on every incoming route.
    Step {
        /// The preceding accepted call or completed wait Step whose value is read.
        step: LocalId,
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Supplies one bounded literal JSON value.
    Literal {
        /// A literal JSON value; it remains subject to bounded value checks.
        value: ForeignValue,
    },
}
registry_platform_yaml::tagged_union!(Reference);

// Mirrors every `Reference` variant, docs included, plus `Fields`; change it with `Reference`.
#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum Member {
    /// Reads the Workflow input.
    Input {
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Reads an earlier accepted call or completed wait on every incoming route.
    Step {
        /// The preceding accepted call or completed wait Step whose value is read.
        step: LocalId,
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Supplies one bounded literal JSON value.
    Literal {
        /// A literal JSON value; it remains subject to bounded value checks.
        value: ForeignValue,
    },
    /// Builds a nested object member by member, never with a Transform.
    Fields {
        /// Object members built from typed references, literals or nested fields.
        fields: Fields,
    },
}
registry_platform_yaml::tagged_union!(Member);

#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredMapping {
    /// Computes a value with a declared typed pure Transform.
    Transform {
        /// A declared pure Transform called with an object of named inputs.
        transform: LocalId,
        /// Named input schemas or references; every declared input is required exactly once.
        inputs: BTreeMap<LocalId, Reference>,
    },
    /// Builds an object from named references, literals and nested fields.
    Fields {
        /// Object members built from typed references, literals or nested fields.
        fields: Fields,
    },
    /// Decides a choose step by comparing values: `matched` when the conditions hold, `unmatched` when they do not.
    Compare {
        /// One to sixteen conditions that must all hold; give exactly one of `all` or `any`. Conditions run in order and stop at the first that does not hold.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
        all: Option<Vec<AuthoredCondition>>,
        /// One to sixteen conditions of which one must hold; give exactly one of `all` or `any`. Conditions run in order and stop at the first that holds.
        #[serde(default)]
        #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 16)))]
        any: Option<Vec<AuthoredCondition>>,
    },
    /// Reads the Workflow input.
    Input {
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Reads an earlier accepted call or completed wait on every incoming route.
    Step {
        /// The preceding accepted call or completed wait Step whose value is read.
        step: LocalId,
        /// An optional RFC 6901 pointer; omit it to read the entire value.
        #[serde(default)]
        path: Option<JsonPointer>,
    },
    /// Supplies one bounded literal JSON value.
    Literal {
        /// A literal JSON value; it remains subject to bounded value checks.
        value: ForeignValue,
    },
}
registry_platform_yaml::tagged_union!(AuthoredMapping);

/// One reference and exactly one test of it.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredCondition {
    /// The value tested. Only `present` accepts a value that is missing or null; every other test fails the run on one.
    value: Reference,
    /// Holds when the value equals this string, number or boolean of the same kind.
    #[serde(default)]
    equals: Option<ForeignValue>,
    /// Holds when the value equals one of these strings, numbers or booleans, all of one kind.
    #[serde(default)]
    one_of: Option<Vec<ForeignValue>>,
    /// Holds when the value is below this number, or before this calendar date such as `2026-01-31` when the reference declares `format: date`.
    #[serde(default)]
    less: Option<ForeignValue>,
    /// Holds when the value is above this number, or after this calendar date such as `2026-01-31` when the reference declares `format: date`.
    #[serde(default)]
    greater: Option<ForeignValue>,
    /// `true` holds when the value exists and is not null; `false` holds when it is missing or null. Put `present: true` before a test on an optional value to guard it.
    #[serde(default)]
    present: Option<bool>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct AuthoredCompletionReference {
    /// The preceding accepted call or completed wait Step whose value is read.
    step: LocalId,
    /// One named completion on the referenced call Operation.
    name: LocalId,
}

#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
enum AuthoredStep {
    /// Waits until a computed RFC 3339 instant.
    WaitUntil {
        /// A mapping producing an RFC 3339 instant with an offset.
        wait_until: AuthoredMapping,
        /// The next Step on the successful completion route.
        next: LocalId,
        /// An optional human label; it changes neither stable identity nor behavior revision.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        label: Option<String>,
        /// An optional explanation for readers; it has no execution or authorization effect.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        description: Option<String>,
    },
    /// Observes one named completion of an earlier accepted call.
    WaitFor {
        /// A preceding accepted call Step and one named Operation completion.
        completion: AuthoredCompletionReference,
        /// Maximum seconds to wait; it must be shorter than the Workflow deadline.
        #[serde(rename = "timeoutSeconds")]
        #[cfg_attr(feature = "schema", schemars(with = "procedure::Timeout"))]
        time: procedure::WaitTime,
        /// The next Step on the successful completion route.
        next: LocalId,
        /// An optional Step taken when this wait expires; no completion value is available there.
        #[serde(default)]
        on_timeout: Option<LocalId>,
        /// An optional Step taken after authorized cancellation while waiting; no completion value is available there.
        #[serde(default)]
        on_cancel: Option<LocalId>,
        /// The earlier wait for the same review request that stores this answer. Later steps read it there.
        #[serde(default)]
        result_of: Option<LocalId>,
        /// An optional human label; it changes neither stable identity nor behavior revision.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        label: Option<String>,
        /// An optional explanation for readers; it has no execution or authorization effect.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        description: Option<String>,
    },
    /// Calls one resolved Operation alias under the current connection authority.
    Call {
        /// One local Operation alias declared under operations.
        operation: LocalId,
        /// Call as the service by default. A party call requires workflow.actingFor.
        #[serde(rename = "as", default)]
        call_as: CallAs,
        /// The typed Workflow start input, or a mapping supplying the called Operation input.
        input: AuthoredMapping,
        /// The next Step on the successful completion route.
        next: LocalId,
        /// A separate Step taken only after a read or evaluation exhausts
        /// retries for a definite availability failure. It receives no Step
        /// output; the bounded category remains run status.
        #[serde(default)]
        on_failure: Option<LocalId>,
        /// A separate Step for a declared business refusal or a party call's mandate-not-held.
        /// Without it the run fails with product-refused or mandate-not-held, respectively.
        #[serde(default)]
        on_declared_refusal: Option<LocalId>,
        /// On a review withdrawal, the wait for that request. If the office answered first, its answer is stored as the result of that wait and the run continues at the wait's next Step.
        #[serde(default)]
        result_of: Option<LocalId>,
        /// An optional human label; it changes neither stable identity nor behavior revision.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        label: Option<String>,
        /// An optional explanation for readers; it has no execution or authorization effect.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        description: Option<String>,
    },
    /// Selects one explicit graph edge by a typed case label.
    Choose {
        /// A typed mapping producing one of the declared case labels.
        choose: AuthoredMapping,
        /// Explicit label-to-Step edges; no implicit fall-through exists.
        cases: BTreeMap<LocalId, LocalId>,
        /// The everyday case for readers and diagram tools; it has no execution or revision effect.
        #[serde(default)]
        expected: Option<LocalId>,
        /// An optional human label; it changes neither stable identity nor behavior revision.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        label: Option<String>,
        /// An optional explanation for readers; it has no execution or authorization effect.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        description: Option<String>,
    },
    /// Finishes with one declared typed outcome.
    Finish {
        /// One declared terminal outcome name.
        outcome: LocalId,
        /// The declared result schema or mapping; Transforms and the host enforce it.
        #[serde(default)]
        output: Option<AuthoredMapping>,
        /// What this ending means for the person whose case it is. It never
        /// changes what a run does and is no proof of a decision.
        #[serde(default)]
        meaning: Option<Meaning>,
        /// An optional human label; it changes neither stable identity nor behavior revision.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        label: Option<String>,
        /// An optional explanation for readers; it has no execution or authorization effect.
        #[serde(default, deserialize_with = "optional_display_text")]
        #[cfg_attr(feature = "schema", schemars(with = "Option<DisplayText>"))]
        description: Option<String>,
    },
}
registry_platform_yaml::tagged_union!(AuthoredStep);

impl AuthoredStep {
    fn label(&self) -> Option<&str> {
        match self {
            Self::WaitUntil { label, .. }
            | Self::WaitFor { label, .. }
            | Self::Call { label, .. }
            | Self::Choose { label, .. }
            | Self::Finish { label, .. } => label.as_deref(),
        }
    }
}

/// The members of a declarative object mapping. Check bounds the whole
/// mapping to 64 members across 4 levels.
#[derive(Debug, Deserialize)]
struct Fields(BTreeMap<FieldName, Member>);
#[cfg(feature = "schema")]
impl schemars::JsonSchema for Fields {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "Fields".into()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        let mut schema =
            <BTreeMap<FieldName, Member> as schemars::JsonSchema>::json_schema(generator);
        let field = generator.subschema_for::<FieldName>();
        let external = generator.subschema_for::<registry_platform_yaml::ExternalId>();
        schema.insert("propertyNames".into(), json!({"allOf":[external,field]}));
        schema.insert("maxProperties".into(), json!(64));
        schema.insert(
            "description".into(),
            json!("Object members built from one typed reference, literal or nested fields mapping each. A mapping nests at most 4 levels deep and holds at most 64 members across its levels."),
        );
        schema
    }
}

/// A member name a fields mapping writes.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
struct FieldName(String);

impl<'de> Deserialize<'de> for FieldName {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        if crate::definition::valid_field_name(&name) {
            Ok(Self(name))
        } else {
            Err(Invalid::expected(
                "a field name of 1 to 64 ASCII letters, digits, hyphens or underscores, starting with a letter",
                "Name the member the operation input or outcome declares.",
            )
            .into_error())
        }
    }
}

/// An RFC 6901 JSON Pointer below the root of the referenced value.
#[derive(Debug)]
struct JsonPointer(String);

impl<'de> Deserialize<'de> for JsonPointer {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        if crate::definition::valid_pointer(&text) {
            Ok(Self(text))
        } else {
            Err(Invalid::expected(
                "a JSON Pointer of at most 256 characters, such as /member/0",
                "Start the path with /, write ~0 for ~ and ~1 for / inside a member name, or omit path to use the whole value.",
            )
            .into_error())
        }
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for FieldName {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "FieldName".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "pattern": "^[A-Za-z][A-Za-z0-9_-]{0,63}$",
            "description": "A member name a fields mapping writes."
        })
    }
}

#[cfg(feature = "schema")]
impl schemars::JsonSchema for JsonPointer {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "JsonPointer".into()
    }

    fn json_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
        schemars::json_schema!({
            "type": "string",
            "maxLength": crate::definition::MAXIMUM_PATH_CHARS,
            "pattern": "^/([^~]|~[01])*$",
            "description": "An RFC 6901 JSON Pointer into the referenced value, such as /member/0. Omit path to use the whole value."
        })
    }
}

impl From<Reference> for definition::Reference {
    fn from(reference: Reference) -> Self {
        match reference {
            Reference::Input { path } => Self::Input {
                path: path.map(|p| p.0),
            },
            Reference::Step { step, path } => Self::Step {
                step: step.into_string(),
                path: path.map(|p| p.0),
            },
            Reference::Literal { value } => Self::Literal {
                value: value.into_value(),
            },
        }
    }
}
impl From<Fields> for BTreeMap<String, definition::Member> {
    fn from(fields: Fields) -> Self {
        fields
            .0
            .into_iter()
            .map(|(name, member)| (name.0, member.into()))
            .collect()
    }
}
impl From<Member> for definition::Member {
    fn from(member: Member) -> Self {
        let reference = match member {
            Member::Fields { fields } => {
                return Self::Fields(definition::Fields {
                    kind: definition::FieldsTag::Fields,
                    fields: fields.into(),
                })
            }
            Member::Input { path } => Reference::Input { path },
            Member::Step { step, path } => Reference::Step { step, path },
            Member::Literal { value } => Reference::Literal { value },
        };
        Self::Reference(reference.into())
    }
}
impl From<AuthoredCondition> for crate::compare::Condition {
    fn from(condition: AuthoredCondition) -> Self {
        Self {
            value: condition.value.into(),
            equals: condition.equals.map(ForeignValue::into_value),
            one_of: condition
                .one_of
                .map(|list| list.into_iter().map(ForeignValue::into_value).collect()),
            less: condition.less.map(ForeignValue::into_value),
            greater: condition.greater.map(ForeignValue::into_value),
            present: condition.present,
        }
    }
}
impl From<AuthoredMapping> for Mapping {
    fn from(mapping: AuthoredMapping) -> Self {
        let reference = match mapping {
            AuthoredMapping::Transform { transform, inputs } => {
                return Self::Function {
                    function: transform.into_string(),
                    inputs: inputs
                        .into_iter()
                        .map(|(id, reference)| (id.into_string(), reference.into()))
                        .collect(),
                }
            }
            AuthoredMapping::Fields { fields } => {
                return Self::Fields {
                    fields: fields.into(),
                }
            }
            AuthoredMapping::Compare { all, any } => {
                let conditions = |list: Option<Vec<AuthoredCondition>>| {
                    list.map(|list| list.into_iter().map(Into::into).collect())
                };
                return Self::Compare {
                    compare: crate::compare::Compare {
                        all: conditions(all),
                        any: conditions(any),
                    },
                };
            }
            AuthoredMapping::Input { path } => Reference::Input { path },
            AuthoredMapping::Step { step, path } => Reference::Step { step, path },
            AuthoredMapping::Literal { value } => Reference::Literal { value },
        };
        Self::Reference(reference.into())
    }
}

pub(crate) fn asset_path(root: &Path, asset: &str) -> Result<std::path::PathBuf> {
    let relative = Path::new(asset);
    if asset.is_empty()
        || relative.is_absolute()
        || relative
            .components()
            .any(|part| !matches!(part, Component::Normal(_)))
    {
        return Err(CoordinatorError::new(
            "definition.asset",
            "the asset must be a relative path inside this project",
        )
        .suggest(
            "Use a regular project asset with a relative path and no parent-directory segments.",
        ));
    }
    let root = root.canonicalize().map_err(|_| {
        CoordinatorError::new("definition.read", "the project root is unavailable").with_exit(3)
    })?;
    let candidate = root.join(relative).canonicalize().map_err(|_| {
        CoordinatorError::new("definition.read", "the project asset is unavailable")
            .with_exit(3)
            .suggest(
                "Restore the named generated contract or Transform source asset inside the project.",
            )
    })?;
    if !candidate.starts_with(&root) || !candidate.is_file() {
        return Err(CoordinatorError::new(
            "definition.asset",
            "the asset escapes the project or is not a regular file",
        )
        .suggest("Keep the named regular asset within the project directory."));
    }
    Ok(candidate)
}

/// The shared reader preserves field paths and positions before compilation.
pub fn parse_project(path: &Path, bytes: impl AsRef<[u8]>) -> Result<(Workflow, Document)> {
    parse_source(path, bytes.as_ref(), None)
}

pub(crate) const CANDIDATE_SOURCE: &str = "functions.rhai";

#[derive(Clone, Copy)]
pub(crate) enum CandidateBpmn<'a> {
    Draft(&'a str),
    Executable(&'a str),
}

#[derive(Clone, Copy)]
pub(crate) struct CandidateInputs<'a> {
    pub bpmn: CandidateBpmn<'a>,
    pub transforms: Option<&'a str>,
    pub contracts: &'a BTreeMap<String, Vec<u8>>,
}

pub(crate) fn parse_candidate(
    bytes: &[u8],
    candidate: CandidateInputs<'_>,
) -> Result<(Workflow, Document)> {
    if candidate
        .transforms
        .is_some_and(|source| source.len() > MAXIMUM_FUNCTION_SOURCE_BYTES as usize)
    {
        return Err(CoordinatorError::new(
            "transform.source-limit",
            "The procedure exceeds the Transform source limit.",
        )
        .at(CANDIDATE_SOURCE, "")
        .suggest(format!(
            "Reduce the source to at most {MAXIMUM_FUNCTION_SOURCE_BYTES} bytes."
        )));
    }
    let (flow, document) = parse_source(Path::new("workflow.yaml"), bytes, Some(candidate))?;
    // A plain completion can accept a fixture's terminal value or timeout.
    // A report must interpret observations against the saved command. An answer
    // is bound to its request, subject and policy by the review contract.
    for (id, step) in &flow.steps {
        // The graph reader separates a reminder's conditional branch from
        // the main steps. An ordinary send is outside this planning contract.
        if matches!(step, Step::Call { call, .. }
            if call.operation == Operation::SubmitMessage)
        {
            return Err(CoordinatorError::new(
                "procedure.source",
                "A decision reminder cannot be a step on the main route.",
            )
            .at("workflow.yaml", format!("/workflow/bindings/{id}"))
            .suggest("Choose a reminder on the decision wait instead."));
        }
        if matches!(step, Step::Call { call, .. }
            if call.operation == Operation::InvokeBregAction)
            && !flow.unchanged_records.contains_key(id)
        {
            return Err(CoordinatorError::new(
                "procedure.source",
                "A disposition action needs ifUnchanged naming the reviewed record read.",
            )
            .at("workflow.yaml", format!("/workflow/bindings/{id}"))
            .suggest("Bind ifUnchanged to the BReg record read whose revision was reviewed."));
        }
        if let Step::WaitFor { wait_for, .. } = step {
            let answer = flow.completion_cutoffs.contains(id)
                && matches!(
                    flow.steps.get(&wait_for.step),
                    Some(Step::Call { call, .. })
                        if call.operation == crate::protocol::Operation::SubmitReviewRequest
                );
            if !answer && !flow.observation_checks.contains_key(&wait_for.step) {
                return Err(CoordinatorError::new(
                    "procedure.source",
                    "The wait needs a report check.",
                )
                .at("workflow.yaml", format!("/workflow/bindings/{id}"))
                .suggest("Group the read, wait and result in a check-report activity."));
            }
        }
    }
    Ok((flow, document))
}

fn parse_source(
    path: &Path,
    bytes: &[u8],
    candidate: Option<CandidateInputs<'_>>,
) -> Result<(Workflow, Document)> {
    let mut expressions = AuthoredExpressions;
    let mut document = Reader::new(path.to_string_lossy())
        .with_hook(&mut expressions)
        .read(bytes, &Expect::new(&[FORMAT, planner::DRAFT_FORMAT]))
        .map_err(CoordinatorError::from_report)?;
    if document.envelope().kind == planner::DRAFT_FORMAT.kind
        || document.root().pointer("/draft").is_some()
    {
        return Err(CoordinatorError::new(
            "procedure.draft",
            "An unfinished procedure cannot be executed or packaged.",
        )
        .at(path, "/draft")
        .suggest("Reopen the parent installation to continue editing. Only a checked workflow can be packaged."));
    }
    let mut project: CoordinatorProject = document.decode().map_err(|mut report| {
        for finding in report.diagnostics_mut() {
            match (finding.path.as_str(), finding.code.as_str()) {
                ("/workflow/actingFor/type", "config.unknown-variant") => {
                    finding.code = "coordinator.acting-for.unverified-source".into();
                    finding.message = "Only the verified starter or a signed Session context can supply the actor.".into();
                    finding.suggested_action = "Set type to starter with party.input, or to context.".into();
                }
                ("/workflow/actingFor/actor", "config.unknown-key") => {
                    finding.code = "coordinator.acting-for.unverified-source".into();
                    finding.message = "The actor cannot come from Workflow input.".into();
                    finding.suggested_action = "Remove actor. The verified starter or Session context supplies it.".into();
                }
                (path, "config.unknown-key") if misplaced_limit(path) => {
                    finding.message = "Only a wait for an office's decision, drawn in procedure.bpmn, can end on a calendar date.".into();
                    finding.suggested_action = "Remove limit and give this step a time in seconds, or in days of 24 hours such as P14D in procedure.bpmn. For a calendar date, draw the wait in procedure.bpmn and bind it with type: wait-for and cutoff: completedAt.".into();
                }
                _ => {}
            }
        }
        CoordinatorError::from_report(report)
    })?;
    // An in-memory candidate has no project directory. Accept only the verified
    // BReg action contracts and Transform source supplied by the planner.
    if let Some(source) = &candidate {
        if project.contracts.len() > 16
            || project.contracts.values().any(|contract| {
                !matches!(contract.product, ContractProduct::Breg)
                    || !source.contracts.contains_key(&contract.source)
            })
            || project.transforms.is_empty() != source.transforms.is_none()
            || project
                .transforms
                .values()
                .any(|t| t.source != CANDIDATE_SOURCE)
            || project
                .workflow
                .activities
                .values()
                .any(activities::Activity::uses_pack)
            || project.workflow.acting_for.is_some()
            || !project.workflow.calendar_triggers.is_empty()
            || project.workflow.event_triggers.len() != 1
            || project.operations.is_empty()
            || project
                .operations
                .values()
                .any(|operation| match operation.uses.as_str() {
                    "external.get/v1" => operation.response_schema.is_none(),
                    // These built-in contracts need no files from a project.
                    "breg.read-record/v1"
                    | "casework.submit-review-request/v1"
                    | "messaging.submit-message/v1" => false,
                    "breg.invoke-action/v1" => {
                        operation.action.is_none()
                            || operation.record.is_some()
                            || operation.template.is_some()
                            || operation.response_schema.is_some()
                            || operation.interpret.is_some()
                            || !operation.completions.is_empty()
                    }
                    "service.invoke-function/v1" => {
                        operation.service_function.is_none()
                            || operation.response_schema.is_none()
                            || operation.interpret.is_none()
                            || operation.action.is_some()
                            || operation.record.is_some()
                            || operation.template.is_some()
                            || !operation.completions.is_empty()
                    }
                    _ => true,
                })
        {
            return Err(CoordinatorError::new(
                "procedure.source",
                "Choose one event and use supported reads, office requests, conditional reminders and pinned disposition actions.",
            )
            .at(path, "/workflow")
            .suggest(
                "Choose reads with response schemas and use only the supplied Transform source and pinned BReg action contracts.",
            ));
        }
    }
    if !project.workflow.activities.is_empty() && project.workflow.process_id.is_none() {
        return Err(positioned(
            &document,
            CoordinatorError::new(
                "procedure.activity",
                "Activity bindings need a process identifier.",
            )
            .at("workflow.yaml", "/workflow/activities")
            .suggest("Set processId to the id of the process in procedure.bpmn."),
        ));
    }
    let graph = procedure::graph(
        &mut project.workflow,
        path,
        candidate.map(|source| source.bpmn),
    )
    .map_err(|error| positioned(&document, error))?;
    let mut diagnostics = project_integrity_diagnostics(&project, &graph, &mut document);
    let mut workflow = match compile(project, graph, path, candidate, &document) {
        Ok(workflow) => {
            if !diagnostics.is_empty() {
                return Err(CoordinatorError::from_report(
                    document.report_with(diagnostics),
                ));
            }
            workflow
        }
        Err(error) => {
            let error = positioned(&document, error);
            let exit = error.exit_code;
            diagnostics.extend(error.report().into_diagnostics());
            let report = document.report_with(diagnostics);
            return Err(CoordinatorError::from_report(report).with_exit(exit));
        }
    };
    workflow.references.extend(reference_sites(&document));
    for name in crate::read_in_force::steps_that_may_be_ambiguous(&workflow) {
        let pointer = format!(
            "{}/{}/input",
            step_path(&document),
            registry_platform_yaml::escape_pointer_segment(name)
        );
        let warning = document.diagnostic_at_value(
            Severity::Warning,
            "coordinator.read-in-force.may-be-ambiguous",
            &pointer,
            "The register allows two records in force for this subject on one date, so this read can hold the run.",
            "Add a temporal-non-overlap constraint over these subject fields in BReg, or name every field the constraint is scoped by.",
        );
        document.push_warning(warning);
    }
    Ok((workflow, document))
}

/// A limit written on a step that cannot take one: the shared reader only
/// says that the key is unknown.
fn misplaced_limit(path: &str) -> bool {
    path.strip_prefix("/workflow/steps/")
        .or_else(|| path.strip_prefix("/workflow/bindings/"))
        .and_then(|path| path.split_once('/'))
        .is_some_and(|(_, member)| member == "limit")
}

pub(crate) fn step_path(document: &Document) -> &'static str {
    if document.root().pointer("/workflow/bindings").is_some() {
        "/workflow/bindings"
    } else {
        "/workflow/steps"
    }
}

fn map_ids<T>(base: &str, values: &BTreeMap<LocalId, T>) -> Vec<(String, String)> {
    values
        .keys()
        .map(|id| {
            let id = id.as_str().to_owned();
            let pointer = format!(
                "{base}/{}",
                registry_platform_yaml::escape_pointer_segment(&id)
            );
            (id, pointer)
        })
        .collect()
}
fn collisions(document: &Document, code: &str, values: &[(String, String)]) -> Vec<Diagnostic> {
    let entries = values
        .iter()
        .map(|(id, pointer)| AuthoredId::at_key(id, pointer))
        .collect::<Vec<_>>();
    local_id_collision_diagnostics(document, code, &entries)
}

fn project_integrity_diagnostics(
    project: &CoordinatorProject,
    graph: &procedure::Graph,
    document: &mut Document,
) -> Vec<Diagnostic> {
    fn warnings(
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

    let mut errors = Vec::new();
    for (code, values) in [
        (
            "coordinator.project.contract-id-collision",
            map_ids("/contracts", &project.contracts),
        ),
        (
            "coordinator.project.type-id-collision",
            map_ids("/types", &project.types),
        ),
        (
            "coordinator.project.transform-id-collision",
            map_ids("/transforms", &project.transforms),
        ),
        (
            "coordinator.project.operation-id-collision",
            map_ids("/operations", &project.operations),
        ),
        (
            "coordinator.project.activity-id-collision",
            map_ids("/workflow/activities", &project.workflow.activities),
        ),
        (
            "coordinator.project.work-list-id-collision",
            map_ids("/workflow/workLists", &project.workflow.work_lists),
        ),
        (
            "coordinator.project.calendar-trigger-id-collision",
            map_ids(
                "/workflow/calendarTriggers",
                &project.workflow.calendar_triggers,
            ),
        ),
        (
            "coordinator.project.event-trigger-id-collision",
            map_ids("/workflow/eventTriggers", &project.workflow.event_triggers),
        ),
        (
            "coordinator.project.step-id-collision",
            map_ids(step_path(document), &graph.steps),
        ),
        (
            "coordinator.project.outcome-id-collision",
            map_ids("/workflow/outcomes", &project.workflow.outcomes),
        ),
    ] {
        errors.extend(collisions(document, code, &values));
    }
    for (id, operation) in &project.operations {
        errors.extend(collisions(
            document,
            "coordinator.project.completion-id-collision",
            &map_ids(
                &format!(
                    "/operations/{}/completions",
                    registry_platform_yaml::escape_pointer_segment(id.as_str())
                ),
                &operation.completions,
            ),
        ));
    }
    for (id, function) in &project.transforms {
        errors.extend(collisions(
            document,
            "coordinator.project.transform-input-id-collision",
            &map_ids(
                &format!(
                    "/transforms/{}/inputs",
                    registry_platform_yaml::escape_pointer_segment(id.as_str())
                ),
                &function.inputs,
            ),
        ));
    }
    for (id, step) in &graph.steps {
        if let AuthoredStep::Choose {
            cases, expected, ..
        } = step
        {
            if let Some(expected) = expected
                .as_ref()
                .filter(|label| !cases.contains_key(*label))
            {
                errors.push(document.diagnostic_at_value(
                    Severity::Error,
                    "coordinator.definition.expected-case",
                    &format!("{}/{}/expected", step_path(document), id.as_str()),
                    &format!(
                        "expected case {} is not declared in this step's cases",
                        expected.as_str()
                    ),
                    &format!(
                        "Name one of this step's cases ({}), or omit expected.",
                        definition::listed(cases.keys().map(LocalId::as_str))
                    ),
                ));
            }
            errors.extend(collisions(
                document,
                "coordinator.project.choose-case-id-collision",
                &map_ids(
                    &format!(
                        "{}/{}/cases",
                        step_path(document),
                        registry_platform_yaml::escape_pointer_segment(id.as_str())
                    ),
                    cases,
                ),
            ));
        }
    }

    let groups = [
        (
            "coordinator.project.duplicate-transform-label",
            "transforms",
            project
                .transforms
                .iter()
                .filter_map(|(id, item)| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/transforms/{}/label",
                            registry_platform_yaml::escape_pointer_segment(id.as_str())
                        );
                        (id.as_str().to_owned(), label.clone(), pointer)
                    })
                })
                .collect::<Vec<_>>(),
        ),
        (
            "coordinator.project.duplicate-operation-label",
            "operations",
            project
                .operations
                .iter()
                .filter_map(|(id, item)| {
                    item.label.as_ref().map(|label| {
                        let pointer = format!(
                            "/operations/{}/label",
                            registry_platform_yaml::escape_pointer_segment(id.as_str())
                        );
                        (id.as_str().to_owned(), label.clone(), pointer)
                    })
                })
                .collect(),
        ),
        (
            "coordinator.project.duplicate-step-label",
            "workflow steps",
            graph
                .steps
                .iter()
                .filter_map(|(id, item)| {
                    item.label().map(|label| {
                        let id_segment =
                            registry_platform_yaml::escape_pointer_segment(id.as_str());
                        let pointer = if project.workflow.procedure.is_some() {
                            format!("/workflow/bindings/{id_segment}")
                        } else {
                            format!("/workflow/steps/{id_segment}/label")
                        };
                        (id.as_str().to_owned(), label.to_owned(), pointer)
                    })
                })
                .collect(),
        ),
    ];
    let mut found_warnings = Vec::new();
    for (code, kind, values) in &groups {
        found_warnings.extend(warnings(document, code, kind, values));
    }
    for mut warning in found_warnings {
        if project.workflow.procedure.is_some()
            && warning.code == "coordinator.project.duplicate-step-label"
        {
            warning.suggested_action =
                "Give the two bound nodes distinct names in procedure.bpmn.".into();
        }
        document.push_warning(warning);
    }
    errors
}

/// Operation identifiers as a comma-separated list ending in "or".
fn join_alternatives(operations: &[Operation]) -> String {
    let names: Vec<&str> = operations
        .iter()
        .map(|operation| operation.as_str())
        .collect();
    match names.split_last() {
        Some((last, rest)) if !rest.is_empty() => format!("{} or {last}", rest.join(", ")),
        Some((only, _)) => (*only).to_string(),
        None => String::new(),
    }
}

fn compile(
    project: CoordinatorProject,
    mut graph: procedure::Graph,
    path: &Path,
    candidate: Option<CandidateInputs<'_>>,
    document: &Document,
) -> Result<Workflow> {
    let root = path.parent().unwrap_or_else(|| Path::new("."));
    let mut imported = BTreeMap::new();
    for (id, contract) in project.contracts {
        let bytes = if let Some(supplied) = candidate {
            supplied
                .contracts
                .get(&contract.source)
                .cloned()
                .ok_or_else(|| {
                    CoordinatorError::new(
                        "procedure.source",
                        "The candidate refers to an unverified contract import.",
                    )
                    .at("workflow.yaml", format!("/contracts/{id}/source"))
                    .suggest("Use only pinned BReg action contracts from the installed service.")
                })?
        } else {
            let asset = asset_path(root, &contract.source)
                .map_err(|error| error.at("workflow.yaml", format!("/contracts/{id}/source")))?;
            definition::read_bytes(&asset, 1_048_576)
                .map_err(|error| error.at("workflow.yaml", format!("/contracts/{id}/source")))?
        };
        if bytes.len() > 1_048_576 {
            return Err(schema_error(
                format!("/contracts/{id}/source"),
                "the imported contract exceeds its byte bound",
            ));
        }
        let value = registry_platform_canonical_json::parse_json_strict(&bytes).map_err(|_| {
            schema_error(
                format!("/contracts/{id}/source"),
                "the generated contract must be strict JSON",
            )
        })?;
        let is_breg_actions = value.get("apiVersion").and_then(Value::as_str)
            == Some("id.registrystack.org/formats/breg/action-contracts/v1")
            && value.get("kind").and_then(Value::as_str) == Some("BRegActionContracts");
        let matches_product = if candidate.is_some() {
            matches!(contract.product, ContractProduct::Breg) && is_breg_actions
        } else {
            match contract.product {
                ContractProduct::Breg => {
                    crate::contracts::is_breg_record_schema(&value) || is_breg_actions
                }
                ContractProduct::Messaging => {
                    crate::contracts::is_messaging_template_export(&value)
                }
            }
        };
        if !matches_product {
            return Err(CoordinatorError::new(
                "coordinator.operation.contract-invalid",
                "select a generated contract from the declared product: a BReg Action export or record schema, or a Messaging template export",
            ).at("workflow.yaml", format!("/contracts/{id}/source")));
        }
        imported.insert(id.into_string(), value);
    }
    let raw_types = project
        .types
        .into_iter()
        .map(|(id, schema)| (id.into_string(), schema.0.into_value()))
        .collect::<BTreeMap<_, _>>();
    let mut operations = BTreeMap::new();
    let mut authored_completions = BTreeMap::new();
    let mut command_interpreters = BTreeMap::new();
    for (id, operation) in project.operations {
        let id = id.into_string();
        let uses = Operation::from_catalog_id(&operation.uses).ok_or_else(|| {
            schema_error(
                format!("/operations/{id}/uses"),
                "uses must name an exact versioned host catalog Operation",
            )
        })?;
        if (uses == Operation::RequestEvidence) != operation.evidence.is_some()
            || operation
                .evidence
                .as_ref()
                .is_some_and(|question| !question.valid())
        {
            return Err(schema_error(format!("/operations/{id}/evidence"),
                "select one reviewed question with two distinct subject roles only on evidence.request-and-verify/v1"));
        }
        if let Some(action) = &operation.action {
            if uses != Operation::InvokeBregAction && !uses.takes_proposal_action() {
                return Err(schema_error(
                    format!("/operations/{id}/action"),
                    "only BReg Action and Proposal operations accept an Action contract selection",
                ));
            }
            let export = imported.get(action.contract.as_str()).ok_or_else(|| {
                schema_error(
                    format!("/operations/{id}/action/contract"),
                    "select a declared local contract import",
                )
            })?;
            if let Some(entries) = export.get("actions").and_then(Value::as_array) {
                if entries
                    .iter()
                    .filter(|entry| {
                        entry.get("id").and_then(Value::as_str) == Some(action.id.as_str())
                    })
                    .count()
                    != 1
                {
                    return Err(schema_error(
                        format!("/operations/{id}/action/id"),
                        "select exactly one Action ID from the imported contract",
                    ));
                }
            }
        }
        for (selected, expected, field) in [
            (
                operation.record.as_ref().map(|value| &value.contract),
                &[
                    Operation::ReadRecord,
                    Operation::ReadRecordV2,
                    Operation::LookupRecord,
                    Operation::ReadInForce,
                ][..],
                "record",
            ),
            (
                operation.template.as_ref().map(|value| &value.contract),
                &[Operation::SubmitMessage][..],
                "template",
            ),
        ] {
            if let Some(selected) = selected {
                if !expected.contains(&uses) {
                    return Err(schema_error(
                        format!("/operations/{id}/{field}"),
                        &format!(
                            "only {} {} a {field} contract selection",
                            join_alternatives(expected),
                            if expected.len() == 1 {
                                "accepts"
                            } else {
                                "accept"
                            }
                        ),
                    ));
                }
                if !imported.contains_key(selected.as_str()) {
                    return Err(schema_error(
                        format!("/operations/{id}/{field}/contract"),
                        "select a declared local contract import",
                    ));
                }
            }
        }
        let contract_field = operation.action.as_ref().map_or_else(
            || format!("/operations/{id}/action"),
            |action| format!("/contracts/{}/source", action.contract),
        );
        let contract_field = if operation.record.is_some() || uses == Operation::ReadInForce {
            format!("/operations/{id}/record")
        } else if operation.template.is_some() {
            format!("/operations/{id}/template")
        } else {
            contract_field
        };
        let action = operation
            .action
            .map(|action| json!({"contract":action.contract.as_str(),"id":action.id.as_str()}));
        let record = operation
            .record
            .map(|record| json!({"contract":record.contract.as_str()}));
        let template = operation.template.map(|template| json!({"contract":template.contract.as_str(),"id":template.id.as_str(),"version":template.version}));
        let contract = crate::contracts::resolve_operation(
            uses,
            action.as_ref(),
            record.as_ref(),
            template.as_ref(),
            &imported,
        )
        .map_err(|error| error.at("workflow.yaml", contract_field))?;
        match (
            uses == Operation::InvokeServiceFunction,
            &operation.service_function,
        ) {
            (true, None) => {
                return Err(schema_error(
                    format!("/operations/{id}/serviceFunction"),
                    "service.invoke-function/v1 requires serviceFunction: the one function this Operation calls, which its runtime connection must bind",
                ));
            }
            (false, Some(_)) => {
                return Err(schema_error(
                    format!("/operations/{id}/serviceFunction"),
                    "only service.invoke-function/v1 accepts a serviceFunction",
                ));
            }
            _ => {}
        }
        if operation.own_work && uses != Operation::SubmitReviewRequest {
            return Err(schema_error(
                format!("/operations/{id}/ownWork"),
                "only casework.submit-review-request/v1 accepts ownWork",
            ));
        }
        if operation.response_schema.is_some()
            && !matches!(
                uses,
                Operation::ExternalGet
                    | Operation::ExternalCommand
                    | Operation::InvokeServiceFunction
            )
        {
            return Err(schema_error(
                format!("/operations/{id}/responseSchema"),
                "only the bounded external GET, external command and service function profiles accept a response specialization",
            ));
        }
        match (uses.interprets_response(), operation.interpret) {
            (true, Some(interpret)) => {
                command_interpreters.insert(id.clone(), interpret);
            }
            (true, None) => {
                return Err(schema_error(
                    format!("/operations/{id}/interpret"),
                    &format!("{} requires interpret: the Transform that turns the provider response into an accepted result, a declared refusal or an uncertain outcome", uses.as_str()),
                ));
            }
            (false, Some(_)) => {
                return Err(schema_error(
                    format!("/operations/{id}/interpret"),
                    "only external.command/v1 and service.invoke-function/v1 accept an interpretation Transform",
                ));
            }
            (false, None) => {}
        }
        let mut completions = BTreeMap::new();
        if uses == Operation::SubmitReviewRequest {
            let output = crate::contracts::casework_completion_schema().clone();
            completions.insert(
                "result".into(),
                CompletionDefinition {
                    kind: CompletionKind::CaseworkResult {},
                    output,
                    revision: String::new(),
                },
            );
        }
        if let Some(output) = contract.completion.clone() {
            completions.insert(
                "proposal".into(),
                CompletionDefinition {
                    kind: CompletionKind::BregProposal {},
                    output,
                    revision: String::new(),
                },
            );
        }
        if uses.follows_collection() {
            completions.insert(
                "collection".into(),
                CompletionDefinition {
                    kind: CompletionKind::PaymentCollection {},
                    output: crate::contracts::payment_completion_schema().clone(),
                    revision: String::new(),
                },
            );
        }
        if uses.follows_disbursement() {
            completions.insert(
                "disbursement".into(),
                CompletionDefinition {
                    kind: CompletionKind::PaymentDisbursement {},
                    output: crate::contracts::payment_disbursement_completion_schema().clone(),
                    revision: String::new(),
                },
            );
        }
        authored_completions.insert(id.clone(), operation.completions);
        operations.insert(
            id,
            ResolvedOperation {
                uses,
                connection: operation.connection.into_string(),
                input: contract.input,
                output: operation
                    .response_schema
                    .map_or(contract.output, |schema| schema.0.into_value()),
                refusal: contract.declared_refusal,
                completions,
                revision: String::new(),
                interpret: None,
                response: None,
                evidence: operation.evidence,
                service_function: operation.service_function.map(LocalId::into_string),
                own_work: operation.own_work,
                keep: operation.keep,
                action: contract.action,
                label: operation.label,
                description: operation.description,
            },
        );
    }
    // Base operation schemas resolve before Transform signatures. No completion
    // output may take part in that graph, so a completion cannot define itself.
    let raw_operations = operations.clone();
    let resolver = Schemas {
        types: &raw_types,
        operations: &raw_operations,
        completions: false,
    };
    for (id, operation) in &mut operations {
        operation.input = resolver.resolve(&operation.input, &format!("/operations/{id}/input"))?;
        operation.output =
            resolver.resolve(&operation.output, &format!("/operations/{id}/output"))?;
        operation.refusal = operation
            .refusal
            .as_ref()
            .map(|schema| resolver.resolve(schema, &format!("/operations/{id}/refusal")))
            .transpose()?;
    }
    let base = authored_operations(&operations)?;
    // Interpretation Transforms can see only resolved base Operation schemas
    // and host-owned completions. Downstream Transforms resolve after bounded
    // completion bindings, so ordinary mappings can consume their typed output.
    let resolver = Schemas {
        types: &raw_types,
        operations: &base,
        completions: true,
    };
    let interpreters = authored_completions
        .values()
        .flat_map(|completions| completions.values())
        .map(|completion| match completion {
            AuthoredCompletion::BoundedPoll { interpret, .. } => interpret.as_str().to_owned(),
        })
        .chain(
            command_interpreters
                .values()
                .map(|interpret| interpret.as_str().to_owned()),
        )
        .collect::<BTreeSet<_>>();
    let mut functions = BTreeMap::new();
    let mut downstream = Vec::new();
    for (id, function) in project.transforms {
        if interpreters.contains(id.as_str()) {
            functions.insert(
                id.as_str().to_owned(),
                resolve_function(id.as_str(), function, &resolver)?,
            );
        } else {
            downstream.push((id, function));
        }
    }
    // A command's interpretation reads the raw bounded response. Its accepted
    // result then becomes the step output downstream readers see.
    for (operation_id, interpret) in command_interpreters {
        let operation = operations
            .get_mut(&operation_id)
            .expect("the base alias exists");
        let field = format!("/operations/{operation_id}/interpret");
        let function = functions.get(interpret.as_str()).ok_or_else(|| {
            schema_error(
                field.clone(),
                "the interpretation Transform is not declared",
            )
        })?;
        if function.inputs.len() != 2
            || function.inputs.get("command") != Some(&operation.input)
            || function.inputs.get("response") != Some(&operation.output)
        {
            return Err(schema_error(field, "the interpretation Transform must take command and response with the command's exact input and response schemas"));
        }
        let (output, refusal) =
            command_interpretation(&function.output, &format!("/transforms/{interpret}/output"))?;
        operation.response = Some(std::mem::replace(&mut operation.output, output));
        operation.refusal = refusal;
        operation.interpret = Some(interpret.into_string());
    }
    for (operation_id, completions) in authored_completions {
        for (name, completion) in completions {
            let name = name.into_string();
            let operation = operations
                .get_mut(&operation_id)
                .expect("the base alias exists");
            if operation.completions.contains_key(&name) {
                return Err(schema_error(
                    format!("/operations/{operation_id}/completions/{name}"),
                    "a host-owned completion cannot be replaced",
                ));
            }
            let AuthoredCompletion::BoundedPoll {
                interpret,
                interval_seconds,
            } = completion;
            if operation.uses != Operation::ExternalGet {
                return Err(schema_error(
                    format!("/operations/{operation_id}/completions/{name}"),
                    "bounded-poll is available only on the host's read-only external GET Operation",
                ));
            }
            let function = functions.get(interpret.as_str()).ok_or_else(|| {
                schema_error(
                    format!("/operations/{operation_id}/completions/{name}/interpret"),
                    "the interpretation Transform is not declared",
                )
            })?;
            if function.inputs.len() != 2
                || function.inputs.get("command") != Some(&operation.input)
                || function.inputs.get("response") != Some(&operation.output)
            {
                return Err(schema_error(format!("/operations/{operation_id}/completions/{name}/interpret"), "the interpretation Transform must take command and response with the owning Operation's exact schemas"));
            }
            let output =
                terminal_schema(&function.output, &format!("/transforms/{interpret}/output"))?;
            operation.completions.insert(
                name,
                CompletionDefinition {
                    kind: CompletionKind::BoundedPoll {
                        interpret: interpret.into_string(),
                        interval_seconds: interval_seconds.get(),
                    },
                    output,
                    revision: String::new(),
                },
            );
        }
    }
    let authored = authored_operations(&operations)?;
    let resolver = Schemas {
        types: &raw_types,
        operations: &authored,
        completions: true,
    };
    for (id, function) in downstream {
        functions.insert(
            id.as_str().to_owned(),
            resolve_function(id.as_str(), function, &resolver)?,
        );
    }
    let input = resolver.resolve(&project.workflow.input.0.into_value(), "/workflow/input")?;
    let mut calendar_trigger_presentation = BTreeMap::new();
    let calendar_triggers = project
        .workflow
        .calendar_triggers
        .into_iter()
        .map(|(id, trigger)| {
            let id = id.into_string();
            let compiled = crate::calendar_trigger::CalendarTrigger {
                cron: trigger.cron,
                timezone: trigger.timezone,
            };
            compiled.schedule().map_err(|error| {
                CoordinatorError::new("definition.calendar-trigger", error.to_string())
                    .at(
                        "workflow.yaml",
                        format!("/workflow/calendarTriggers/{id}"),
                    )
                    .suggest("Use `MIN HOUR 1 * *` or `MIN HOUR L * *` with a named IANA timezone such as Asia/Bangkok.")
            })?;
            if trigger.label.is_some() || trigger.description.is_some() {
                calendar_trigger_presentation.insert(
                    id.clone(),
                    crate::definition::TriggerPresentation {
                        label: trigger.label,
                        description: trigger.description,
                    },
                );
            }
            Ok((id, compiled))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut trigger_presentation = BTreeMap::new();
    let event_triggers = project
        .workflow
        .event_triggers
        .into_iter()
        .map(|(id, trigger)| {
            let id = id.into_string();
            if trigger.label.is_some() || trigger.description.is_some() {
                trigger_presentation.insert(
                    id.clone(),
                    crate::definition::TriggerPresentation {
                        label: trigger.label,
                        description: trigger.description,
                    },
                );
            }
            let event = resolver.resolve(
                &trigger.event.0.into_value(),
                &format!("/workflow/eventTriggers/{id}/event"),
            )?;
            Ok((
                id,
                crate::event_trigger::EventTrigger {
                    source: trigger.source.into_string(),
                    event_type: trigger.event_type.into_string(),
                    data_schema: trigger.data_schema.into_string(),
                    event,
                    input: trigger.input.into(),
                },
            ))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let outcomes = project
        .workflow
        .outcomes
        .into_iter()
        .map(|(id, schema)| {
            let id = id.into_string();
            resolver
                .resolve(&schema.0.into_value(), &format!("/workflow/outcomes/{id}"))
                .map(|schema| (id, schema))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let types = raw_types
        .iter()
        .map(|(id, schema)| {
            resolver
                .resolve(schema, &format!("/types/{id}"))
                .map(|schema| (id.clone(), schema))
        })
        .collect::<Result<_>>()?;
    let mut steps = BTreeMap::new();
    let mut presentation = Presentation {
        label: project.project.label.clone(),
        description: project.project.description.clone(),
        steps: BTreeMap::new(),
        offices: project
            .workflow
            .work_lists
            .iter()
            .map(|(id, list)| (id.as_str().to_owned(), list.label.as_str().to_owned()))
            .collect(),
        calendar_triggers: calendar_trigger_presentation,
        event_triggers: trigger_presentation,
    };
    let reminders = procedure::resolve_reminders(graph.reminders, &operations)?;
    procedure::resolve_notices(&mut graph.correction_windows, graph.notices, &operations)?;
    for (id, step) in graph.steps {
        let id = id.into_string();
        let expected = match &step {
            AuthoredStep::Choose { expected, .. } => {
                expected.as_ref().map(LocalId::as_str).map(str::to_owned)
            }
            _ => None,
        };
        let (step, label, description) = match step {
            AuthoredStep::WaitUntil {
                wait_until,
                next,
                label,
                description,
            } => (
                Step::WaitUntil {
                    wait_until: wait_until.into(),
                    next: next.into_string(),
                },
                label,
                description,
            ),
            AuthoredStep::WaitFor {
                completion,
                time,
                next,
                on_timeout,
                on_cancel,
                result_of,
                label,
                description,
            } => (
                Step::WaitFor {
                    wait_for: CompletionReference {
                        step: completion.step.into_string(),
                        name: completion.name.into_string(),
                    },
                    timeout_seconds: match time {
                        procedure::WaitTime::Seconds(seconds) => Some(seconds.get()),
                        procedure::WaitTime::Calendar(_) => None,
                    },
                    limit: match time {
                        procedure::WaitTime::Seconds(_) => None,
                        procedure::WaitTime::Calendar(limit) => Some(limit),
                    },
                    next: next.into_string(),
                    on_timeout: on_timeout.map(LocalId::into_string),
                    on_cancel: on_cancel.map(LocalId::into_string),
                    result_of: result_of.map(LocalId::into_string),
                },
                label,
                description,
            ),
            AuthoredStep::Call {
                operation,
                call_as,
                input,
                next,
                on_failure,
                on_declared_refusal,
                result_of,
                label,
                description,
            } => {
                let resolved = operations.get(operation.as_str()).ok_or_else(|| {
                    CoordinatorError::new("definition.operation",format!("Operation alias {} is not declared; available aliases are {}",operation.as_str(),definition::listed(operations.keys().map(String::as_str))))
                        .at("workflow.yaml",format!("/workflow/steps/{id}/operation"))
                        .suggest("Name one of the declared Operation aliases, or define a versioned catalog binding under operations.")
                })?;
                (
                    Step::Call {
                        call: Call {
                            alias: operation.into_string(),
                            call_as,
                            operation: resolved.uses,
                            connection: resolved.connection.clone(),
                        },
                        input: input.into(),
                        next: next.into_string(),
                        on_failure: on_failure.map(LocalId::into_string),
                        on_declared_refusal: on_declared_refusal.map(LocalId::into_string),
                        result_of: result_of.map(LocalId::into_string),
                    },
                    label,
                    description,
                )
            }
            AuthoredStep::Choose {
                choose,
                cases,
                label,
                description,
                ..
            } => (
                Step::Choose {
                    choose: choose.into(),
                    cases: cases
                        .into_iter()
                        .map(|(name, target)| (name.into_string(), target.into_string()))
                        .collect(),
                },
                label,
                description,
            ),
            AuthoredStep::Finish {
                outcome,
                output,
                meaning,
                label,
                description,
            } => (
                Step::Finish {
                    finish: outcome.into_string(),
                    output: output.map(Into::into),
                    meaning,
                },
                label,
                description,
            ),
        };
        let procedure = graph.metadata.remove(&id);
        if label.is_some() || description.is_some() || expected.is_some() || procedure.is_some() {
            let mut metadata = json!({"label":label,"description":description});
            if let Some(procedure) = procedure {
                metadata["procedure"] = procedure;
            }
            if let Some(expected) = expected {
                metadata["expected"] = json!(expected);
            }
            presentation.steps.insert(id.clone(), metadata);
        }
        steps.insert(id, step);
    }
    let connections = steps
        .values()
        .filter_map(|step| match step {
            Step::Call { call, .. } => {
                Some((call.connection.clone(), call.operation.product().to_owned()))
            }
            _ => None,
        })
        .chain(
            reminders
                .values()
                .map(|r| &r.call)
                .chain(
                    graph
                        .correction_windows
                        .values()
                        .filter_map(|window| window.notice.as_ref())
                        .map(|notice| &notice.call),
                )
                .map(|call| (call.connection.clone(), call.operation.product().to_owned())),
        )
        .collect();
    if project.workflow.process_id.is_some() {
        for (id, step) in &steps {
            if let Step::WaitFor { wait_for, .. } = step {
                if matches!(steps.get(&wait_for.step), Some(Step::Call { call, .. }) if call.operation == Operation::SubmitReviewRequest)
                    && !graph.completion_cutoffs.contains(id)
                {
                    return Err(CoordinatorError::new(
                        "procedure.cutoff",
                        "The officer's decision needs a completion cutoff.",
                    )
                    .at("workflow.yaml", format!("/workflow/bindings/{id}/cutoff"))
                    .suggest("Set cutoff to completedAt on the wait for this review."));
                }
            }
        }
    }
    let service_deadline = match (
        project.workflow.service_deadline_seconds,
        project.workflow.on_deadline,
    ) {
        (Some(seconds), Some(next)) => Some(definition::ServiceDeadline {
            seconds: seconds.get(),
            next: next.into_string(),
        }),
        (None, None) => None,
        _ => {
            return Err(CoordinatorError::new(
                "definition.deadline",
                "Set serviceDeadlineSeconds and onDeadline together.",
            )
            .at("workflow.yaml", "onDeadline"))
        }
    };
    let deadline = match (project.workflow.deadline_seconds, &project.workflow.limit) {
        (Some(seconds), None) => Some(format!("{}s", seconds.get())),
        (None, Some(_)) => None,
        (seconds, _) => {
            return Err(CoordinatorError::new(
                "definition.deadline",
                if seconds.is_some() {
                    "The whole case has two limits, deadlineSeconds and limit."
                } else {
                    "The whole case needs a limit."
                },
            )
            .at(
                "workflow.yaml",
                if seconds.is_some() { "/workflow/limit" } else { "/workflow" },
            )
            .suggest("Set exactly one of deadlineSeconds, such as deadlineSeconds: 2592000, and limit, such as limit: {after: {months: 6}, anchor: {type: case-started}}."))
        }
    };
    let mut flow = Workflow {
        api_version: definition::API_VERSION.into(),
        kind: "Workflow".into(),
        id: project.project.id.into_string(),
        version: project.project.version,
        acting_for: project.workflow.acting_for.map(|source| match source {
            AuthoredActingFor::Starter { party } => ActingFor::Starter {
                party: definition::PartyInput {
                    input: party.input.0,
                },
            },
            AuthoredActingFor::Context {} => ActingFor::Context {},
        }),
        input,
        case_reference: project.workflow.case_reference,
        connections,
        functions,
        operations,
        types,
        contracts: imported,
        presentation,
        references: BTreeMap::new(),
        deadline,
        limit: project.workflow.limit,
        timezone: project.workflow.timezone,
        service_deadline,
        start: graph.start.into_string(),
        correction_routes: graph.corrections,
        correction_windows: graph.correction_windows,
        unchanged_records: graph.unchanged_records,
        completion_cutoffs: graph.completion_cutoffs,
        reminders,
        follow_up: graph.follow_up,
        deadline_follow_up: graph.deadline_follow_up,
        observation_checks: BTreeMap::new(),
        steps,
        outcomes,
        calendar_triggers,
        event_triggers,
    };
    // A candidate has no directory, so its one source comes from the planner.
    let source = |name: &str| match candidate {
        Some(source) => source.transforms.map(str::to_owned),
        None => {
            let file = asset_path(root, name).ok()?;
            let bytes = definition::read_bytes(&file, MAXIMUM_FUNCTION_SOURCE_BYTES as usize);
            String::from_utf8(bytes.ok()?).ok()
        }
    };
    activities::bind(
        root,
        &project.workflow.activities,
        &mut flow,
        document,
        &source,
    )?;
    Ok(flow)
}

fn resolve_function(
    id: &str,
    function: AuthoredTransform,
    resolver: &Schemas<'_>,
) -> Result<FunctionDefinition> {
    let _runtime = function.runtime;
    let inputs = function
        .inputs
        .into_iter()
        .map(|(name, schema)| {
            let name = name.into_string();
            resolver
                .resolve(
                    &schema.0.into_value(),
                    &format!("/transforms/{id}/inputs/{name}"),
                )
                .map(|schema| (name, schema))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let output = resolver.resolve(
        &function.output.0.into_value(),
        &format!("/transforms/{id}/output"),
    )?;
    Ok(FunctionDefinition {
        runtime: "rhai".into(),
        profile: crate::functions::PURE_PROFILE.into(),
        capabilities: BTreeSet::new(),
        abi: crate::functions::INTERPRETER_ABI.into(),
        source: function.source,
        entrypoint: function.entrypoint,
        inputs,
        output,
        limits: function.limits.effective(),
        revision: String::new(),
        label: function.label,
        description: function.description,
    })
}

fn reference_sites(document: &Document) -> BTreeMap<String, definition::SourceReference> {
    fn walk(
        document: &Document,
        value: &Value,
        path: &str,
        sites: &mut BTreeMap<String, definition::SourceReference>,
        schema: bool,
    ) {
        match value {
            Value::Object(object) => {
                for (name, value) in object {
                    let pointer = format!("{path}/{}", name.replace('~', "~0").replace('/', "~1"));
                    let in_step = !schema
                        && (path.starts_with("/workflow/steps/")
                            || path.starts_with("/workflow/bindings/"));
                    let target = match (name.as_str(), value.as_str()) {
                        ("procedure", Some(file)) if path == "/workflow" => {
                            Some(format!("asset:{file}"))
                        }
                        ("typeRef", Some(id)) if schema => Some(format!("/types/{id}")),
                        ("operationInput" | "operationOutput" | "operationRefusal", Some(id))
                            if schema =>
                        {
                            Some(format!("/operations/{id}"))
                        }
                        ("operation", Some(id)) if in_step => Some(format!("/operations/{id}")),
                        ("transform" | "interpret", Some(id)) if !schema => {
                            Some(format!("/transforms/{id}"))
                        }
                        (
                            "next" | "onTimeout" | "onCancel" | "onDeclaredRefusal" | "resultOf"
                            | "step",
                            Some(id),
                        ) if in_step => Some(format!("{}/{id}", step_path(document))),
                        (_, Some(id)) if !schema && path.ends_with("/cases") => {
                            Some(format!("/workflow/steps/{id}"))
                        }
                        ("expected", Some(label))
                            if !schema && path.starts_with("/workflow/steps/") =>
                        {
                            Some(format!("{path}/cases/{label}"))
                        }
                        ("start", Some(id)) if !schema && path == "/workflow" => {
                            Some(format!("/workflow/steps/{id}"))
                        }
                        ("outcome", Some(id)) if in_step => {
                            Some(format!("/workflow/outcomes/{id}"))
                        }
                        ("contract", Some(id))
                            if !schema
                                && ["/action", "/record", "/template"]
                                    .iter()
                                    .any(|suffix| path.ends_with(suffix)) =>
                        {
                            Some(format!("/contracts/{id}"))
                        }
                        ("source", Some(asset))
                            if !schema
                                && (path.starts_with("/transforms/")
                                    || path.starts_with("/contracts/")) =>
                        {
                            Some(format!("asset:{asset}"))
                        }
                        ("completionOutput", _) if schema => value
                            .get("operation")
                            .and_then(Value::as_str)
                            .zip(value.get("name").and_then(Value::as_str))
                            .map(|(operation, name)| {
                                format!("/operations/{operation}/completions/{name}")
                            }),
                        _ => None,
                    };
                    if let Some(target) = target {
                        let mut source = document
                            .diagnostic_at_value(
                                Severity::Error,
                                "coordinator.reference",
                                &pointer,
                                "",
                                "",
                            )
                            .source
                            .expect("a document has a source");
                        source.file = "workflow.yaml".into();
                        sites.insert(
                            pointer.clone(),
                            definition::SourceReference { target, source },
                        );
                    }
                    if schema {
                        match name.as_str() {
                            "properties" | "patternProperties" | "$defs" | "definitions"
                            | "dependentSchemas" => {
                                if let Some(members) = value.as_object() {
                                    for (member, schema) in members {
                                        let member = member.replace('~', "~0").replace('/', "~1");
                                        walk(
                                            document,
                                            schema,
                                            &format!("{pointer}/{member}"),
                                            sites,
                                            true,
                                        );
                                    }
                                }
                            }
                            "items"
                            | "additionalProperties"
                            | "unevaluatedProperties"
                            | "contains"
                            | "propertyNames"
                            | "not"
                            | "if"
                            | "then"
                            | "else"
                            | "additionalItems"
                            | "unevaluatedItems"
                            | "oneOf"
                            | "anyOf"
                            | "allOf"
                            | "prefixItems" => walk(document, value, &pointer, sites, true),
                            _ => {}
                        }
                    } else if !(object.get("type").and_then(Value::as_str) == Some("literal")
                        && name == "value")
                    {
                        walk(document, value, &pointer, sites, schema_root(&pointer));
                    }
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    walk(document, item, &format!("{path}/{index}"), sites, schema);
                }
            }
            _ => {}
        }
    }
    fn schema_root(path: &str) -> bool {
        let parts = path.split('/').collect::<Vec<_>>();
        matches!(
            parts.as_slice(),
            ["", "types", _]
                | ["", "transforms", _, "output"]
                | ["", "transforms", _, "inputs", _]
                | ["", "operations", _, "responseSchema"]
                | ["", "workflow", "input"]
                | ["", "workflow", "outcomes", _]
        )
    }
    let mut sites = BTreeMap::new();
    let root = document.to_json_value();
    walk(document, &root, "", &mut sites, false);
    let steps_path = step_path(document);
    if let Some(steps) = root.pointer(steps_path).and_then(Value::as_object) {
        for (id, step) in steps {
            let Some(reference) = step.get("completion") else {
                continue;
            };
            let Some(accepted) = reference.get("step").and_then(Value::as_str) else {
                continue;
            };
            let Some(name) = reference.get("name").and_then(Value::as_str) else {
                continue;
            };
            let Some(alias) = steps
                .get(accepted)
                .and_then(|step| step.get("operation"))
                .and_then(Value::as_str)
            else {
                continue;
            };
            let pointer = format!("{steps_path}/{id}/completion/name");
            let mut source = document
                .diagnostic_at_value(Severity::Error, "coordinator.reference", &pointer, "", "")
                .source
                .expect("a document has a source");
            source.file = "workflow.yaml".into();
            sites.insert(
                pointer,
                definition::SourceReference {
                    target: format!("/operations/{alias}/completions/{name}"),
                    source,
                },
            );
        }
    }
    sites
}

fn schema_error(field: String, message: &str) -> CoordinatorError {
    CoordinatorError::new("definition.schema-reference", message).at("workflow.yaml", field)
        .suggest("Use one declared whole-schema reference, or write one valid inline JSON Schema without reference markers.")
}

/// The Operations as Transforms see them. A Transform that builds a review
/// request declares what the author writes, not what the engine sends.
fn authored_operations(
    operations: &BTreeMap<String, ResolvedOperation>,
) -> Result<BTreeMap<String, ResolvedOperation>> {
    let mut authored = operations.clone();
    for (id, operation) in &mut authored {
        if operation.uses == Operation::SubmitReviewRequest {
            operation.input = crate::own_work::authored_input(&operation.input, operation.own_work)
                .map_err(|error| error.at("workflow.yaml", format!("/operations/{id}/ownWork")))?;
        }
    }
    Ok(authored)
}

struct Schemas<'a> {
    types: &'a BTreeMap<String, Value>,
    operations: &'a BTreeMap<String, ResolvedOperation>,
    completions: bool,
}
impl Schemas<'_> {
    fn resolve(&self, schema: &Value, field: &str) -> Result<Value> {
        let resolved = self.walk(schema, field, field, &mut BTreeSet::new(), 0)?;
        definition::compile_schema(&resolved).map_err(|error| error.at("workflow.yaml", field))?;
        Ok(resolved)
    }
    fn walk(
        &self,
        schema: &Value,
        field: &str,
        root_field: &str,
        stack: &mut BTreeSet<String>,
        depth: usize,
    ) -> Result<Value> {
        if depth > 32 {
            return Err(schema_error(
                field.into(),
                "schema resolution exceeds 32 levels",
            ));
        }
        let Some(object) = schema.as_object() else {
            return if schema.is_boolean() {
                Ok(schema.clone())
            } else {
                Err(schema_error(
                    field.into(),
                    "a schema must be an object or boolean",
                ))
            };
        };
        let markers = [
            "typeRef",
            "operationInput",
            "operationOutput",
            "operationRefusal",
            "completionOutput",
        ];
        if let Some(marker) = markers.iter().find(|marker| object.contains_key(**marker)) {
            if object.len() != 1 {
                return Err(schema_error(
                    field.into(),
                    "a schema reference cannot be mixed with inline keywords or another reference",
                ));
            }
            let key = format!("{marker}:{}", object[*marker]);
            if !stack.insert(key.clone()) {
                return Err(schema_error(field.into(), "schema references form a cycle"));
            }
            let name = object[*marker].as_str();
            let target = match *marker {
                "typeRef" => name.and_then(|name| self.types.get(name)),
                "operationInput" => name
                    .and_then(|name| self.operations.get(name))
                    .map(|operation| &operation.input),
                "operationOutput" => name
                    .and_then(|name| self.operations.get(name))
                    .map(|operation| &operation.output),
                "operationRefusal" => name
                    .and_then(|name| self.operations.get(name))
                    .and_then(|operation| operation.refusal.as_ref()),
                "completionOutput" if self.completions => {
                    let reference = object[*marker].as_object();
                    if reference.is_some_and(|reference| {
                        reference.len() != 2
                            || !reference.contains_key("operation")
                            || !reference.contains_key("name")
                    }) {
                        return Err(schema_error(
                            field.into(),
                            "completionOutput requires exactly operation and name",
                        ));
                    }
                    reference
                        .and_then(|reference| {
                            self.operations.get(reference.get("operation")?.as_str()?)
                        })
                        .and_then(|operation| {
                            operation.completions.get(object[*marker]["name"].as_str()?)
                        })
                        .map(|completion| &completion.output)
                }
                _ => None,
            }
            .ok_or_else(|| {
                schema_error(
                    field.into(),
                    "the schema reference is undeclared or unavailable in this resolution stage",
                )
            })?;
            let mut resolved = self.walk(target, field, field, stack, depth + 1)?;
            let prefix = field.strip_prefix(root_field).unwrap_or("");
            rebase_schema(&mut resolved, prefix, field)?;
            stack.remove(&key);
            return Ok(resolved);
        }
        let mut resolved = object.clone();
        for keyword in [
            "properties",
            "patternProperties",
            "$defs",
            "definitions",
            "dependentSchemas",
        ] {
            if let Some(Value::Object(properties)) = object.get(keyword) {
                let members = properties
                    .iter()
                    .map(|(name, schema)| {
                        self.walk(
                            schema,
                            &format!(
                                "{field}/{keyword}/{}",
                                name.replace('~', "~0").replace('/', "~1")
                            ),
                            root_field,
                            stack,
                            depth + 1,
                        )
                        .map(|schema| (name.clone(), schema))
                    })
                    .collect::<Result<serde_json::Map<_, _>>>()?;
                resolved.insert(keyword.into(), Value::Object(members));
            }
        }
        for keyword in [
            "items",
            "additionalProperties",
            "unevaluatedProperties",
            "contains",
            "propertyNames",
            "not",
            "if",
            "then",
            "else",
            "additionalItems",
            "unevaluatedItems",
        ] {
            if let Some(schema) = object.get(keyword) {
                resolved.insert(
                    keyword.into(),
                    self.walk(
                        schema,
                        &format!("{field}/{keyword}"),
                        root_field,
                        stack,
                        depth + 1,
                    )?,
                );
            }
        }
        for keyword in ["oneOf", "anyOf", "allOf", "prefixItems"] {
            if let Some(Value::Array(schemas)) = object.get(keyword) {
                let schemas = schemas
                    .iter()
                    .enumerate()
                    .map(|(index, schema)| {
                        self.walk(
                            schema,
                            &format!("{field}/{keyword}/{index}"),
                            root_field,
                            stack,
                            depth + 1,
                        )
                    })
                    .collect::<Result<Vec<_>>>()?;
                resolved.insert(keyword.into(), Value::Array(schemas));
            }
        }
        let resolved = Value::Object(resolved);
        Ok(resolved)
    }
}

pub(crate) fn embed_schema(schema: &Value, prefix: &str) -> Result<Value> {
    let mut embedded = schema.clone();
    rebase_schema(&mut embedded, prefix, "")?;
    Ok(embedded)
}

/// Keep a referenced schema's local JSON Pointers bound to its own root
/// when the whole schema is embedded below another schema's root.
fn rebase_schema(schema: &mut Value, prefix: &str, field: &str) -> Result<()> {
    if prefix.is_empty() {
        return Ok(());
    }
    let Some(object) = schema.as_object_mut() else {
        return Ok(());
    };
    for keyword in ["$ref", "$dynamicRef", "$recursiveRef"] {
        if let Some(reference) = object.get_mut(keyword) {
            let text = reference.as_str().ok_or_else(|| {
                schema_error(field.into(), "a local schema reference must be text")
            })?;
            if text == "#" || text.starts_with("#/") {
                *reference = json!(format!("#{prefix}{}", &text[1..]));
            } else if text.starts_with('#') {
                return Err(schema_error(field.into(), "named schema anchors cannot be embedded through a whole-schema reference; use a local JSON Pointer"));
            }
        }
    }
    for keyword in [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
    ] {
        if let Some(Value::Object(members)) = object.get_mut(keyword) {
            for schema in members.values_mut() {
                rebase_schema(schema, prefix, field)?;
            }
        }
    }
    for keyword in [
        "items",
        "additionalProperties",
        "unevaluatedProperties",
        "contains",
        "propertyNames",
        "not",
        "if",
        "then",
        "else",
        "additionalItems",
        "unevaluatedItems",
    ] {
        if let Some(schema) = object.get_mut(keyword) {
            rebase_schema(schema, prefix, field)?;
        }
    }
    for keyword in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(Value::Array(schemas)) = object.get_mut(keyword) {
            for schema in schemas {
                rebase_schema(schema, prefix, field)?;
            }
        }
    }
    Ok(())
}

/// The step output and declared refusal an external command's interpretation
/// establishes. The Transform returns one closed object per state: `accepted`
/// with a required `result`, and optionally `refused` with a required closed
/// enum `code` and `uncertain`. The step output is the accepted result, still
/// bound to the interpretation's own local definitions; the refusal admits only
/// the declared codes.
pub(crate) fn command_interpretation(
    schema: &Value,
    field: &str,
) -> Result<(Value, Option<Value>)> {
    let shape = "a command interpretation declares accepted, and optionally refused and uncertain, as distinct closed objects requiring a constant state, with oneOf";
    let branches = schema
        .get("oneOf")
        .and_then(Value::as_array)
        .ok_or_else(|| schema_error(field.into(), shape))?;
    let mut states = BTreeSet::new();
    let mut accepted = None;
    let mut codes = None;
    for (index, branch) in branches.iter().enumerate() {
        let state = branch
            .pointer("/properties/state/const")
            .and_then(Value::as_str)
            .ok_or_else(|| schema_error(field.into(), shape))?;
        let required = branch.get("required").and_then(Value::as_array);
        if !states.insert(state)
            || branch.get("type") != Some(&json!("object"))
            || branch.get("additionalProperties") != Some(&json!(false))
            || !required.is_some_and(|required| required.contains(&json!("state")))
        {
            return Err(schema_error(field.into(), shape));
        }
        let requires = |member: &str| {
            required.is_some_and(|required| required.contains(&json!(member)))
                && branch.pointer(&format!("/properties/{member}")).is_some()
        };
        match state {
            "accepted" if requires("result") => accepted = Some(index),
            "refused" if requires("code") => {
                let declared = branch
                    .pointer("/properties/code/enum")
                    .and_then(Value::as_array)
                    .filter(|declared| {
                        !declared.is_empty()
                            && declared.iter().all(|code| {
                                code.as_str()
                                    .and_then(crate::protocol::DeclaredRefusal::new)
                                    .is_some()
                            })
                    })
                    .ok_or_else(|| schema_error(field.into(), "refused requires a closed enum code of non-empty strings, each at most 128 characters without control characters"))?;
                codes = Some(declared.clone());
            }
            "uncertain" => {}
            _ => return Err(schema_error(field.into(), "accepted requires result; refused requires a closed enum code; only accepted, refused and uncertain states exist")),
        }
    }
    let accepted = accepted.ok_or_else(|| {
        schema_error(
            field.into(),
            "a command interpretation must declare an accepted state with a result",
        )
    })?;
    let prefix = "/$defs/interpretation";
    let output = json!({
        "$defs": {"interpretation": embed_schema(schema, prefix)?},
        "$ref": format!("#{prefix}/oneOf/{accepted}/properties/result"),
    });
    let refusal = codes.map(|codes| {
        json!({"type":"object","additionalProperties":false,"required":["refusalCode"],
            "properties":{"refusalCode":{"type":"string","enum":codes}}})
    });
    Ok((output, refusal))
}

pub(crate) fn terminal_schema(schema: &Value, field: &str) -> Result<Value> {
    let branches = schema.get("oneOf").and_then(Value::as_array).ok_or_else(|| schema_error(field.into(), "a polling interpretation declares pending, complete and refused object variants with oneOf"))?;
    let mut states = BTreeSet::new();
    let mut terminal = Vec::new();
    for branch in branches {
        let state = branch
            .pointer("/properties/state/const")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                schema_error(
                    field.into(),
                    "each polling interpretation variant has a constant state",
                )
            })?;
        if !states.insert(state)
            || branch.get("type") != Some(&json!("object"))
            || branch.get("additionalProperties") != Some(&json!(false))
            || !branch
                .get("required")
                .and_then(Value::as_array)
                .is_some_and(|required| required.contains(&json!("state")))
        {
            return Err(schema_error(
                field.into(),
                "polling interpretation states must be distinct closed objects requiring state",
            ));
        }
        match state {
            "pending" => {},
            "complete" if branch.pointer("/properties/result").is_some() && branch["required"].as_array().is_some_and(|required| required.contains(&json!("result"))) => terminal.push(branch.clone()),
            "refused" if branch.pointer("/properties/code/enum").and_then(Value::as_array).is_some_and(|codes| !codes.is_empty() && codes.iter().all(Value::is_string)) && branch["required"].as_array().is_some_and(|required| required.contains(&json!("code"))) => terminal.push(branch.clone()),
            _ => return Err(schema_error(field.into(), "complete requires result; refused requires a closed enum code; only pending, complete and refused states exist")),
        }
    }
    if states != BTreeSet::from(["pending", "complete", "refused"]) {
        return Err(schema_error(
            field.into(),
            "polling interpretation must declare pending, complete and refused exactly once",
        ));
    }
    // Removing pending changes oneOf indexes. Bind every local reference to
    // the original interpretation root so reused result schemas and recursive
    // local definitions keep the same meaning in the terminal-only union.
    let prefix = "/$defs/interpretation";
    let original = embed_schema(schema, prefix)?;
    let mut output = original
        .as_object()
        .expect("oneOf belongs to an object")
        .clone();
    output.insert("$defs".into(), json!({"interpretation":original}));
    output.insert(
        "oneOf".into(),
        Value::Array(
            terminal
                .iter()
                .map(|branch| embed_schema(branch, prefix))
                .collect::<Result<Vec<_>>>()?,
        ),
    );
    Ok(Value::Object(output))
}

/// One refusal that carries every finding, each placed in the authored
/// project.
pub(crate) fn placed(document: &Document, findings: Vec<CoordinatorError>) -> CoordinatorError {
    let diagnostics = findings
        .into_iter()
        .flat_map(|finding| positioned(document, finding).diagnostics.into_vec())
        .collect::<Vec<_>>();
    CoordinatorError::from_diagnostics(&diagnostics)
}

/// Project execution checks refer to the stable IR. Point their diagnostics
/// back at the corresponding member in the authored document.
pub(crate) fn positioned(document: &Document, error: CoordinatorError) -> CoordinatorError {
    if !error.diagnostics.is_empty() {
        return error;
    }
    // A function's own definition is placed in functions.rhai; a function
    // that fails while a step evaluates it is placed at that step.
    if error.code.starts_with("transform.")
        && !matches!(
            error.code.as_str(),
            "transform.value-limit" | "transform.json"
        )
        && error.file.as_deref().map(std::path::PathBuf::as_path)
            != Some(Path::new("workflow.yaml"))
    {
        let mut error = error;
        error
            .file
            .get_or_insert_with(|| Box::new(std::path::PathBuf::from("functions.rhai")));
        return CoordinatorError::from_report(error.report());
    }
    let exit = error.exit_code;
    let field = error.field.as_deref().unwrap_or("");
    let mut pointer = if field.starts_with('/') {
        field.to_owned()
    } else if field.is_empty() {
        String::new()
    } else {
        format!("/{}", field.replace(['.', '['], "/").replace(']', ""))
    };
    pointer = match pointer.as_str() {
        "/id" => "/project/id".into(),
        "/version" => "/project/version".into(),

        "/deadline" if document.span_of("/workflow/limit").is_some() => "/workflow/limit".into(),
        "/deadline" => "/workflow/deadlineSeconds".into(),
        "/serviceDeadlineSeconds" => "/workflow/serviceDeadlineSeconds".into(),
        "/onDeadline" => "/workflow/onDeadline".into(),
        _ => {
            let mut parts = pointer.split('/').map(str::to_owned).collect::<Vec<_>>();
            if parts.len() > 3 && parts[1] == "steps" {
                if parts[3] == "call" {
                    parts.remove(3);
                } else if parts[3] == "finish" {
                    parts[3] = "outcome".into();
                } else if parts[3] == "waitFor" {
                    parts[3] = "completion".into();
                }
            }
            if parts.get(1).is_some_and(|part| {
                matches!(part.as_str(), "steps" | "outcomes" | "input" | "start")
            }) {
                parts.insert(1, "workflow".into());
            }
            parts.join("/")
        }
    };
    if step_path(document) == "/workflow/bindings" {
        // The checked step can mention an edge that exists only in BPMN.
        // Place that finding on its owning binding, never an invented YAML key.
        if let Some(suffix) = pointer.strip_prefix("/workflow/steps/") {
            pointer = format!("/workflow/bindings/{suffix}");
            while document.span_of(&pointer).is_none() {
                let Some((parent, _)) = pointer.rsplit_once('/') else {
                    break;
                };
                pointer.truncate(parent.len());
            }
        } else if matches!(
            pointer.as_str(),
            "/workflow/start"
                | "/workflow/steps"
                | "/workflow/onDeadline"
                | "/workflow/serviceDeadlineSeconds"
        ) {
            pointer = "/workflow/procedure".into();
        }
    }
    let code = if error.code.starts_with("coordinator.") {
        error.code.replace('_', "-")
    } else {
        format!("coordinator.{}", error.code.replace('_', "-"))
    };
    CoordinatorError::from_diagnostics(&[document.diagnostic_at_value(
        Severity::Error,
        &code,
        &pointer,
        &error.message,
        error
            .suggested_action
            .as_deref()
            .unwrap_or("Correct the named project member and rerun check."),
    )])
    .with_exit(exit)
}

#[cfg(feature = "schema")]
fn maps(value: &mut Value) {
    match value {
        Value::Object(object) => {
            if let Some(Value::Object(patterns)) = object.remove("patternProperties") {
                if patterns.len() == 1 {
                    object.insert(
                        "additionalProperties".into(),
                        patterns.into_values().next().unwrap(),
                    );
                    object
                        .entry("propertyNames")
                        .or_insert_with(|| json!({"$ref":"#/$defs/LocalId"}));
                }
            }
            object.values_mut().for_each(maps);
        }
        Value::Array(items) => items.iter_mut().for_each(maps),
        _ => {}
    }
}

#[cfg(feature = "schema")]
pub fn project_schema() -> std::result::Result<String, serde_json::Error> {
    let mut schema = serde_json::to_value(schemars::schema_for!(CoordinatorProject))?;
    crate::schema::finish(&mut schema, API_VERSION, KIND, SCHEMA_ID);
    let identity = schema["properties"]["project"].take();
    schema["properties"]["project"] = json!({"description":"The shared Project identity; its version is a human release label, not the computed Workflow revision.",
        "unevaluatedProperties":false,"allOf":[identity,{"properties":{"version":{"type":"string","minLength":1,"maxLength":64,"pattern":"^[A-Za-z0-9_-]+$","description":"A bounded human release label; it does not replace the computed Workflow revision."}}}]});
    schema["$defs"]["ProjectIdentity"]["properties"]["id"]["description"] =
        json!("The stable Workflow API name, also the enclosing Project ID.");
    schema["$defs"]["ProjectIdentity"]["properties"]["version"]["description"] =
        json!("The human release label; it is distinct from the computed Workflow revision.");
    schema["$defs"]["ProjectIdentity"]["properties"]["label"]["description"] =
        json!("An optional human label; it changes neither stable identity nor behavior revision.");
    schema["$defs"]["ProjectIdentity"]["properties"]["description"]["description"] =
        json!("An optional explanation for readers; it has no execution or authorization effect.");
    if let Some(variants) = schema
        .pointer_mut("/$defs/AuthoredActingFor/oneOf")
        .and_then(Value::as_array_mut)
    {
        for variant in variants {
            variant["properties"]["type"]["description"] = variant["description"].clone();
        }
    }
    maps(&mut schema);
    let workflow = &mut schema["$defs"]["AuthoredWorkflow"];
    workflow["properties"]["procedure"]["pattern"] = json!("^procedure[.]bpmn$");
    // The time zone belongs to calendar limits. The checker also refuses one
    // that no limit uses, which this schema cannot see across the bindings.
    workflow["dependentRequired"] = json!({"activities":["processId"],"limit":["timezone"]});
    workflow["oneOf"] = json!([
        {"description":"The time for the whole case in elapsed seconds.","required":["deadlineSeconds"]},
        {"description":"The time for the whole case in calendar dates.","required":["limit"]}
    ]);
    workflow["if"] = json!({"required": ["procedure"]});
    workflow["then"] = json!({
        "description": "Route this workflow through procedure.bpmn with one binding per executable node.",
        "required": ["bindings"],
        "not": {"anyOf": [
            {"required":["start"]}, {"required":["steps"]},
            {"required":["onDeadline"]}, {"required":["serviceDeadlineSeconds"]}
        ]}
    });
    workflow["else"] = json!({
        "description": "Route this workflow through the inline steps from start.",
        "required": ["start", "steps"],
        "not": {"anyOf": [
            {"required":["bindings"]}, {"required":["processId"]}, {"required":["workLists"]},
            {"required":["deadlineFollowUp"]}, {"required":["activities"]}
        ]}
    });
    for (pointer, minimum, maximum) in [
        ("/properties/operations", 0, 64),
        ("/properties/transforms", 0, 128),
        ("/properties/types", 0, 128),
        ("/$defs/AuthoredWorkflow/properties/eventTriggers", 0, 16),
        ("/$defs/AuthoredWorkflow/properties/calendarTriggers", 0, 1),
        ("/$defs/AuthoredWorkflow/properties/steps", 1, 64),
        ("/$defs/AuthoredWorkflow/properties/bindings", 1, 64),
        ("/$defs/AuthoredWorkflow/properties/outcomes", 1, 64),
    ] {
        if let Some(value) = schema.pointer_mut(pointer) {
            value["minProperties"] = json!(minimum);
            value["maxProperties"] = json!(maximum);
        }
    }
    if let Some(variants) = schema
        .pointer_mut("/$defs/AuthoredMapping/oneOf")
        .and_then(Value::as_array_mut)
    {
        for variant in variants {
            if variant
                .pointer("/properties/type/const")
                .and_then(Value::as_str)
                == Some("transform")
            {
                variant["properties"]["inputs"]["maxProperties"] = json!(16);
            }
        }
    }
    if let Some(inputs) = schema.pointer_mut("/$defs/AuthoredTransform/properties/inputs") {
        inputs["maxProperties"] = json!(16);
    }
    let mut text = serde_json::to_string_pretty(&schema)?;
    text.push('\n');
    Ok(text)
}
