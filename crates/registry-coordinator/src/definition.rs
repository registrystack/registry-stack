// SPDX-License-Identifier: Apache-2.0
//! Closed, finite workflow authoring and immutable execution snapshots.

use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read as _,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use chrono::{DateTime, Duration, Utc};
use jsonschema::{Draft, JSONSchema, SchemaResolver, SchemaResolverError};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{Document, ExternalId, LocalId, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    brake::Asks,
    functions::{
        check_value, Transforms, INTERPRETER_ABI, MAXIMUM_FUNCTION_ARRAY_ITEMS,
        MAXIMUM_FUNCTION_CALL_LEVELS, MAXIMUM_FUNCTION_EXPRESSION_DEPTH,
        MAXIMUM_FUNCTION_MAP_ENTRIES, MAXIMUM_FUNCTION_OPERATIONS, MAXIMUM_FUNCTION_SOURCE_BYTES,
        MAXIMUM_FUNCTION_STRING_BYTES,
    },
    operations::OperationIdentity,
    protocol::{CallRequest, Operation},
    CoordinatorError, Result,
};

/// A private source assertion matched against an earlier, accepted observation.
/// This comparison does not add any field to the outgoing request.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ObservationCheck {
    pub producer: String,
    pub output_path: String,
    pub response_path: String,
}

/// The compiled snapshot format, carried by its workflow.
pub(crate) const API_VERSION: &str =
    "id.registrystack.org/formats/coordinator/definition-snapshot/v1alpha1";
/// The reason a run is held when this version does not restore its retained
/// definition.
pub const DEFINITION_REFUSED: &str = "definition-refused";

/// Operator advice for a run held because its retained definition does not
/// restore.
pub const HELD_RUN_ADVICE: &str = "Coordinator cannot restore this run's pinned definition, so nothing will run for it. Preserve the original definition and bindings: a service start that can restore them lets the run go on. A cancel ends the run, and so does its deadline. Retry and reconciliation stay blocked while it is held. See https://docs.registrystack.org/operate/coordinator/#held-runs.";

/// Operator advice for a pinned package this version does not restore.
const PACKAGE_REFUSED_ADVICE: &str = "The service does not start on this package. Correct the workflow project until coordinatorctl check accepts it, then package and apply it. See https://docs.registrystack.org/operate/coordinator/#apply-and-start.";

const ADAPTER_ABI: &str = "coordinator/product-operations/v1";
const SCHEMA_ABI: &str =
    "coordinator/jsonschema-0.18/draft202012/formats-asserted+uuid+numeric-widths/v2";
const MAX_DOCUMENT_BYTES: usize = 1_048_576;
pub(crate) const MANDATE_NOT_HELD: &str = "mandate-not-held";
/// Maximum canonical snapshot size, shared by authoring, restore and packaging.
pub(crate) const MAX_SNAPSHOT_BYTES: usize = 393_216;

#[derive(Clone)]
pub struct Definition {
    pub workflow: Workflow,
    pub digest: String,
    frozen: Snapshot,
    functions: Transforms,
    input_schema: Arc<JSONSchema>,
    outcome_schemas: BTreeMap<String, Arc<JSONSchema>>,
    operation_contracts: BTreeMap<(String, CallAs), Arc<crate::contracts::OperationContract>>,
    completion_contracts: BTreeMap<(String, String), Arc<crate::contracts::CompletionContract>>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Workflow {
    pub api_version: String,
    pub kind: String,
    pub id: String,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acting_for: Option<ActingFor>,
    pub input: Value,
    /// The field of the start that operators know a case by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub case_reference: Option<crate::case_reference::CaseReferenceField>,
    pub connections: BTreeMap<String, String>,
    pub functions: BTreeMap<String, FunctionDefinition>,
    pub operations: BTreeMap<String, ResolvedOperation>,
    pub types: BTreeMap<String, Value>,
    pub contracts: BTreeMap<String, Value>,
    pub presentation: Presentation,
    pub references: BTreeMap<String, SourceReference>,
    /// The time for the whole case in elapsed seconds, or `limit`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline: Option<String>,
    /// The time for the whole case in calendar dates, or `deadline`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<RunLimit>,
    /// The time zone of every calendar limit, approved with the workflow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_deadline: Option<ServiceDeadline>,
    pub start: String,
    pub steps: BTreeMap<String, Step>,
    /// A BPMN correction gateway and the source read it returns to.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub correction_routes: BTreeMap<String, String>,
    /// A checked revision observation keyed by its durable BReg read.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub correction_windows: BTreeMap<String, CorrectionWindow>,
    /// Immediate Actions and the reads whose exact revisions they must preserve.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub unchanged_records: BTreeMap<String, String>,
    /// Casework waits whose boundary tests the decision's completedAt.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub completion_cutoffs: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reminders: BTreeMap<String, Reminder>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub follow_up: BTreeMap<String, FollowUp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deadline_follow_up: Option<FollowUp>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub observation_checks: BTreeMap<String, Vec<ObservationCheck>>,
    pub outcomes: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub calendar_triggers: BTreeMap<String, crate::calendar_trigger::CalendarTrigger>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub event_triggers: BTreeMap<String, crate::event_trigger::EventTrigger>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum ActingFor {
    Starter { party: PartyInput },
    Context {},
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PartyInput {
    pub input: String,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum CallAs {
    #[default]
    Service,
    Party,
}

impl CallAs {
    fn is_service(&self) -> bool {
        *self == Self::Service
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ServiceDeadline {
    pub seconds: u32,
    pub next: String,
}

/// A single conditional submission attached to a Casework result wait.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Reminder {
    pub after_seconds: u32,
    pub call: Call,
    pub input: Mapping,
}

/// The message that tells the applicant that a correction was asked. It belongs
/// to the wait for the corrected record: it takes no route and moves no limit.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectionNotice {
    pub call: Call,
    pub input: Mapping,
    /// The public reason that the message reads when the decision gives none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub without_reason: Option<String>,
    /// The author says that the review policy requires a public reason.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub reason_required: bool,
}

/// The member of a decision that its applicant may read.
const PUBLIC_REASON: &str = "publicReason";

impl CorrectionNotice {
    /// Whether the message can read the public reason of the decision at
    /// `wait`. The whole result includes it.
    fn reads_reason(&self, wait: &str) -> bool {
        self.input
            .references()
            .iter()
            .any(|(_, reference)| match reference {
                Reference::Step { step, path } => {
                    step == wait
                        && path
                            .as_deref()
                            .is_none_or(|path| path.is_empty() || path == "/publicReason")
                }
                _ => false,
            })
    }
}

/// The workflow's operator list retains this handover after the run closes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FollowUp {
    pub office: String,
    pub work: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub late_decision: Option<LateDecision>,
    #[serde(default, skip_serializing_if = "WorkResolution::requires_source")]
    pub resolution: WorkResolution,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmation: Option<Confirmation>,
    /// This ending chose that a person closes its work, also when a step can
    /// change records. The rule of an office never sets it.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub closed_by_person: bool,
}

/// How an operator asks the service that issued a receipt whether the work is
/// done. The handover closes only when that service reports `state` for the
/// exact receipt, with the time it happened in the `at` member.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Confirmation {
    /// The service function call whose accepted result is the receipt.
    pub receipt: String,
    /// The state that closes the work.
    pub state: String,
    /// The response member that carries the time the state was reached.
    pub at: String,
}

impl Confirmation {
    /// The members every answer carries, beside the declared time.
    pub(crate) const MEMBERS: [&'static str; 5] =
        ["receiptId", "recordId", "revision", "state", "observedAt"];
    /// The members of the accepted result that identify the receipt. The last
    /// two repeat the record and revision of the request.
    pub(crate) const RECEIPT: [&'static str; 3] = ["receiptId", "recordId", "revision"];

    fn well_formed(&self, flow: &Workflow) -> bool {
        matches!(flow.steps.get(&self.receipt), Some(Step::Call { call, .. })
                if call.operation == Operation::InvokeServiceFunction)
            && LocalId::new(self.state.as_str()).is_ok()
            && !self.at.is_empty()
            && self.at.len() <= 64
            && self.at.bytes().all(|byte| byte.is_ascii_alphanumeric())
            && !Self::MEMBERS.contains(&self.at.as_str())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LateDecision {
    pub from: String,
    pub policy: String,
    pub limit_seconds: u32,
    /// Member of data.domainData that holds the register's status code.
    pub status_field: String,
    /// The one code that proves the reviewed revision was submitted.
    pub submitted_status: ExternalId,
}

impl LateDecision {
    pub(crate) fn submitted(&self, record: &Value) -> bool {
        record["data"]["domainData"][&self.status_field].as_str() == Some(&*self.submitted_status)
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum WorkResolution {
    /// Keep the work open. An operator reference cannot confirm a product decision.
    #[default]
    SourceConfirmationRequired,
    /// An authorized operator may attest that the office completed administrative work.
    RecordedReference,
}

impl WorkResolution {
    fn requires_source(&self) -> bool {
        *self == Self::SourceConfirmationRequired
    }
}

/// How a step computes its value: a pure Transform over references, an
/// object built member by member from references and nested objects, or one
/// reference.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged, deny_unknown_fields)]
pub enum Mapping {
    // Frozen v1alpha1 snapshots and semantic revisions keep this member.
    // Authoring and operator explanations use the Transform vocabulary.
    Function {
        function: String,
        inputs: BTreeMap<String, Reference>,
    },
    Fields {
        fields: BTreeMap<String, Member>,
    },
    Compare {
        compare: crate::compare::Compare,
    },
    Reference(Reference),
}

/// One member of a fields mapping: a reference, or a nested object built
/// the same way. A member never calls a Transform.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(untagged)]
pub enum Member {
    Reference(Reference),
    Fields(Fields),
}

/// A nested object a fields member builds, written `{"type": "fields",
/// "fields": {...}}`. The tag is a field rather than a serde tag so that
/// unknown members stay refused.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Fields {
    #[serde(rename = "type")]
    pub kind: FieldsTag,
    pub fields: BTreeMap<String, Member>,
}

/// The `type` of a nested fields member.
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum FieldsTag {
    #[default]
    #[serde(rename = "fields")]
    Fields,
}

/// A value a mapping reads. A path is an RFC 6901 JSON Pointer into the
/// workflow input or the referenced step's output.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Reference {
    Input {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    Step {
        step: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
    },
    Literal {
        value: Value,
    },
}

/// The longest reference path accepted.
pub(crate) const MAXIMUM_PATH_CHARS: usize = 256;
/// The most members one fields mapping builds, counted across its levels:
/// a nested object is one member, and so is each of its own members.
pub(crate) const MAXIMUM_FIELDS: usize = 64;
/// The deepest a fields mapping nests, counting the outermost mapping as 1.
pub(crate) const MAXIMUM_FIELDS_DEPTH: usize = 4;
pub(crate) const MAXIMUM_STEPS: usize = 64;
pub(crate) const MAXIMUM_CASES: usize = 32;

/// An RFC 6901 pointer below the root: `~` only as `~0` or `~1`.
pub(crate) fn valid_pointer(text: &str) -> bool {
    text.starts_with('/')
        && text.chars().count() <= MAXIMUM_PATH_CHARS
        && text
            .split('~')
            .skip(1)
            .all(|escaped| escaped.starts_with(['0', '1']))
}

/// A member name a fields mapping writes, matching the product wire names.
pub(crate) fn valid_field_name(name: &str) -> bool {
    name.len() <= 64
        && name.bytes().next().is_some_and(|c| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

impl Mapping {
    fn explain(&self) -> Value {
        match self {
            Self::Function { function, inputs } => {
                serde_json::json!({"transform":function,"inputs":inputs})
            }
            mapping => serde_json::json!(mapping),
        }
    }

    /// Each reference with its member path below the mapping.
    pub(crate) fn references(&self) -> Vec<(String, &Reference)> {
        match self {
            Self::Function { inputs, .. } => inputs
                .iter()
                .map(|(name, reference)| (format!(".inputs.{name}"), reference))
                .collect(),
            Self::Fields { fields } => {
                let mut references = Vec::new();
                member_references(fields, "", &mut references);
                references
            }
            Self::Compare { compare } => compare.references(),
            Self::Reference(reference) => vec![(String::new(), reference)],
        }
    }

    /// Where the value at this path of the result comes from, with the rest of
    /// the path below it. `None` when a Transform or a comparison builds it, or
    /// when a literal does not hold it.
    fn source_of(&self, path: &[&str]) -> Option<Reference> {
        match self {
            Self::Fields { fields } => member_source(fields, path),
            Self::Reference(reference) => reference.below(path),
            Self::Function { .. } | Self::Compare { .. } => None,
        }
    }
}

fn member_source(fields: &BTreeMap<String, Member>, path: &[&str]) -> Option<Reference> {
    let (name, rest) = path.split_first()?;
    match fields.get(*name)? {
        Member::Reference(reference) => reference.below(rest),
        Member::Fields(nested) => member_source(&nested.fields, rest),
    }
}

impl Reference {
    /// The reference to a member below this one, always with its full path.
    fn below(&self, path: &[&str]) -> Option<Self> {
        let rest: String = path.iter().map(|name| format!("/{name}")).collect();
        let whole = |path: &Option<String>| Some(path.clone().unwrap_or_default() + &rest);
        Some(match self {
            Self::Input { path } => Self::Input { path: whole(path) },
            Self::Step { step, path } => Self::Step {
                step: step.clone(),
                path: whole(path),
            },
            Self::Literal { value } => Self::Literal {
                value: value.pointer(&rest)?.clone(),
            },
        })
    }
}

/// Each reference below a fields mapping, nested members included, with its
/// member path such as `.fields.premises.fields.district`.
fn member_references<'a>(
    fields: &'a BTreeMap<String, Member>,
    prefix: &str,
    references: &mut Vec<(String, &'a Reference)>,
) {
    for (name, member) in fields {
        let path = format!("{prefix}.fields.{name}");
        match member {
            Member::Reference(reference) => references.push((path, reference)),
            Member::Fields(nested) => member_references(&nested.fields, &path, references),
        }
    }
}

/// Refuse the first member of a fields mapping that breaks its bounds, in
/// name order depth first: a name a product cannot carry, a 65th member
/// across the levels, or a fifth level.
fn fields_bounds(
    fields: &BTreeMap<String, Member>,
    prefix: &str,
    depth: usize,
    count: &mut usize,
) -> Result<()> {
    for (name, member) in fields {
        let path = format!("{prefix}.fields.{name}");
        if !valid_field_name(name) {
            return Err(authored(
                "mapping.reference",
                &format!("{prefix}.fields"),
                "expected fields named by ASCII letters, digits, hyphens or underscores, starting with a letter",
                "Rename the fields to the members the target declares.",
            ));
        }
        *count += 1;
        if *count > MAXIMUM_FIELDS {
            return Err(authored(
                "mapping.fields-count",
                &path,
                "This fields mapping builds more than 64 members across its levels.",
                "Remove members, or build part of the value in an earlier step.",
            ));
        }
        if let Member::Fields(nested) = member {
            if depth == MAXIMUM_FIELDS_DEPTH {
                return Err(authored(
                    "mapping.fields-depth",
                    &path,
                    "This fields mapping nests deeper than 4 levels.",
                    "Flatten it, or build the inner value in an earlier step.",
                ));
            }
            fields_bounds(&nested.fields, &path, depth + 1, count)?;
        }
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Call {
    pub alias: String,
    #[serde(rename = "as", default, skip_serializing_if = "CallAs::is_service")]
    pub call_as: CallAs,
    pub connection: String,
    pub operation: Operation,
}

/// An accepted call and the typed completion it exposes.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionReference {
    pub step: String,
    pub name: String,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Presentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub steps: BTreeMap<String, Value>,
    /// The name of each office with a prepared work list, by its identifier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub offices: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub calendar_triggers: BTreeMap<String, TriggerPresentation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub event_triggers: BTreeMap<String, TriggerPresentation>,
}

/// The wording of one event trigger, outside the Workflow revision.
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct TriggerPresentation {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourceReference {
    pub target: String,
    pub source: registry_platform_yaml::Source,
}

/// Effective limits may narrow, never widen, the platform pure profile.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FunctionLimits {
    pub operations: u64,
    pub call_levels: usize,
    pub expression_depth: usize,
    pub string_bytes: usize,
    pub array_items: usize,
    pub map_entries: usize,
    pub source_bytes: usize,
}

impl Default for FunctionLimits {
    fn default() -> Self {
        Self {
            operations: MAXIMUM_FUNCTION_OPERATIONS as u64,
            call_levels: MAXIMUM_FUNCTION_CALL_LEVELS as usize,
            expression_depth: MAXIMUM_FUNCTION_EXPRESSION_DEPTH as usize,
            string_bytes: MAXIMUM_FUNCTION_STRING_BYTES as usize,
            array_items: MAXIMUM_FUNCTION_ARRAY_ITEMS as usize,
            map_entries: MAXIMUM_FUNCTION_MAP_ENTRIES as usize,
            source_bytes: MAXIMUM_FUNCTION_SOURCE_BYTES as usize,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionDefinition {
    pub runtime: String,
    pub profile: String,
    pub capabilities: BTreeSet<String>,
    pub abi: String,
    pub source: String,
    pub entrypoint: String,
    pub inputs: BTreeMap<String, Value>,
    pub output: Value,
    pub limits: FunctionLimits,
    pub revision: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolvedOperation {
    pub uses: Operation,
    pub connection: String,
    pub input: Value,
    pub output: Value,
    pub refusal: Option<Value>,
    pub completions: BTreeMap<String, CompletionDefinition>,
    pub revision: String,
    /// The pinned pure Transform that turns an external command's saved
    /// command and bounded provider response into an accepted result, a
    /// declared refusal or an uncertain outcome. Present only on
    /// `external.command/v1`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interpret: Option<String>,
    /// The bounded provider response the interpretation Transform reads.
    /// Present only on `external.command/v1`, whose `output` is the
    /// interpreted accepted result.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Value>,
    /// The one service function `service.invoke-function/v1` calls. Present only on that operation; the
    /// runtime connection must bind the same function.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_function: Option<String>,
    /// The procedure's owner wrote this question. The engine fills in the
    /// piece of work and the subject's digest before the request is sent.
    /// Present only on `casework.submit-review-request/v1`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub own_work: bool,
    /// The run keeps only the declared fields of the reply. Present only on
    /// calls to an outside service, and in the revision only when it is written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keep: Option<crate::kept::Keep>,
    /// Exact reviewed Evidence question, without personal bindings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<crate::evidence::Question>,
    /// Exact imported specialization, when the owning product exports one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<crate::breg_action::ActionContract>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CompletionDefinition {
    pub kind: CompletionKind,
    pub output: Value,
    pub revision: String,
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(
    tag = "type",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum CompletionKind {
    CaseworkResult {},
    /// The decision on a BReg Proposal the run started, submitted or read,
    /// settled only from the current Proposal Get.
    BregProposal {},
    /// The authoritative status of the exact collection this call accepted.
    PaymentCollection {},
    /// The authoritative status of the exact disbursement this call accepted.
    PaymentDisbursement {},
    BoundedPoll {
        interpret: String,
        interval_seconds: u32,
    },
}

/// The longest wait a wait-for step declares, in seconds: one year, the
/// longest run deadline.
pub(crate) const MAXIMUM_WAIT_SECONDS: u32 = 31_536_000;

/// What an ending means for the person whose case it is. It is a label for
/// people: it never changes what a run does and is no proof of a decision.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum Meaning {
    /// The person received what the case was about.
    Granted,
    /// Somebody decided against it.
    Refused,
    /// Nobody decided: the request was taken back, cancelled, replaced or too late.
    ClosedWithoutDecision,
    /// None of the other three.
    Other,
}

impl Meaning {
    pub(crate) const ALL: [Self; 4] = [
        Self::Granted,
        Self::Refused,
        Self::ClosedWithoutDecision,
        Self::Other,
    ];

    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Granted => "granted",
            Self::Refused => "refused",
            Self::ClosedWithoutDecision => "closed-without-decision",
            Self::Other => "other",
        }
    }

    /// The one term that people read for this value.
    pub(crate) const fn words(self) -> &'static str {
        match self {
            Self::Granted => "Granted",
            Self::Refused => "Refused",
            Self::ClosedWithoutDecision => "Closed without a decision",
            Self::Other => "Something else",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Step {
    WaitUntil {
        #[serde(rename = "waitUntil")]
        wait_until: Mapping,
        next: String,
    },
    WaitFor {
        #[serde(rename = "completion")]
        wait_for: CompletionReference,
        /// The time for this wait in elapsed seconds, or `limit`.
        #[serde(
            rename = "timeoutSeconds",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        timeout_seconds: Option<u32>,
        /// The time for this wait in calendar dates, or `timeout_seconds`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        limit: Option<WaitLimit>,
        next: String,
        #[serde(rename = "onTimeout", default, skip_serializing_if = "Option::is_none")]
        on_timeout: Option<String>,
        #[serde(rename = "onCancel", default, skip_serializing_if = "Option::is_none")]
        on_cancel: Option<String>,
        /// The earlier wait for the same request that stores this answer.
        #[serde(rename = "resultOf", default, skip_serializing_if = "Option::is_none")]
        result_of: Option<String>,
    },
    Call {
        call: Call,
        input: Mapping,
        next: String,
        #[serde(rename = "onFailure", default, skip_serializing_if = "Option::is_none")]
        on_failure: Option<String>,
        #[serde(
            rename = "onDeclaredRefusal",
            default,
            skip_serializing_if = "Option::is_none"
        )]
        on_declared_refusal: Option<String>,
        /// The wait that stores the answer when a withdrawal comes too late.
        #[serde(rename = "resultOf", default, skip_serializing_if = "Option::is_none")]
        result_of: Option<String>,
    },
    Choose {
        choose: Mapping,
        cases: BTreeMap<String, String>,
    },
    Finish {
        #[serde(rename = "outcome")]
        finish: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<Mapping>,
        /// Absent when the author did not state it. Never guess it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        meaning: Option<Meaning>,
    },
}

impl Step {
    /// Each transition with the authored member that holds it.
    pub(crate) fn edges(&self) -> Vec<(&'static str, &str)> {
        match self {
            Self::WaitUntil { next, .. } => vec![("next", next)],
            Self::Call {
                next,
                on_failure,
                on_declared_refusal,
                ..
            } => std::iter::once(("next", next.as_str()))
                .chain(on_failure.iter().map(|step| ("onFailure", step.as_str())))
                .chain(
                    on_declared_refusal
                        .iter()
                        .map(|step| ("onDeclaredRefusal", step.as_str())),
                )
                .collect(),
            Self::WaitFor {
                next,
                on_timeout,
                on_cancel,
                ..
            } => std::iter::once(("next", next.as_str()))
                .chain(on_timeout.iter().map(|step| ("onTimeout", step.as_str())))
                .chain(on_cancel.iter().map(|step| ("onCancel", step.as_str())))
                .collect(),
            Self::Choose { cases, .. } => cases
                .values()
                .map(|step| ("cases", step.as_str()))
                .collect(),
            Self::Finish { .. } => vec![],
        }
    }
    fn targets(&self) -> Vec<&str> {
        self.edges().into_iter().map(|(_, target)| target).collect()
    }
    /// The authored member that holds this step's mapping.
    pub(crate) fn role(&self) -> &'static str {
        match self {
            Self::WaitUntil { .. } => "waitUntil",
            Self::WaitFor { .. } => "waitFor",
            Self::Call { .. } => "input",
            Self::Choose { .. } => "choose",
            Self::Finish { .. } => "output",
        }
    }
    pub(crate) fn mapping(&self) -> Option<&Mapping> {
        match self {
            Self::WaitUntil { wait_until, .. } => Some(wait_until),
            Self::WaitFor { .. } => None,
            Self::Call { input, .. } => Some(input),
            Self::Choose { choose, .. } => Some(choose),
            Self::Finish { output, .. } => output.as_ref(),
        }
    }
    /// The earlier wait whose result this step may deliver.
    pub(crate) fn result_of(&self) -> Option<&str> {
        match self {
            Self::WaitFor { result_of, .. } | Self::Call { result_of, .. } => result_of.as_deref(),
            _ => None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Snapshot {
    workflow: Workflow,
    sources: BTreeMap<String, String>,
    adapter_abi: String,
    interpreter_abi: String,
    schema_abi: String,
    operation_identities: Vec<OperationIdentity>,
}

/// The names a person reads in a run's status, from its sealed snapshot.
#[derive(Default)]
pub(crate) struct SnapshotSummary {
    pub workflow_label: Option<String>,
    /// The name of the field that operators know the case by.
    pub case_reference_label: Option<String>,
    /// Step metadata by step, for `step_label`.
    pub steps: BTreeMap<String, Value>,
    /// The office that a stopped run belongs to: the one of the run limit, or
    /// of the ending that the run continues.
    pub office: Option<String>,
    /// Office names by identifier.
    pub offices: BTreeMap<String, String>,
    /// The configured connection by step, for a step that has one.
    pub connections: BTreeMap<String, String>,
}

/// What a sealed snapshot says without being compiled, for a run whose
/// definition this version refuses. A part that cannot be read is absent.
#[derive(Default)]
pub(crate) struct FrozenFacts {
    /// The interface of each connection by its name, or none if it is unknown.
    pub connections: Option<BTreeMap<String, String>>,
    /// The work of the run limit.
    pub deadline_follow_up: Option<FollowUp>,
    /// The step whose request each wait follows.
    pub waits: BTreeMap<String, String>,
    /// The operation revision that each call was reviewed with.
    pub revisions: BTreeMap<String, String>,
}

impl FrozenFacts {
    pub(crate) fn read(snapshot: &str) -> Self {
        fn part<T: serde::de::DeserializeOwned>(value: &Value) -> Option<T> {
            T::deserialize(value).ok()
        }
        let snapshot: Value = serde_json::from_str(snapshot).unwrap_or_default();
        let workflow = &snapshot["workflow"];
        Self {
            connections: part(&workflow["connections"]),
            deadline_follow_up: part(&workflow["deadlineFollowUp"]),
            waits: workflow["steps"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(wait, step)| {
                    Some((
                        wait.clone(),
                        step["completion"]["step"].as_str()?.to_owned(),
                    ))
                })
                .collect(),
            revisions: workflow["steps"]
                .as_object()
                .into_iter()
                .flatten()
                .filter_map(|(name, step)| {
                    let operation = &workflow["operations"][step["call"]["alias"].as_str()?];
                    Some((name.clone(), operation["revision"].as_str()?.to_owned()))
                })
                .collect(),
        }
    }
}

/// The authored label of a step.
pub(crate) fn step_label(steps: &BTreeMap<String, Value>, step: &str) -> Option<String> {
    steps.get(step)?.get("label")?.as_str().map(str::to_owned)
}

/// The authored labels of a sealed workflow snapshot for a run that continues
/// `ending` if one is named, with the connection of each step. It never
/// compiles the snapshot, so status stays readable for a run whose definition
/// this version refuses.
pub(crate) fn snapshot_summary(snapshot: &str, ending: Option<&str>) -> Result<SnapshotSummary> {
    #[derive(Deserialize)]
    struct Frozen {
        workflow: FrozenWorkflow,
    }
    #[derive(Deserialize)]
    struct FrozenWorkflow {
        #[serde(default)]
        presentation: FrozenPresentation,
        #[serde(default, rename = "caseReference")]
        case_reference: Option<FrozenReference>,
        #[serde(default, rename = "deadlineFollowUp")]
        deadline_follow_up: Option<FrozenWork>,
        #[serde(default, rename = "followUp")]
        follow_up: BTreeMap<String, FrozenWork>,
        #[serde(default)]
        steps: BTreeMap<String, FrozenStep>,
    }
    #[derive(Deserialize)]
    struct FrozenStep {
        call: Option<FrozenCall>,
        completion: Option<FrozenCompletion>,
    }
    #[derive(Deserialize)]
    struct FrozenCall {
        connection: String,
    }
    #[derive(Deserialize)]
    struct FrozenCompletion {
        step: String,
    }
    #[derive(Deserialize)]
    struct FrozenReference {
        label: String,
    }
    #[derive(Deserialize)]
    struct FrozenWork {
        office: String,
    }
    #[derive(Default, Deserialize)]
    struct FrozenPresentation {
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        steps: BTreeMap<String, Value>,
        #[serde(default)]
        offices: BTreeMap<String, String>,
    }
    let mut frozen: Frozen =
        serde_json::from_str(snapshot).map_err(|_| fail("definition.snapshot"))?;
    let work = match ending {
        Some(ending) => frozen.workflow.follow_up.remove(ending),
        None => frozen.workflow.deadline_follow_up,
    };
    // The same rule as `Workflow::connection_of`.
    let steps = &frozen.workflow.steps;
    let connections = steps
        .iter()
        .filter_map(|(name, step)| {
            let caller = match &step.completion {
                Some(completion) => steps.get(&completion.step)?,
                None => step,
            };
            Some((name.clone(), caller.call.as_ref()?.connection.clone()))
        })
        .collect();
    Ok(SnapshotSummary {
        connections,
        workflow_label: frozen.workflow.presentation.label,
        case_reference_label: frozen.workflow.case_reference.map(|field| field.label),
        steps: frozen.workflow.presentation.steps,
        office: work.map(|work| work.office),
        offices: frozen.workflow.presentation.offices,
    })
}

/// The first operation a snapshot names that the catalog no longer registers,
/// so a removed operation is refused by name instead of as a shapeless snapshot.
fn unregistered_operation(snapshot: &serde_json::Value) -> Option<&str> {
    let uses = snapshot["workflow"]["operations"]
        .as_object()
        .into_iter()
        .flat_map(|operations| operations.values())
        .filter_map(|operation| operation["uses"].as_str());
    let identities = snapshot["operationIdentities"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|identity| identity["id"].as_str());
    uses.chain(identities)
        .find(|identifier| crate::protocol::Operation::parse(identifier).is_none())
}

fn operation_identities(workflow: &Workflow) -> Vec<OperationIdentity> {
    let mut identities: Vec<_> = workflow
        .steps
        .values()
        .filter_map(|step| match step {
            Step::Call { call, .. } => Some(call.operation.identity()),
            _ => None,
        })
        .collect();
    identities.extend(
        workflow
            .messages()
            .map(|(call, _)| call.operation.identity()),
    );
    identities.sort_by(|a, b| a.id.cmp(&b.id));
    identities.dedup();
    identities
}

#[derive(Default)]
struct DefinitionCacheEntries {
    by_snapshot: HashMap<String, Arc<Definition>>,
    by_digest: HashMap<String, Arc<Definition>>,
}

/// Compiled definitions keyed by the digest of their snapshot text and semantic
/// workflow revision, so one worker serving several flows compiles each pinned
/// or in-flight snapshot once.
///
/// The bound holds every flow a deployment serves plus the snapshots its
/// in-flight runs still carry. When it is full, the cache starts again from
/// empty rather than tracking use, and a refused snapshot is never kept.
pub struct DefinitionCache {
    limit: usize,
    entries: Mutex<DefinitionCacheEntries>,
}

impl DefinitionCache {
    pub fn new(limit: usize) -> Self {
        Self {
            limit: limit.max(1),
            entries: Mutex::new(DefinitionCacheEntries::default()),
        }
    }

    /// Keep an already compiled definition, such as a pinned package's.
    pub fn seed(&self, definition: Arc<Definition>) -> Result<()> {
        let key = sha256_uri(definition.snapshot()?.as_bytes());
        self.insert(key, definition);
        Ok(())
    }

    /// Return the compiled definition for this snapshot text, compiling it
    /// outside the lock when it is not cached.
    pub fn get(&self, snapshot: &str) -> Result<Arc<Definition>> {
        let key = sha256_uri(snapshot.as_bytes());
        if let Some(definition) = self.lock().by_snapshot.get(&key) {
            return Ok(definition.clone());
        }
        let definition = Arc::new(Definition::from_snapshot(snapshot)?);
        self.insert(key, definition.clone());
        Ok(definition)
    }

    /// Return an already compiled definition matching the semantic workflow
    /// revision `digest`, without decrypting or reparsing a stored snapshot.
    pub fn get_by_digest(&self, digest: &str) -> Option<Arc<Definition>> {
        self.lock().by_digest.get(digest).cloned()
    }

    pub fn len(&self) -> usize {
        self.lock().by_snapshot.len()
    }

    pub fn is_empty(&self) -> bool {
        self.lock().by_snapshot.is_empty()
    }

    fn insert(&self, key: String, definition: Arc<Definition>) {
        let mut entries = self.lock();
        if !entries.by_snapshot.contains_key(&key) && entries.by_snapshot.len() >= self.limit {
            entries.by_snapshot.clear();
            entries.by_digest.clear();
        }
        entries
            .by_digest
            .insert(definition.digest.clone(), definition.clone());
        entries.by_snapshot.insert(key, definition);
    }

    /// A panic while the lock was held leaves only whole entries behind, so
    /// the map stays usable.
    fn lock(&self) -> std::sync::MutexGuard<'_, DefinitionCacheEntries> {
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Workflow {
    /// Whether stopping a run now would drop a review that the workflow hands
    /// to an office: a cutoff wait, or one that a correction repeats, whose
    /// request may have been accepted and has no result yet. `in_flight` is a
    /// step whose effect is not yet known.
    ///
    /// A correction keeps the outputs of the previous visit until the next one
    /// replaces them, so there the latest request of each question decides.
    pub(crate) fn cancel_leaves_review_open(
        &self,
        in_flight: Option<&str>,
        outputs: &BTreeMap<String, Value>,
        identities: &ReviewIdentities,
    ) -> bool {
        self.deadline_follow_up.is_some()
            && self.steps.iter().any(|(wait, step)| {
                let Step::WaitFor { wait_for, .. } = step else {
                    return false;
                };
                let repeats = self.asks_review(&wait_for.step) && self.repeats(wait);
                if !repeats && !self.completion_cutoffs.contains(wait) {
                    return false;
                }
                // A completed withdrawal closed the request, whichever reply
                // it got. A repeated one marks its request as ended instead:
                // the next visit drops its output.
                let withdrawn = self.steps.keys().any(|step| {
                    self.withdraws(step) == Some(wait_for.step.as_str())
                        && outputs.contains_key(step)
                });
                in_flight == Some(wait_for.step.as_str())
                    || !withdrawn
                        && if self.correction_routes.is_empty() {
                            outputs.contains_key(&wait_for.step)
                                && !outputs.contains_key(self.answer_step(wait))
                        } else {
                            identities.open_request(&wait_for.step).is_some()
                        }
            })
    }

    /// The step that submitted the review request this step withdraws.
    pub(crate) fn withdraws(&self, step: &str) -> Option<&str> {
        let Step::Call {
            call,
            input: Mapping::Fields { fields },
            ..
        } = self.steps.get(step)?
        else {
            return None;
        };
        if call.operation != Operation::CancelReviewRequest {
            return None;
        }
        match fields.get("request")? {
            Member::Reference(Reference::Step { step, path: None }) => Some(step),
            _ => None,
        }
    }

    /// The step under whose name the answer this wait receives is stored.
    pub(crate) fn answer_step<'a>(&'a self, wait: &'a str) -> &'a str {
        self.steps
            .get(wait)
            .and_then(Step::result_of)
            .unwrap_or(wait)
    }

    /// The one proof that a result answers the request of the wait `wait`,
    /// whether that wait, a later wait or a withdrawal delivers it. It names
    /// the accepted request, subject, policy version and submission, does not
    /// predate the corrected record, and was not used before.
    pub(crate) fn accept_answer(
        &self,
        wait: &str,
        result: &Value,
        outputs: &BTreeMap<String, Value>,
        identities: &mut ReviewIdentities,
    ) -> bool {
        let Some(Step::WaitFor { wait_for, .. }) = self.steps.get(wait) else {
            return false;
        };
        let correlated = !self.asks_review(&wait_for.step)
            || outputs.get(&wait_for.step).is_some_and(|accepted| {
                ["requestId", "subject", "policy", "submissionDigest"]
                    .iter()
                    .all(|member| {
                        accepted
                            .get(member)
                            .is_some_and(|expected| result.get(member) == Some(expected))
                    })
            });
        correlated
            && self.review_follows_submission(wait, result, outputs)
            && self.record_review_identity(wait, result, identities)
    }
}

impl Definition {
    pub fn load(project: &Path) -> Result<Self> {
        Self::load_project(project).map(|(definition, _)| definition)
    }

    /// Load an authored project with the workflow document its findings are
    /// placed in.
    pub(crate) fn load_project(project: &Path) -> Result<(Self, Document)> {
        Self::require_starter(Self::load_for_check(project)?)
    }

    /// Load the project of a package that is installed already, to compare the
    /// two. It is not held to the rules for a new package: a rule that came
    /// later must not stop the service of the cases that are open.
    pub fn load_installed(project: &Path) -> Result<Self> {
        let (workflow, document, sources) = Self::read_authored(project)?;
        let definition = Self::compile_authored(workflow, &document, sources)?;
        Self::require_starter((definition, document)).map(|(definition, _)| definition)
    }

    pub(crate) fn for_candidate(
        bytes: &[u8],
        candidate: crate::authoring::CandidateInputs<'_>,
    ) -> Result<(Self, Document)> {
        let (workflow, document) = crate::authoring::parse_candidate(bytes, candidate)?;
        let mut sources = BTreeMap::new();
        if let Some(source) = candidate.transforms {
            sources.insert(crate::authoring::CANDIDATE_SOURCE.into(), source.to_owned());
        }
        Self::require_starter(Self::check_authored(workflow, document, sources)?)
    }

    fn require_starter((definition, document): (Self, Document)) -> Result<(Self, Document)> {
        definition
            .require_party_step()
            .map_err(|error| crate::authoring::positioned(&document, error))?;
        Ok((definition, document))
    }

    /// Only `check` defers the party-step finding to the directory check so
    /// it can also report a calendar-only runtime's missing starter.
    pub(crate) fn load_for_check(project: &Path) -> Result<(Self, Document)> {
        let (workflow, document, sources) = Self::read_authored(project)?;
        Self::check_authored(workflow, document, sources)
    }

    fn read_authored(project: &Path) -> Result<(Workflow, Document, BTreeMap<String, String>)> {
        let project = project
            .canonicalize()
            .map_err(|_| fail("definition.read").at(project, ""))?;
        let read = crate::project_read::ProjectRead::start(&project, false)?;
        let path = project.join("workflow.yaml");
        let bytes = read_bytes(&path, MAX_DOCUMENT_BYTES).map_err(|error| {
            // A draft-only installation has no executable source. Identify it
            // without reading through the working copy or falling back to it.
            let draft = project.join("draft");
            if path.symlink_metadata().is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
                && draft.symlink_metadata().is_ok_and(|m| m.is_dir())
                && draft.join("workflow.yaml").symlink_metadata().is_ok_and(|m| m.is_file())
                && (draft.join("procedure.bpmn").symlink_metadata().is_ok_and(|m| m.is_file())
                    || project.join("dependencies.yaml").symlink_metadata().is_ok_and(|m| m.is_file()))
            {
                CoordinatorError::new("procedure.draft", "This installation has a draft but no checked workflow.")
                    .at(&path, "").suggest("Reopen the installation to continue editing. Only a checked workflow can be packaged.")
            } else {
                error
            }
        })?;
        let (workflow, document) = crate::authoring::parse_project(&path, &bytes)?;
        let mut sources = BTreeMap::new();
        for (name, function) in &workflow.functions {
            if !sources.contains_key(&function.source) {
                let source_path = crate::authoring::asset_path(&project, &function.source)
                    .map_err(|error| {
                        crate::authoring::positioned(
                            &document,
                            error.at(&path, format!("/transforms/{name}/source")),
                        )
                    })?;
                let source = read_text(&source_path, MAXIMUM_FUNCTION_SOURCE_BYTES as usize)
                    .map_err(|error| {
                        crate::authoring::positioned(
                            &document,
                            error.at(&path, format!("/transforms/{name}/source")),
                        )
                    })?;
                sources.insert(function.source.clone(), source);
            }
        }
        if document.root().pointer("/authoring").is_some() {
            read.finish()?;
        }
        Ok((workflow, document, sources))
    }

    fn compile_authored(
        mut workflow: Workflow,
        document: &Document,
        sources: BTreeMap<String, String>,
    ) -> Result<Self> {
        seal_revisions(&mut workflow, &sources)?;
        Self::restore_checked(Snapshot {
            operation_identities: operation_identities(&workflow),
            workflow,
            sources,
            adapter_abi: ADAPTER_ABI.into(),
            interpreter_abi: INTERPRETER_ABI.into(),
            schema_abi: SCHEMA_ABI.into(),
        })
        .map_err(|findings| crate::authoring::placed(document, findings))
    }

    fn check_authored(
        workflow: Workflow,
        mut document: Document,
        sources: BTreeMap<String, String>,
    ) -> Result<(Self, Document)> {
        let definition = Self::compile_authored(workflow, &document, sources)?;
        // Authoring holds a project to the static mapping checks; a restored
        // snapshot is not, so an admitted run never fails on a stricter check.
        let mut findings = check_mappings(&definition.workflow);
        findings.extend(crate::event_trigger::mapping_findings(&definition.workflow));
        findings.extend(crate::case_reference::findings(&definition.workflow));
        findings.extend(crate::mapping_check::check_confirmations(
            &definition.workflow,
        ));
        findings.extend(definition.workflow.repeated_questions());
        findings.extend(slow_checks(&definition.workflow));
        if !findings.is_empty() {
            return Err(crate::authoring::placed(&document, findings));
        }
        for warning in crate::follow_check::warnings(&definition.workflow, &document) {
            document.push_warning(warning);
        }
        acting_for_warnings(&definition.workflow, &mut document);
        unowned_stop_warning(&definition.workflow, &mut document);
        case_limit_warnings(&definition.workflow, &mut document);
        person_close_warnings(&definition.workflow, &mut document);
        Ok((definition, document))
    }

    pub fn from_snapshot(snapshot: &str) -> Result<Self> {
        if snapshot.len() > MAX_SNAPSHOT_BYTES {
            return Err(fail("definition.snapshot-limit"));
        }
        let value = registry_platform_canonical_json::parse_json_strict(snapshot.as_bytes())
            .map_err(|_| fail("definition.snapshot"))?;
        if let Some(removed) = unregistered_operation(&value) {
            return Err(CoordinatorError::new(
                "definition.operation-removed",
                format!("the sealed workflow snapshot uses operation `{removed}`, which this Coordinator does not provide"),
            )
            .suggest(format!("Remove `{removed}` from the workflow project, rerun check, reseal it with coordinatorctl package, and apply the new package.")));
        }
        let frozen = serde_json::from_value(value).map_err(|_| fail("definition.snapshot"))?;
        let definition = Self::restore(frozen)?;
        definition.require_party_step()?;
        Ok(definition)
    }

    pub(crate) fn require_party_step(&self) -> Result<()> {
        if self.workflow.acting_for.is_some() && self.workflow.party_targets().next().is_none() {
            return Err(authored(
                "coordinator.acting-for.unverified-source",
                "/workflow/actingFor",
                "workflow.actingFor is declared but no step is called as: party, so no register checks the party.",
                "Add as: party to the BReg steps that act for the party, or remove workflow.actingFor.",
            ));
        }
        Ok(())
    }

    /// Give a pinned package's restore refusal its operator context. The
    /// finding keeps its own code; the message names the package digest and
    /// workflow, and operator advice replaces the authoring location and fix.
    /// A circular `$ref` keeps both, because the operator cannot find it otherwise.
    pub fn package_refused(
        mut finding: CoordinatorError,
        digest: &str,
        snapshot: &str,
    ) -> CoordinatorError {
        let workflow = serde_json::from_str::<Value>(snapshot)
            .ok()
            .and_then(|value| value["workflow"]["id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "that cannot be read".to_owned());
        let (mut place, mut advice) = (String::new(), PACKAGE_REFUSED_ADVICE.to_owned());
        if finding.code == "coordinator.definition.circular-reference" {
            let field = finding.field.as_deref().unwrap_or_default();
            let fix = finding.suggested_action.as_deref().unwrap_or_default();
            place = format!(": {field}: {}", finding.message);
            advice = format!("{fix} {advice}");
        }
        finding.message = format!(
            "this Coordinator version does not restore pinned package {digest} of workflow {workflow} ({}){place}",
            finding.code
        );
        finding.suggested_action = Some(advice.into());
        finding.file = None;
        finding.field = None;
        finding.diagnostics = Box::default();
        finding
    }

    /// Refuse to act on a run whose retained definition does not restore,
    /// naming the run, its workflow and the original finding.
    pub fn run_refused(
        finding: &CoordinatorError,
        run: impl std::fmt::Display,
        workflow: &str,
    ) -> CoordinatorError {
        CoordinatorError::new(
            "definition-refused",
            format!(
                "this Coordinator version does not restore the retained definition of run {run} of workflow {workflow} ({})",
                finding.code
            ),
        )
        .suggest(HELD_RUN_ADVICE)
    }

    fn restore(frozen: Snapshot) -> Result<Self> {
        Self::restore_checked(frozen).map_err(|findings| {
            findings
                .into_iter()
                .next()
                .unwrap_or_else(|| fail("definition.shape"))
        })
    }

    /// Restore a snapshot, or report every independent refusal of it.
    fn restore_checked(frozen: Snapshot) -> std::result::Result<Self, Vec<CoordinatorError>> {
        let source_names = frozen
            .workflow
            .functions
            .values()
            .map(|function| function.source.as_str())
            .collect::<BTreeSet<_>>();
        if source_names != frozen.sources.keys().map(String::as_str).collect() {
            return Err(vec![fail("definition.abi")]);
        }
        let operations_match = frozen.operation_identities
            == operation_identities(&frozen.workflow)
            && frozen
                .operation_identities
                .iter()
                .all(OperationIdentity::matches_registered);
        if !operations_match
            || frozen.adapter_abi != ADAPTER_ABI
            || frozen.interpreter_abi != INTERPRETER_ABI
            || frozen.schema_abi != SCHEMA_ABI
        {
            return Err(vec![fail("definition.abi")]);
        }
        let functions = Transforms::compile(&frozen.sources, &frozen.workflow.functions);
        let mut findings = workflow_findings(&frozen.workflow, functions.as_ref().ok());
        let mut resealed = frozen.workflow.clone();
        match seal_revisions(&mut resealed, &frozen.sources) {
            Ok(()) if resealed != frozen.workflow => findings.push(fail("definition.abi")),
            Err(error) => findings.push(error),
            _ => {}
        }
        let functions = functions.map_err(|refused| findings.extend(refused)).ok();
        let input_schema = compile_schema(&frozen.workflow.input)
            .map_err(|error| findings.push(error.at("workflow.yaml", "input")))
            .ok();
        if !frozen.workflow.calendar_triggers.is_empty()
            && input_schema.as_ref().is_some_and(|schema| {
                !schema.is_valid(&serde_json::json!({
                    "scheduledAt":"2000-01-01T00:00:00Z"
                }))
            })
        {
            findings.push(authored(
                "definition.calendar-trigger-input",
                "input",
                "calendar admission supplies exactly one scheduledAt date-time",
                "Make the Workflow input accept an object containing only required scheduledAt with string format date-time.",
            ));
        }
        let mut outcome_schemas = BTreeMap::new();
        for (id, schema) in &frozen.workflow.outcomes {
            match compile_schema(schema) {
                Ok(compiled) => {
                    outcome_schemas.insert(id.clone(), Arc::new(compiled));
                }
                Err(error) => {
                    findings.push(error.at("workflow.yaml", format!("outcomes.{id}")));
                }
            }
        }
        for (name, step) in &frozen.workflow.steps {
            if let Step::Finish {
                finish,
                output: None,
                ..
            } = step
            {
                if outcome_schemas
                    .get(finish)
                    .is_some_and(|schema| !schema.is_valid(&Value::Null))
                {
                    findings.push(authored(
                        "definition.outcome",
                        &format!("steps.{name}.finish"),
                        &format!(
                            "step {name} finishes without an output, and the {finish} outcome schema refuses null"
                        ),
                        &format!(
                            "Add an output to step {name}, or let the {finish} outcome schema accept null."
                        ),
                    ));
                }
            }
        }
        let mut operation_contracts = BTreeMap::new();
        let mut completion_contracts = BTreeMap::new();
        let mut party_steps = BTreeMap::<_, Vec<_>>::new();
        for (name, step) in &frozen.workflow.steps {
            if let Step::Call { call, .. } = step {
                if call.call_as == CallAs::Party {
                    party_steps.entry(&call.alias).or_default().push(name);
                }
            }
        }
        for (alias, operation) in &frozen.workflow.operations {
            let party_steps = party_steps.get(alias);
            let mut compile = |call_as, refusal| match crate::contracts::OperationContract::new(
                operation.input.clone(),
                operation.output.clone(),
                refusal,
                operation.action.clone(),
            )
            .and_then(|contract| contract.with_response(operation.response.as_ref()))
            .map(|contract| contract.with_keep(operation.keep, operation.response.as_ref()))
            {
                Ok(contract) => {
                    // Only the native contract can tell us whether the Action
                    // already uses the code that party_refusal adds.
                    if let (
                        CallAs::Service,
                        Operation::InvokeBregAction,
                        Some(action),
                        Some(steps),
                    ) = (call_as, operation.uses, &contract.action, party_steps)
                    {
                        let mandate = serde_json::json!({"refusalCode": MANDATE_NOT_HELD});
                        if contract.check_refusal(&mandate).is_ok() {
                            for name in steps {
                                findings.push(authored(
                                    "acting-for.unsupported-operation",
                                    &format!("steps.{name}.as"),
                                    &format!("Action {} declares the refusal code {MANDATE_NOT_HELD}. A party call uses that code for a missing mandate, so the two could not be told apart.", action.action_id),
                                    "Rename that refusal code in the registry, or call this step as the service.",
                                ));
                            }
                        }
                    }
                    operation_contracts.insert((alias.clone(), call_as), Arc::new(contract));
                }
                Err(error) => {
                    findings.push(error.at("workflow.yaml", format!("/operations/{alias}")))
                }
            };
            compile(CallAs::Service, operation.refusal.clone());
            if party_steps.is_some() {
                compile(
                    CallAs::Party,
                    Some(party_refusal(operation.refusal.as_ref())),
                );
            }
            for (name, completion) in &operation.completions {
                match crate::contracts::CompletionContract::new(&completion.output) {
                    Ok(contract) => {
                        completion_contracts
                            .insert((alias.clone(), name.clone()), Arc::new(contract));
                    }
                    Err(error) => findings.push(error.at(
                        "workflow.yaml",
                        format!("/operations/{alias}/completions/{name}"),
                    )),
                }
            }
        }
        let (Some(functions), Some(input_schema), true) =
            (functions, input_schema, findings.is_empty())
        else {
            return Err(findings);
        };
        let input_schema = Arc::new(input_schema);
        snapshot_bytes(&frozen).map_err(|error| vec![error])?;
        Ok(Self {
            workflow: frozen.workflow.clone(),
            digest: semantic_revision(&frozen).map_err(|error| vec![error])?,
            frozen,
            functions,
            input_schema,
            outcome_schemas,
            operation_contracts,
            completion_contracts,
        })
    }

    fn check_integrity(&self) -> Result<()> {
        if self.workflow != self.frozen.workflow || self.digest != semantic_revision(&self.frozen)?
        {
            return Err(fail("definition.changed"));
        }
        Ok(())
    }

    /// Explain the authored graph and host limits without input, outputs,
    /// runtime destinations or secret material.
    pub fn explain(&self) -> Result<Value> {
        self.check_integrity()?;
        let contracts = self
            .workflow
            .contracts
            .iter()
            .map(|(id, artifact)| {
                let source = self
                    .workflow
                    .references
                    .get(&format!("/contracts/{id}/source"))
                    .map(|reference| &reference.target);
                semantic_hash(artifact).map(|digest| {
                    (
                        id.clone(),
                        serde_json::json!({"digest":digest,"source":source}),
                    )
                })
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let operation_contracts = self
            .workflow
            .operations
            .values()
            .map(|operation| operation.uses.descriptor())
            .map(|descriptor| (descriptor.id, descriptor.host_contract()))
            .collect::<BTreeMap<_, _>>();
        let steps = graph_order(&self.workflow)
            .into_iter()
            .map(|id| {
                let step = &self.workflow.steps[id];
                let kind = match step {
                    Step::WaitUntil { .. } => "wait-until",
                    Step::WaitFor { .. } => "wait-for",
                    Step::Call { .. } => "call",
                    Step::Choose { .. } => "choose",
                    Step::Finish { .. } => "finish",
                };
                let mut item = serde_json::json!({"id":id,"kind":kind,"next":step.targets()});
                if let Some(mapping) = step.mapping() {
                    item["mapping"] = mapping.explain();
                }
                match step {
                    Step::Call {
                        call,
                        on_failure,
                        on_declared_refusal,
                        result_of,
                        ..
                    } => {
                        item["connection"] = serde_json::json!(call.connection);
                        item["operation"] = serde_json::json!(call.alias);
                        if call.call_as == CallAs::Party {
                            item["as"] = serde_json::json!(call.call_as);
                        }
                        item["uses"] = serde_json::json!(call.operation);
                        item["product"] = serde_json::json!(call.operation.product());
                        item["mutating"] = serde_json::json!(call.operation.is_mutating());
                        item["effect"] = serde_json::json!(call.operation.descriptor().effect);
                        item["recovery"] = serde_json::json!(call.operation.recovery());
                        if let Some(target) = on_failure {
                            item["onFailure"] = serde_json::json!(target);
                        }
                        if let Some(target) = on_declared_refusal {
                            item["onDeclaredRefusal"] = serde_json::json!(target);
                        }
                        if let Some(wait) = result_of {
                            item["resultOf"] = serde_json::json!(wait);
                        }
                    }
                    Step::WaitFor {
                        wait_for,
                        timeout_seconds,
                        limit,
                        on_timeout,
                        on_cancel,
                        result_of,
                        next: _,
                    } => {
                        item["completion"] = serde_json::json!(wait_for);
                        if let Some(seconds) = timeout_seconds {
                            item["timeoutSeconds"] = serde_json::json!(seconds);
                        }
                        if let Some(limit) = limit {
                            item["limit"] = serde_json::json!(limit);
                        }
                        item["onTimeout"] = serde_json::json!(on_timeout);
                        item["onCancel"] = serde_json::json!(on_cancel);
                        if let Some(wait) = result_of {
                            item["resultOf"] = serde_json::json!(wait);
                        }
                    }
                    Step::Choose { cases, .. } => {
                        item["cases"] = serde_json::json!(cases);
                        if let Some(expected) = self
                            .workflow
                            .presentation
                            .steps
                            .get(id)
                            .and_then(|metadata| metadata.get("expected"))
                        {
                            item["expected"] = expected.clone();
                        }
                    }
                    Step::Finish {
                        finish, meaning, ..
                    } => {
                        item["outcome"] = serde_json::json!(finish);
                        if let Some(meaning) = meaning {
                            item["meaning"] = serde_json::json!(meaning);
                        }
                    }
                    _ => {}
                }
                if let Some(presentation) = self.workflow.presentation.steps.get(id) {
                    item["presentation"] = presentation.clone();
                }
                item
            })
            .collect::<Vec<_>>();
        let mut event_triggers = serde_json::json!(self.workflow.event_triggers);
        for (id, trigger) in &self.workflow.event_triggers {
            event_triggers[id]["input"] = trigger.input.explain();
        }
        let mut report = serde_json::json!({"workflow":self.workflow.id,"workflowVersion":self.workflow.version,"workflowRevision":self.digest,
            "start":self.workflow.start,
            "contracts":contracts,"operations":self.workflow.operations,"operationContracts":operation_contracts,"calendarTriggers":self.workflow.calendar_triggers,"eventTriggers":event_triggers,"transforms":self.workflow.functions,"types":self.workflow.types,"references":self.workflow.references,"presentation":self.workflow.presentation,"connections":self.workflow.connections,"outcomes":self.workflow.outcomes.keys().collect::<Vec<_>>(),"steps":steps,
            "limits":crate::functions::limits(),"valueLimits":crate::functions::value_limits(),"interpreterAbi":self.frozen.interpreter_abi,"schemaAbi":self.frozen.schema_abi,"adapterAbi":self.frozen.adapter_abi,

            "recovery":"A run restores this exact snapshot. retry-same preserves a frozen command and cannot adopt edited mappings or repeat an uncertain hold-after-dispatch evaluation."});
        if let TimeLimit::Seconds(seconds) = self.workflow.run_limit()? {
            report["deadlineSeconds"] = serde_json::json!(seconds);
        }
        if let Some(limit) = &self.workflow.limit {
            report["limit"] = serde_json::json!(limit);
        }
        if let Some(timezone) = &self.workflow.timezone {
            report["timezone"] = serde_json::json!(timezone);
        }
        report["procedureProfile"] =
            serde_json::json!("https://id.registrystack.org/formats/coordinator/procedure/v1");
        if !self.workflow.correction_routes.is_empty() {
            report["correctionRoutes"] = serde_json::json!(self.workflow.correction_routes);
            report["maximumReviewsPerStep"] = serde_json::json!(MAXIMUM_REVIEWS_PER_STEP);
        }
        self.workflow.describe_continuity(&mut report);
        // A stored reminder can contain a destination and message. Neither
        // belongs in a design-time explanation of its timing and authority.
        if let Some(reminders) = report.get_mut("reminders").and_then(Value::as_object_mut) {
            for notice in reminders.values_mut().filter_map(Value::as_object_mut) {
                notice.remove("input");
            }
        }
        if let Some(windows) = report
            .get_mut("correctionWindows")
            .and_then(Value::as_object_mut)
        {
            for notice in windows
                .values_mut()
                .filter_map(|window| window.get_mut("notice"))
                .filter_map(Value::as_object_mut)
            {
                notice.remove("input");
            }
        }
        if !self.workflow.completion_cutoffs.is_empty() {
            report["completionCutoffs"] = serde_json::json!(self.workflow.completion_cutoffs);
        }
        if let Some(source) = &self.workflow.acting_for {
            report["actingFor"] = serde_json::json!(source);
        }
        if let Some(reference) = &self.workflow.case_reference {
            report["caseReference"] = reference.describe();
        }
        if let Some(deadline) = &self.workflow.service_deadline {
            report["serviceDeadlineSeconds"] = serde_json::json!(deadline.seconds);
            report["onDeadline"] = serde_json::json!(deadline.next);
        }
        Ok(report)
    }

    pub fn snapshot(&self) -> Result<String> {
        self.check_integrity()?;
        String::from_utf8(snapshot_bytes(&self.frozen)?).map_err(|_| fail("definition.snapshot"))
    }

    pub fn operation_contract(&self, call: &Call) -> Result<&crate::contracts::OperationContract> {
        self.check_integrity()?;
        if self
            .workflow
            .operations
            .get(&call.alias)
            .is_none_or(|operation| {
                operation.uses != call.operation || operation.connection != call.connection
            })
        {
            return Err(fail("definition.operation"));
        }
        self.operation_contracts
            .get(&(call.alias.clone(), call.call_as))
            .map(Arc::as_ref)
            .ok_or_else(|| fail("definition.operation"))
    }

    /// The terminal output validator compiled once for the named completion.
    pub fn completion_contract(
        &self,
        reference: &CompletionReference,
    ) -> Result<&crate::contracts::CompletionContract> {
        self.check_integrity()?;
        let Some(Step::Call { call, .. }) = self.workflow.steps.get(&reference.step) else {
            return Err(fail("definition.wait"));
        };
        self.completion_contracts
            .get(&(call.alias.clone(), reference.name.clone()))
            .map(Arc::as_ref)
            .ok_or_else(|| fail("definition.wait"))
    }

    pub fn completion(&self, reference: &CompletionReference) -> Result<&CompletionDefinition> {
        self.check_integrity()?;
        self.workflow
            .completion(reference)
            .ok_or_else(|| fail("definition.wait"))
    }

    pub fn evaluate_function(&self, name: &str, inputs: &Value, synthetic: bool) -> Result<Value> {
        self.check_integrity()?;
        self.functions.evaluate(name, inputs, synthetic)
    }

    pub fn validate_input(&self, input: &Value) -> Result<()> {
        self.check_integrity()?;
        check_value(input)?;
        if let Err(errors) = self.input_schema.validate(input) {
            let field = errors
                .into_iter()
                .next()
                .map(|error| format!("input{}", error.schema_path))
                .unwrap_or_else(|| "input".into());
            return Err(fail("definition.input").at("workflow.yaml", field)
                .suggest("Correct the input JSON to satisfy the named authored schema rule; rejected values are omitted."));
        }
        Ok(())
    }

    /// The first input schema rule a synthetic input breaks, for offline
    /// scenarios only.
    pub(crate) fn input_refusal(&self, input: &Value) -> Option<String> {
        schema_refusal(&self.input_schema, input)
    }

    pub fn validate_outcome(&self, outcome: &str, output: &Value) -> Result<()> {
        self.check_integrity()?;
        check_value(output)?;
        let schema = self
            .outcome_schemas
            .get(outcome)
            .ok_or_else(|| fail("definition.outcome"))?;
        // The first error alone, because the check has to end inside its lane.
        let broken = crate::kept::in_lane(|| {
            let mut errors = schema.validate(output).err()?;
            Some(errors.next().map(|error| error.schema_path.to_string()))
        });
        if let Some(rule) = broken {
            let field = rule
                .map(|rule| format!("outcomes.{outcome}{rule}"))
                .unwrap_or_else(|| format!("outcomes.{outcome}"));
            return Err(fail("definition.outcome").at("workflow.yaml", field)
                .suggest("Correct the final output mapping to satisfy its authored schema; rejected values are omitted."));
        }
        Ok(())
    }

    pub fn evaluate(
        &self,
        name: &str,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> Result<Value> {
        self.evaluate_as(name, input, outputs, false)
    }

    /// Evaluate one step over synthetic scenario values. A refusal also names
    /// the class of the value the step's contract refused, the rule it broke,
    /// or the kind and position of a function failure, never the value. Only
    /// offline scenarios call this; a run's refusals carry fixed messages.
    pub(crate) fn evaluate_synthetic(
        &self,
        name: &str,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> Result<Value> {
        self.evaluate_as(name, input, outputs, true)
    }

    pub(crate) fn evaluate_mapping(
        &self,
        mapping: &Mapping,
        input: &Value,
        field: &str,
    ) -> Result<Value> {
        self.check_integrity()?;
        self.map_value(mapping, input, &BTreeMap::new(), field, false)
    }

    pub(crate) fn evaluate_reminder(
        &self,
        wait: &str,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
        synthetic: bool,
    ) -> Result<Value> {
        self.check_integrity()?;
        let reminder = self
            .workflow
            .reminders
            .get(wait)
            .ok_or_else(|| fail("mapping.unknown"))?;
        let value = self.map_value(
            &reminder.input,
            input,
            outputs,
            &format!("steps.{wait}.reminder.input"),
            synthetic,
        )?;
        self.operation_contract(&reminder.call)?
            .check_input(&value)
            .map_err(|_| fail("mapping.call-shape"))?;
        Ok(value)
    }

    /// The message about the correction that the wait at `read` asks for. The
    /// fixed text replaces a missing public reason only in what it reads.
    pub(crate) fn evaluate_notice(
        &self,
        read: &str,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
        synthetic: bool,
    ) -> Result<Value> {
        self.check_integrity()?;
        let unknown = || fail("mapping.unknown");
        let window = self
            .workflow
            .correction_windows
            .get(read)
            .ok_or_else(unknown)?;
        let notice = window.notice.as_ref().ok_or_else(unknown)?;
        let [_, _, wait, _] = self
            .workflow
            .corrections()
            .find(|route| route[0] == read)
            .ok_or_else(unknown)?;
        let mut outputs = outputs.clone();
        let decision = outputs
            .get_mut(wait)
            .and_then(Value::as_object_mut)
            .ok_or_else(unknown)?;
        if decision.get(PUBLIC_REASON).is_none_or(Value::is_null) {
            if notice.reason_required {
                return Err(fail("mapping.path"));
            }
            if let Some(text) = &notice.without_reason {
                decision.insert(PUBLIC_REASON.into(), Value::String(text.clone()));
            }
        }
        let value = self.map_value(
            &notice.input,
            input,
            &outputs,
            &notice_input(&window.step),
            synthetic,
        )?;
        self.operation_contract(&notice.call)?
            .check_input(&value)
            .map_err(|_| fail("mapping.call-shape"))?;
        Ok(value)
    }

    fn map_value(
        &self,
        mapping: &Mapping,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
        field: &str,
        synthetic: bool,
    ) -> Result<Value> {
        Ok(match mapping {
            Mapping::Function { function, inputs } => {
                let arguments = inputs
                    .iter()
                    .map(|(name, reference)| {
                        resolve(reference, input, outputs)
                            .map(|value| (name.clone(), value.clone()))
                            .map_err(|error| {
                                error.at("workflow.yaml", format!("{field}.inputs.{name}"))
                            })
                    })
                    .collect::<Result<serde_json::Map<_, _>>>()?;
                self.functions
                    .evaluate(function, &Value::Object(arguments), synthetic)
                    .map_err(|error| error.at("workflow.yaml", field))?
            }
            Mapping::Fields { fields } => {
                let value = build_fields(fields, input, outputs, field)?;
                check_value(&value).map_err(|error| error.at("workflow.yaml", field))?;
                value
            }
            Mapping::Compare { compare } => {
                let matched =
                    compare.matches(field, |reference| resolve(reference, input, outputs))?;
                Value::from(if matched {
                    crate::compare::MATCHED
                } else {
                    crate::compare::UNMATCHED
                })
            }
            Mapping::Reference(reference) => resolve(reference, input, outputs)
                .map_err(|error| error.at("workflow.yaml", field))?
                .clone(),
        })
    }

    fn evaluate_as(
        &self,
        name: &str,
        input: &Value,
        outputs: &BTreeMap<String, Value>,
        synthetic: bool,
    ) -> Result<Value> {
        self.check_integrity()?;
        let step = self
            .workflow
            .steps
            .get(name)
            .ok_or_else(|| fail("mapping.unknown"))?;
        let mapping = step.mapping().ok_or_else(|| fail("mapping.unknown"))?;
        let field = format!("steps.{name}.{}", step.role());
        let value = self.map_value(mapping, input, outputs, &field, synthetic)?;
        // Name the class of the synthetic value, never the value, and what
        // the step expected instead.
        let refused = |error: CoordinatorError, expected: &str| {
            if synthetic {
                CoordinatorError {
                    message: format!(
                        "{} returned a value of class {}; {expected}",
                        producer(mapping),
                        class(&value)
                    ),
                    ..error
                }
            } else {
                error
            }
        };
        // One authored mapping may serve several branches or step kinds. Only
        // the executing step determines the result's contract and diagnostic.
        match step {
            Step::WaitUntil { .. } => {
                parse_timestamp(&value).map_err(|error| {
                    refused(
                        error.at("workflow.yaml", &field),
                        "expected an RFC 3339 instant with an offset, such as 2026-01-01T00:00:00Z",
                    )
                })?;
            }
            Step::Call { call, .. } if !value.is_object() => {
                return Err(refused(
                    fail("mapping.call-shape").at("workflow.yaml", &field),
                    &format!(
                        "expected a JSON object for the {} input",
                        call.operation.as_str()
                    ),
                ))
            }
            Step::Choose { cases, .. }
                if !value
                    .as_str()
                    .is_some_and(|label| cases.contains_key(label)) =>
            {
                let labels = cases.keys().map(String::as_str).collect::<Vec<_>>();
                let refusal = refused(
                    fail("mapping.branch").at("workflow.yaml", &field),
                    &format!("expected one of the case labels: {}", labels.join(", ")),
                );
                return Err(if synthetic {
                    refusal.suggest(format!(
                        "Return one of the case labels from {}, or add a case for the label it returns.",
                        producer(mapping)
                    ))
                } else {
                    refusal
                });
            }
            Step::Finish { finish, .. } => {
                self.validate_outcome(finish, &value).map_err(|error| {
                    let detail = self
                        .outcome_schemas
                        .get(finish)
                        .and_then(|schema| schema_refusal(schema, &value))
                        .unwrap_or_default();
                    refused(
                        error.at("workflow.yaml", &field),
                        &format!("the {finish} outcome schema refuses it{detail}"),
                    )
                })?
            }
            Step::Call { call, .. } if self.workflow.operation(call).own_work => {
                return crate::own_work::complete(value, &self.workflow.id, name);
            }
            Step::Call { call, .. } if call.operation == Operation::SubmitReviewRequest => {
                crate::own_work::refuse_work(&value, name)?;
            }
            _ => {}
        }
        Ok(value)
    }

    pub fn deadline_at(&self, admitted_at: DateTime<Utc>) -> Result<DateTime<Utc>> {
        self.check_integrity()?;
        self.workflow
            .end_of(self.workflow.run_limit()?, admitted_at)
    }

    /// The end of the wait `step` when it opens at `opened_at`, before the
    /// deadlines of the run shorten it.
    pub(crate) fn wait_ends_at(
        &self,
        step: &str,
        opened_at: DateTime<Utc>,
    ) -> Result<DateTime<Utc>> {
        self.check_integrity()?;
        let limit = self
            .workflow
            .steps
            .get(step)
            .and_then(Step::wait_limit)
            .ok_or_else(|| fail("definition.wait"))?;
        self.workflow.end_of(limit, opened_at)
    }

    pub(crate) fn service_deadline_at(
        &self,
        admitted_at: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>> {
        self.workflow
            .service_deadline
            .as_ref()
            .map(|deadline| {
                admitted_at
                    .checked_add_signed(Duration::seconds(i64::from(deadline.seconds)))
                    .ok_or_else(|| fail("definition.deadline"))
            })
            .transpose()
    }

    pub fn initial_due(
        &self,
        input: &Value,
        admitted_at: DateTime<Utc>,
    ) -> Result<Option<DateTime<Utc>>> {
        self.validate_input(input)?;
        Ok(self.first_wait(input)?.map(|due| due.max(admitted_at)))
    }

    /// The time that a first step `wait-until` names for a checked input. It
    /// can lie before the admission.
    pub(crate) fn first_wait(&self, input: &Value) -> Result<Option<DateTime<Utc>>> {
        match self.workflow.steps.get(&self.workflow.start) {
            Some(Step::WaitUntil { .. }) => {
                parse_timestamp(&self.evaluate(&self.workflow.start, input, &BTreeMap::new())?)
                    .map(Some)
            }
            _ => Ok(None),
        }
    }
}

/// The register's own codes for the state of a revision, compared exactly.
/// Any other value proves no submission.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RevisionStatuses {
    /// Code of a submitted revision.
    pub submitted: ExternalId,
    /// Code of a revision still being prepared, if the register has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub draft: Option<ExternalId>,
    /// Code of a withdrawn revision, if the register has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub withdrawn: Option<ExternalId>,
}

fn conventional(code: &str) -> ExternalId {
    ExternalId::new(code).expect("a fixed code is valid")
}

pub(crate) fn conventional_submitted() -> ExternalId {
    conventional("submitted")
}

/// The conventional codes, for a binding that names none.
impl Default for RevisionStatuses {
    fn default() -> Self {
        Self {
            submitted: conventional_submitted(),
            draft: Some(conventional("draft")),
            withdrawn: Some(conventional("withdrawn")),
        }
    }
}

impl RevisionStatuses {
    pub(crate) fn distinct(&self) -> bool {
        let submitted = Some(&self.submitted);
        self.draft.as_ref() != submitted
            && self.withdrawn.as_ref() != submitted
            && (self.draft.is_none() || self.draft != self.withdrawn)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CorrectionWindow {
    pub step: String,
    pub request: String,
    pub status_field: String,
    pub submitted_at_field: String,
    pub statuses: RevisionStatuses,
    pub timeout_seconds: u32,
    pub expired: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<CorrectionNotice>,
}

pub(crate) enum RevisionObservation {
    Submitted,
    Pending,
    Expired,
}

impl CorrectionWindow {
    fn submitted_at(&self, record: &Value) -> Result<DateTime<Utc>> {
        parse_timestamp(&record["data"]["domainData"][&self.submitted_at_field])
    }

    /// Why a revision newer than `previous` answers nothing: this binding
    /// cannot read its status or time, or it was submitted before the request.
    /// The code carries no register value.
    pub(crate) fn finding(
        &self,
        previous: &Value,
        record: &Value,
        requested: DateTime<Utc>,
    ) -> Option<&'static str> {
        const UNRECOGNIZED: Option<&str> = Some("revision-unrecognized");
        let data = &record["data"];
        if previous["version"] == data["revisionId"] {
            return None;
        }
        match data["domainData"][&self.status_field].as_str() {
            None => UNRECOGNIZED,
            Some(status) if status == &*self.statuses.submitted => {
                match self.submitted_at(record) {
                    Err(_) => UNRECOGNIZED,
                    Ok(at) => (at < requested).then_some("revision-before-request"),
                }
            }
            status => {
                let known = [&self.statuses.draft, &self.statuses.withdrawn];
                if known.iter().any(|code| code.as_deref() == status) {
                    None
                } else {
                    UNRECOGNIZED
                }
            }
        }
    }

    /// Only the register can establish that a newer revision was submitted in
    /// answer to the request and on time. A revision that proves less, such as
    /// one submitted before the request, leaves the correction outstanding: it
    /// opens no review and does not delay the overdue route.
    pub(crate) fn observe(
        &self,
        previous: &Value,
        record: &Value,
        requested: DateTime<Utc>,
        cutoff: DateTime<Utc>,
        read_started: DateTime<Utc>,
        read_finished: DateTime<Utc>,
    ) -> RevisionObservation {
        let data = &record["data"];
        if previous["version"] != data["revisionId"]
            && data["domainData"][&self.status_field] == *self.statuses.submitted
            && self
                .submitted_at(record)
                .is_ok_and(|at| requested <= at && at <= cutoff.min(read_finished))
        {
            return RevisionObservation::Submitted;
        }
        // An earlier read may return after cutoff with a snapshot that
        // predates a timely submission. Only a final read can prove expiry.
        if read_started >= cutoff {
            RevisionObservation::Expired
        } else {
            RevisionObservation::Pending
        }
    }
}

/// A question that is refused before it is sent.
pub(crate) struct QuestionRefusal {
    /// The failure code of the run.
    pub(crate) code: &'static str,
    pub(crate) message: &'static str,
    pub(crate) repair: &'static str,
}

const RECORD_MISMATCH: QuestionRefusal = QuestionRefusal {
    code: "review-record-mismatch",
    message: "A question that a correction repeats must be about the corrected record. Casework keeps one request for each subject version and policy, so a question about anything else would return the earlier request.",
    repair: "Map subject.id and subject.version from the fresh BReg read, or place the question after the decision.",
};

const ALREADY_REQUESTED: QuestionRefusal = QuestionRefusal {
    code: "review-already-requested",
    message: "An earlier step already asked under this policy about this subject version. Casework would return that request, also when it was withdrawn, and nobody would be asked.",
    repair: "Use another review policy for this question, ask about a newer version, or set ownWork on its operation, so that Casework keeps it apart. A question with ownWork brings an answer and no approval, so no register change can follow it. To wait longer for the first request, use a second wait-for on it instead.",
};

/// The members of a review request by which Casework recognizes a request that
/// it already holds. The producer behind the connection is part of it too.
const REVIEW_BINDING: [[&str; 2]; 5] = [
    ["subject", "source"],
    ["subject", "type"],
    ["subject", "id"],
    ["subject", "version"],
    ["policy", "id"],
];

/// The review identities of a single run whose workflow has a correction. A
/// new visit replaces the available step outputs, never these.
#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub(crate) struct ReviewIdentities {
    /// Every request and result each step used. None becomes available again.
    #[serde(rename = "$reviewIds", skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) used: BTreeMap<String, BTreeSet<uuid::Uuid>>,
    /// The latest request of each question, whichever visit asked it.
    #[serde(rename = "$latestReviews", skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) latest: BTreeMap<String, LatestRequest>,
}

impl ReviewIdentities {
    /// The number of the latest request that this step sent, from 1.
    pub(crate) fn round(&self, submit: &str) -> i32 {
        self.used.get(submit).map_or(1, |ids| ids.len() as i32)
    }
}

/// Casework closes an earlier request when a newer version is asked about, so
/// only the latest request of a question can still be open.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct LatestRequest {
    pub(crate) request_id: uuid::Uuid,
    /// Whether the request has ended, by a result or a confirmed withdrawal.
    pub(crate) answered: bool,
}

impl ReviewIdentities {
    /// The request of this question that has not ended yet.
    pub(crate) fn open_request(&self, step: &str) -> Option<uuid::Uuid> {
        self.latest
            .get(step)
            .filter(|request| !request.answered)
            .map(|request| request.request_id)
    }
}

pub(crate) const MAXIMUM_REVIEWS_PER_STEP: usize = crate::functions::MAXIMUM_VALUE_ARRAY_ITEMS;

/// How a review for approval can end.
const DECISION_STATUSES: [&str; 5] = [
    "approved",
    "rejected",
    "changes-requested",
    "cancelled",
    "superseded",
];

/// BReg exports closed objects for Action conditions and receipts.
fn sole_required_property(schema: &Value) -> Option<&str> {
    let [key] = schema["required"].as_array()?.as_slice() else {
        return None;
    };
    let key = key.as_str()?;
    let properties = schema["properties"].as_object()?;
    (schema["additionalProperties"] == false
        && properties.len() == 1
        && properties.contains_key(key))
    .then_some(key)
}

// BReg revisions are canonical positive 64-bit decimal strings.
fn record_revision(value: &Value) -> Option<i64> {
    let text = value.as_str()?;
    text.parse::<i64>()
        .ok()
        .filter(|number| *number > 0 && number.to_string() == text)
}

impl Workflow {
    /// Every transition of a step, with those another step or a correction
    /// window determines.
    pub(crate) fn edges(&self, name: &str) -> Vec<(&'static str, &str)> {
        let mut edges = self.steps[name].edges();
        // A withdrawal that comes too late continues where the wait would.
        if let Step::Call {
            result_of: Some(wait),
            ..
        } = &self.steps[name]
        {
            if let Some(Step::WaitFor { next, .. }) = self.steps.get(wait) {
                edges.push(("resultOf", next));
            }
        }
        // The revision wait opens at the gateway. Its expiry leaves with
        // everything the last visit recorded, before a new read replaces it.
        if let Some(window) = self
            .correction_routes
            .get(name)
            .and_then(|read| self.correction_windows.get(read))
        {
            edges.push(("expired", &window.expired));
        }
        edges
    }

    /// The calls whose saved Action contract BReg compares again, with the step
    /// and the connection. With `from`, only those that a run at that step could
    /// still reach. Nobody knows which way it will take.
    pub(crate) fn action_calls(
        &self,
        from: Option<&str>,
    ) -> Vec<(&str, &str, &crate::breg_action::ActionContract)> {
        let reachable: Option<BTreeSet<&str>> = from.map(|step| {
            let mut starts = vec![step];
            starts.extend(
                self.service_deadline
                    .iter()
                    .map(|limit| limit.next.as_str()),
            );
            starts
                .into_iter()
                .filter_map(|start| self.steps.get_key_value(start))
                .flat_map(|(start, _)| reachable_from(self, start))
                .collect()
        });
        self.steps
            .iter()
            .filter(|(name, _)| {
                reachable
                    .as_ref()
                    .is_none_or(|reachable| reachable.contains(name.as_str()))
            })
            .filter_map(|(name, step)| match step {
                Step::Call { call, .. }
                    if matches!(
                        call.operation,
                        Operation::InvokeBregAction
                            | Operation::StartProposal
                            | Operation::SubmitProposal
                    ) =>
                {
                    let contract = self.operations.get(&call.alias)?.action.as_ref()?;
                    Some((name.as_str(), call.connection.as_str(), contract))
                }
                _ => None,
            })
            .collect()
    }

    /// The edges of a step without the marked return of a correction.
    fn forward_edges<'a>(&'a self, name: &'a str) -> impl Iterator<Item = (&'static str, &'a str)> {
        self.edges(name).into_iter().filter(move |(_, next)| {
            self.correction_routes.get(name).map(String::as_str) != Some(*next)
        })
    }

    fn forward_targets<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> {
        self.forward_edges(name).map(|(_, target)| target)
    }

    // A function may stand between the recorded status and the route only when it
    // reads nothing else and returns each status it admits unchanged. The list is
    // closed, so trying every member proves that for any result it can receive.
    pub(crate) fn routes_by_status(
        &self,
        wait: &str,
        gateway: &str,
        compiled: &Transforms,
    ) -> bool {
        let Step::Choose {
            choose: Mapping::Function { function, inputs },
            cases,
        } = &self.steps[gateway]
        else {
            return false;
        };
        let mut inputs = inputs.iter();
        let (Some((name, Reference::Step { step, path })), None) = (inputs.next(), inputs.next())
        else {
            return false;
        };
        if step != wait
            || path.as_deref() != Some("/status")
            || !self.completion_cutoffs.contains(wait)
        {
            return false;
        }
        let Some(definition) = self.functions.get(function) else {
            return false;
        };
        let Some(statuses) = definition
            .inputs
            .get(name)
            .and_then(|s| s["enum"].as_array())
        else {
            return false;
        };
        if !cases.contains_key("approved")
            || cases.len() != statuses.len()
            || !cases.keys().all(|case| {
                DECISION_STATUSES.contains(&case.as_str())
                    && statuses.iter().any(|status| status == case)
            })
        {
            return false;
        }
        statuses.iter().all(|status| {
            compiled
                .evaluate(function, &serde_json::json!({ name: status }), false)
                .is_ok_and(|route| &route == status)
        })
    }

    /// The steps between a correction's fresh read and its gateway, both
    /// included. A correction runs each of them again.
    fn correction_steps<'a>(&'a self, gateway: &'a str, read: &'a str) -> BTreeSet<&'a str> {
        let mut sources = BTreeMap::<&str, Vec<&str>>::new();
        let mut seen = BTreeSet::from([read]);
        let mut frontier = vec![read];
        while let Some(name) = frontier.pop() {
            if name == gateway || !self.steps.contains_key(name) {
                continue;
            }
            for next in self.forward_targets(name) {
                sources.entry(next).or_default().push(name);
                if seen.insert(next) {
                    frontier.push(next);
                }
            }
        }
        let mut steps = BTreeSet::from([gateway]);
        frontier.push(gateway);
        while let Some(name) = frontier.pop() {
            for source in sources.get(name).into_iter().flatten() {
                if steps.insert(source) {
                    frontier.push(source);
                }
            }
        }
        steps
    }

    /// What this step does that may not run again for a corrected record. A
    /// repeated question keeps its own request and result identities. A
    /// withdrawal may repeat only with `resultOf`, whose own check proves that
    /// it ends the question of the same visit.
    fn unrepeatable(&self, step: &Step, steps: &BTreeSet<&str>) -> Option<&'static str> {
        match step {
            Step::Call { call, .. }
                if call.operation == Operation::CancelReviewRequest
                    && step.result_of().is_some() =>
            {
                None
            }
            Step::Call { call, .. } => (!matches!(
                call.operation,
                Operation::ReadRecord
                    | Operation::ReadRecordV2
                    | Operation::LookupRecord
                    | Operation::ReadInForce
                    | Operation::ExternalGet
                    | Operation::SubmitReviewRequest
            ))
            .then_some(call.operation.as_str()),
            // A wait repeats with its call, which is checked by itself.
            Step::WaitFor { wait_for, .. } => {
                (!steps.contains(wait_for.step.as_str())).then_some("a wait for earlier work")
            }
            Step::Choose { .. } => None,
            Step::WaitUntil { .. } => Some("a timer"),
            Step::Finish { .. } => Some("an ending"),
        }
    }

    /// A correction has a single entry at the authorized source read. Every
    /// step from there to the gateway runs again, so an earlier review,
    /// record or check cannot stand in for the current one. Nothing on this
    /// route may change a record, send a message or start other work.
    fn correction_finding(
        &self,
        gateway: &str,
        read: &str,
        incoming: &Incoming<'_>,
        functions: Option<&Transforms>,
    ) -> Option<CoordinatorError> {
        let refused = || {
            authored(
                "definition.correction",
                &format!("steps.{gateway}.cases"),
                "A correction must return from the current review's changes-requested result to a fresh BReg record read.",
                "Connect the review of that record directly to its result wait and the status gateway. Return only on changes-requested. For a revision wait, name that request, keep its timer below the run limit and send expiry to a step outside the correction.",
            )
        };
        let Some([_, submit, wait, _]) = self.correction(gateway, read) else {
            return Some(refused());
        };
        let steps = self.correction_steps(gateway, read);
        for name in &steps {
            let step = &self.steps[*name];
            if let Some(kind) = self.unrepeatable(step, &steps) {
                return Some(authored(
                    "definition.correction",
                    &format!("steps.{name}"),
                    &format!("A correction would run step {name} again, and {kind} may not repeat."),
                    &format!("Place {name} after the decision. Before it, use only record reads and lookups, report checks and questions. A question may be withdrawn there with resultOf."),
                ));
            }
            if self.asks_about_a_fixed_version(name, &steps) {
                return Some(authored(
                    "definition.correction",
                    &format!("steps.{name}.input"),
                    &format!("A correction would ask {name} again about the same subject version. Casework would return the earlier request."),
                    &format!("Map subject.id and subject.version from {read}, or place {name} after the decision."),
                ));
            }
            // A cancellation withdraws work. It must not re-enter the checks.
            let cancels_into = matches!(step, Step::WaitFor { on_cancel: Some(target), .. }
                if steps.contains(target.as_str()));
            let entered = *name != read
                && (self.start == **name
                    || self
                        .service_deadline
                        .as_ref()
                        .is_some_and(|deadline| deadline.next == **name)
                    || incoming[name].iter().any(|(source, member)| {
                        !steps.contains(source) || (*source == read && *member != "next")
                    }));
            if entered || cancels_into {
                return Some(authored(
                    "definition.correction",
                    &format!("steps.{name}"),
                    &format!("A route reaches step {name} without the fresh read {read}."),
                    &format!("Enter the steps that a correction repeats only through {read}."),
                ));
            }
        }
        let nested = self.correction_routes.iter().any(|(other, target)| {
            other != gateway && (steps.contains(other.as_str()) || steps.contains(target.as_str()))
        });
        (nested
            || !steps.contains(submit)
            || !self.review_is_current(&[read, submit, wait, gateway], incoming, functions)
            || self
                .correction_windows
                .get(read)
                .is_some_and(|window| !self.window_valid(window, &[read, submit, wait], &steps)))
        .then(refused)
    }

    fn window_valid(
        &self,
        window: &CorrectionWindow,
        [read, submit, wait]: &[&str; 3],
        steps: &BTreeSet<&str>,
    ) -> bool {
        window.request == *submit
            && self.completion_cutoffs.contains(*wait)
            && self.deadline_follow_up.is_some()
            && valid_name(&window.step)
            && !self.steps.contains_key(&window.step)
            && (1..=MAXIMUM_WAIT_SECONDS).contains(&window.timeout_seconds)
            && self
                .run_limit()
                .is_ok_and(|limit| TimeLimit::Seconds(window.timeout_seconds).fits_in(limit))
            && !steps.contains(window.expired.as_str())
            && match self.steps.get(&window.expired) {
                Some(Step::Finish { .. }) => self.follow_up.contains_key(&window.expired),
                Some(_) => true,
                None => false,
            }
            && matches!(
                self.steps.get(*read),
                Some(Step::Call {
                    on_failure: None,
                    on_declared_refusal: None,
                    ..
                })
            )
    }

    fn review_is_current(
        &self,
        [read, submit, wait, gateway]: &[&str; 4],
        incoming: &Incoming<'_>,
        functions: Option<&Transforms>,
    ) -> bool {
        let Some(Step::Call { call, .. }) = self.steps.get(*read) else {
            return false;
        };
        if !matches!(
            call.operation,
            Operation::ReadRecord | Operation::ReadRecordV2
        ) {
            return false;
        }
        let Some(Step::Call {
            call, next, input, ..
        }) = self.steps.get(*submit)
        else {
            return false;
        };
        if call.operation != Operation::SubmitReviewRequest
            || next != wait
            || !input.references().iter().any(
                |(_, reference)| matches!(reference, Reference::Step { step, .. } if step == read),
            )
            || incoming[*wait].as_slice() != [(*submit, "next")]
            // The one other way in is the answer of a withdrawal, which is
            // the result of this same wait.
            || !incoming[*gateway]
                .iter()
                .filter(|(source, member)| {
                    *member != "resultOf" || self.steps[*source].result_of() != Some(*wait)
                })
                .eq([&(*wait, "next")])
        {
            return false;
        }
        let Some(Step::Choose { choose, cases }) = self.steps.get(*gateway) else {
            return false;
        };
        let status = |reference: &Reference| matches!(reference, Reference::Step { step, path: Some(path) } if step == wait && path == "/status");
        let label = match choose {
            Mapping::Reference(reference) if status(reference) => "changes-requested",
            Mapping::Function { .. }
                if functions
                    .is_some_and(|compiled| self.routes_by_status(wait, gateway, compiled)) =>
            {
                "changes-requested"
            }
            Mapping::Compare { compare } => {
                let Some([condition]) = compare.all.as_deref().or(compare.any.as_deref()) else {
                    return false;
                };
                if !status(&condition.value)
                    || condition.equals.as_ref().and_then(Value::as_str)
                        != Some("changes-requested")
                {
                    return false;
                }
                crate::compare::MATCHED
            }
            _ => return false,
        };
        cases.len() > 1
            && cases.get(label).is_some_and(|target| target == read)
            && cases.values().filter(|target| target == read).count() == 1
    }

    /// The read, review, wait and gateway of one correction route. The review
    /// is the one whose result the gateway follows.
    fn correction<'a>(&'a self, gateway: &'a str, read: &'a str) -> Option<[&'a str; 4]> {
        self.steps.iter().find_map(|(wait, step)| match step {
            Step::WaitFor { wait_for, next, .. }
                if next == gateway && wait_for.name == "result" =>
            {
                Some([read, wait_for.step.as_str(), wait.as_str(), gateway])
            }
            _ => None,
        })
    }

    /// Every message that a wait sends beside its route.
    pub(crate) fn messages(&self) -> impl Iterator<Item = (&Call, &Mapping)> {
        let reminders = self.reminders.values().map(|r| (&r.call, &r.input));
        reminders.chain(
            self.correction_windows
                .values()
                .filter_map(|window| window.notice.as_ref())
                .map(|notice| (&notice.call, &notice.input)),
        )
    }

    /// The call of the message that the wait named `wait` sends: the reminder
    /// of a review or the notice of a correction.
    pub(crate) fn message_of(&self, wait: &str) -> Option<&Call> {
        self.reminders.get(wait).map(|r| &r.call).or_else(|| {
            let window = self.correction_windows.values().find(|w| w.step == wait)?;
            window.notice.as_ref().map(|notice| &notice.call)
        })
    }

    /// Whether `call` submits a message as the service through its alias.
    fn sends_message(&self, call: &Call) -> bool {
        call.operation == Operation::SubmitMessage
            && call.call_as == CallAs::Service
            && self
                .operations
                .get(&call.alias)
                .is_some_and(|op| op.connection == call.connection && op.uses == call.operation)
    }

    /// The read, review, wait and gateway of each checked correction route.
    pub(crate) fn corrections(&self) -> impl Iterator<Item = [&str; 4]> {
        self.correction_routes
            .iter()
            .filter_map(|(gateway, read)| self.correction(gateway, read))
    }
    /// A reviewed write takes its sole target directly from a read on the
    /// same service connection. The pinned Action contract names the input.
    pub(crate) fn guarded_target(&self, step: &str, read: &str) -> Option<&str> {
        let Step::Call { call, input, .. } = self.steps.get(step)? else {
            return None;
        };
        let Step::Call { call: source, .. } = self.steps.get(read)? else {
            return None;
        };
        if call.operation != Operation::InvokeBregAction
            || !matches!(
                source.operation,
                Operation::ReadRecord | Operation::ReadRecordV2
            )
            || call.connection != source.connection
            || call.call_as != CallAs::Service
            || source.call_as != CallAs::Service
        {
            return None;
        }
        let operation = self.operations.get(&call.alias)?;
        let target = sole_required_property(&operation.input["properties"]["preconditions"])?;
        // A valid reply must identify a single result. Discovering an optional
        // or ambiguous receipt after committing would strand a successful write.
        if !operation.output["required"]
            .as_array()?
            .iter()
            .any(|key| key == "results")
        {
            return None;
        }
        sole_required_property(&operation.output["properties"]["results"])?;
        let field = format!(".fields.input.fields.{target}");
        input
            .references()
            .iter()
            .any(|(name, value)| {
                *name == field
                    && matches!(value, Reference::Step { step, path: Some(path) }
                if step == read && path == "/data/recordId")
            })
            .then_some(target)
    }

    /// One guarded write must return the Action's receipt for the exact next
    /// revision of that same record.
    pub(crate) fn target_receipt_matches(
        &self,
        call: &Call,
        record: &Value,
        value: &Value,
    ) -> bool {
        let Some(results) = value["results"].as_object() else {
            return false;
        };
        let Some(result) = results.values().next() else {
            return false;
        };
        results.len() == 1
            && record["data"]["recordId"]
                .as_str()
                .is_some_and(|id| !id.is_empty() && result["recordId"].as_str() == Some(id))
            && record["meta"]["recordTypeId"]
                .as_str()
                .is_some_and(|record_type| {
                    !record_type.is_empty() && result["recordType"].as_str() == Some(record_type)
                })
            && self
                .operation(call)
                .action
                .as_ref()
                .is_some_and(|contract| {
                    value["action"].as_str() == Some(contract.action_id.as_str())
                })
            && record_revision(&record["data"]["revisionId"])
                .and_then(|prior| prior.checked_add(1))
                .is_some_and(|expected| result["revision"].as_i64() == Some(expected))
    }

    /// Check the read before replacing the stored record. A stale response
    /// must leave recovery on the read, where a fresh answer can resolve it.
    pub(crate) fn record_read_matches(
        &self,
        step: &str,
        request: &CallRequest,
        value: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> bool {
        if !matches!(
            request.operation,
            Operation::ReadRecord | Operation::ReadRecordV2
        ) {
            return true;
        }
        if !request.matches_record(value) {
            return false;
        }
        let Some([_, submit, ..]) = self.corrections().find(|route| route[0] == step) else {
            return true;
        };
        let record = &value["data"];
        let Some(current) = record_revision(&record["revisionId"]) else {
            return false;
        };
        outputs.get(submit).is_none_or(|previous| {
            previous["subject"]["id"] == record["recordId"]
                && record_revision(&previous["subject"]["version"])
                    .is_some_and(|prior| prior <= current)
        })
    }

    /// Why a question may not be sent, decided before anything is prepared.
    ///
    /// Casework keeps one request for each policy and version of a subject. No
    /// two steps may ask under the same policy about the same version: the
    /// later one would read the earlier answer, and nobody would be asked. A
    /// question of the procedure's owner names its own step, so it never
    /// repeats another.
    ///
    /// A question that a correction repeats is about the corrected record.
    /// About anything else, the next visit would get the first request back.
    /// The review must also name a revision after the one it last named.
    pub(crate) fn question_refusal(
        &self,
        step: &str,
        request: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> Option<&'static QuestionRefusal> {
        if !self.asks_review(step) {
            return None;
        }
        if self.asked_before(step, request, outputs).is_some() {
            return Some(&ALREADY_REQUESTED);
        }
        let [read, submit, ..] = self.correction_of(step)?;
        let record = &outputs.get(read).unwrap_or(&Value::Null)["data"];
        let subject = &request["subject"];
        let current = record_revision(&subject["version"]);
        let matches = current.is_some()
            && subject["id"].is_string()
            && subject["id"] == record["recordId"]
            && subject["version"] == record["revisionId"]
            && (step != submit
                || outputs.get(step).is_none_or(|previous| {
                    ["source", "type", "id"]
                        .iter()
                        .all(|key| previous["subject"][*key] == subject[*key])
                        && record_revision(&previous["subject"]["version"]) < current
                }));
        (!matches).then_some(&RECORD_MISMATCH)
    }

    /// The step whose request Casework would return for this one.
    pub(crate) fn asked_before<'a>(
        &self,
        step: &str,
        request: &Value,
        outputs: &'a BTreeMap<String, Value>,
    ) -> Option<&'a str> {
        let same = |accepted: &Value| {
            let mut parts = REVIEW_BINDING.iter();
            parts.all(|[object, member]| accepted[object][member] == request[object][member])
        };
        let mut asked = outputs.iter();
        asked
            .find(|(other, accepted)| self.may_repeat(step, other) && same(accepted))
            .map(|(first, _)| first.as_str())
    }

    /// Whether Casework could take the request of `step` for the one that
    /// `other` sent. Another connection can lead to another Casework.
    fn may_repeat(&self, step: &str, other: &str) -> bool {
        let shared = |name: &str| match self.steps.get(name) {
            Some(Step::Call { call, .. })
                if self.asks_review(name) && !self.asks_own_question(name) =>
            {
                Some(call.connection.as_str())
            }
            _ => None,
        };
        step != other && shared(step).is_some() && shared(step) == shared(other)
    }

    /// Whether the mappings alone prove that `step` asks what `other` asked, in
    /// a run that passed `other` before. A value that only a run shows is left
    /// to [`Self::question_refusal`].
    fn always_repeats(&self, step: &str, other: &str) -> bool {
        let input = |name: &str| match self.steps.get(name) {
            Some(Step::Call { input, .. }) => Some(input),
            _ => None,
        };
        let (Some(later), Some(earlier)) = (input(step), input(other)) else {
            return false;
        };
        self.may_repeat(step, other)
            && (later == earlier
                || REVIEW_BINDING.iter().all(|path| {
                    let source = later.source_of(path);
                    source.is_some() && source == earlier.source_of(path)
                }))
    }

    /// Every question that no run could send, because a step on each route to
    /// it asked the same.
    fn repeated_questions(&self) -> Vec<CoordinatorError> {
        output_routes(self)
            .iter()
            .filter_map(|(step, passed)| {
                let (earlier, _) = passed.iter().find(|(other, route)| {
                    **route == OutputRoute::CallSuccess && self.always_repeats(step, other)
                })?;
                Some(authored(
                    "definition.repeated-question",
                    &format!("steps.{step}.input"),
                    &format!("Step {step} would ask under the same policy about the same subject version as step {earlier}. Casework would return that request, also when it was withdrawn, and nobody would be asked."),
                    ALREADY_REQUESTED.repair,
                ))
            })
            .collect()
    }

    /// Whether the mapping alone proves that a question names the same subject
    /// version on every visit, against [`Self::question_refusal`].
    fn asks_about_a_fixed_version(&self, step: &str, steps: &BTreeSet<&str>) -> bool {
        let Some(Step::Call { input, .. }) = self.steps.get(step) else {
            return false;
        };
        let references = input.references();
        let version = ".fields.subject.fields.version";
        let named = references.iter().any(|(path, _)| path == version);
        self.asks_review(step)
            && references
                .iter()
                .filter(|(path, _)| !named || path == version)
                .all(|(_, reference)| {
                    !matches!(reference, Reference::Step { step, .. } if steps.contains(step.as_str()))
                })
    }

    /// A repeated review must concern a revision already submitted when
    /// Casework made the decision. The observation may arrive much later.
    pub(crate) fn review_follows_submission(
        &self,
        wait: &str,
        result: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> bool {
        let Some([read, ..]) = self.corrections().find(|[read, _, step, _]| {
            *step == wait && self.correction_windows.contains_key(*read)
        }) else {
            return true;
        };
        // Only a correction has a required register submission timestamp.
        if !outputs.contains_key(wait) {
            return true;
        }
        let Some(record) = outputs.get(read) else {
            return false;
        };
        matches!(
            (
                self.correction_windows[read].submitted_at(record),
                parse_timestamp(&result["completedAt"]),
            ),
            (Ok(submitted), Ok(completed)) if submitted <= completed
        )
    }

    /// Reserve room for both identities before allowing another submission.
    /// A full history must never be pruned to make room for another effect.
    pub(crate) fn review_capacity(&self, step: &str, identities: &ReviewIdentities) -> bool {
        let room = |key: &str| {
            identities
                .used
                .get(key)
                .is_none_or(|ids| ids.len() < MAXIMUM_REVIEWS_PER_STEP)
        };
        !self.asks_review(step)
            || (room(step)
                && self.steps.iter().all(|(wait, other)| {
                    !matches!(other, Step::WaitFor { wait_for, .. } if wait_for.step == step)
                        || room(wait)
                }))
    }

    fn asks_review(&self, step: &str) -> bool {
        matches!(
            self.steps.get(step),
            Some(Step::Call { call, .. }) if call.operation == Operation::SubmitReviewRequest
        )
    }

    /// Whether the procedure's owner wrote the question this step asks.
    pub(crate) fn asks_own_question(&self, step: &str) -> bool {
        matches!(self.steps.get(step), Some(Step::Call { call, .. }) if self.operation(call).own_work)
    }

    /// Whether this choice reads the answer to a question of the owner.
    pub(crate) fn reads_own_answer(&self, step: &str) -> bool {
        let Some(Step::Choose { choose, .. }) = self.steps.get(step) else {
            return false;
        };
        choose.references().iter().any(|(_, reference)| {
            matches!(reference, Reference::Step { step, .. } if matches!(
                self.steps.get(step),
                Some(Step::WaitFor { wait_for, .. }) if self.asks_own_question(&wait_for.step)
            ))
        })
    }

    /// The correction route that runs this step again, if one does.
    fn correction_of(&self, step: &str) -> Option<[&str; 4]> {
        self.corrections()
            .find(|[read, _, _, gateway]| self.correction_steps(gateway, read).contains(step))
    }

    /// Whether a correction runs this step again for the corrected record.
    pub(crate) fn repeats(&self, step: &str) -> bool {
        self.correction_of(step).is_some()
    }

    /// Advancing from a correction's read starts a new visit. The read, review
    /// and result keep their previous outputs, which prove that this record
    /// is newer. No step may use any other earlier check for this record.
    pub(crate) fn start_visit(
        &self,
        step: &str,
        next: &str,
        outputs: &mut BTreeMap<String, Value>,
    ) {
        let Some([read, submit, wait, gateway]) = self.corrections().find(|route| route[0] == step)
        else {
            return;
        };
        let steps = self.correction_steps(gateway, read);
        if steps.contains(next) {
            outputs.retain(|name, _| {
                [read, submit, wait].contains(&name.as_str()) || !steps.contains(name.as_str())
            });
        }
    }

    /// The name that a step's command key is derived from. A step that runs
    /// again names the corrected revision, independently of replies and
    /// leases, so recovery repeats a command and a new visit never does.
    pub(crate) fn command_name(&self, step: &str, outputs: &BTreeMap<String, Value>) -> String {
        match self.correction_of(step) {
            Some([read, _, wait, _]) if outputs.contains_key(wait) => {
                let revision = outputs[read]["data"]["revisionId"]
                    .as_str()
                    .expect("checked canonical record revision");
                format!("{step}/revision/{revision}")
            }
            _ => step.to_owned(),
        }
    }

    pub(crate) fn review_acceptance_matches(
        &self,
        step: &str,
        request: &Value,
        accepted: &Value,
        outputs: &BTreeMap<String, Value>,
        identities: &mut ReviewIdentities,
    ) -> bool {
        (!self.asks_review(step)
            || self.correction_routes.is_empty()
            || accepted["subject"] == request["subject"])
            && !self.holds_request_of_another_step(step, accepted, outputs)
            && self.record_review_identity(step, accepted, identities)
    }

    /// Whether an earlier question of this run already has the accepted request.
    /// Its answer would then count twice, whatever Casework compared and however
    /// the two connections are named.
    fn holds_request_of_another_step(
        &self,
        step: &str,
        accepted: &Value,
        outputs: &BTreeMap<String, Value>,
    ) -> bool {
        let request = |value: &Value| {
            let id = value["requestId"].as_str()?;
            uuid::Uuid::parse_str(id).ok()
        };
        self.asks_review(step)
            && outputs.iter().any(|(other, earlier)| {
                other != step && self.asks_review(other) && request(earlier) == request(accepted)
            })
    }

    /// In a workflow with a correction, every question and result has an
    /// identity that no step used before. A withdrawal with `resultOf` whose
    /// own output is stored came first, so its request has ended.
    /// Compare parsed UUIDs so alternate spellings cannot bypass the check.
    pub(crate) fn record_review_identity(
        &self,
        step: &str,
        value: &Value,
        identities: &mut ReviewIdentities,
    ) -> bool {
        let field = |step: &str| match self.steps.get(step) {
            Some(Step::Call { .. }) if self.asks_review(step) => Some("requestId"),
            Some(Step::WaitFor { wait_for, .. }) if self.asks_review(&wait_for.step) => {
                Some("resultId")
            }
            _ => None,
        };
        if let Some(request) = self
            .withdraws(step)
            .filter(|_| self.steps[step].result_of().is_some())
            .and_then(|request| identities.latest.get_mut(request))
        {
            request.answered = true;
        }
        let kind = field(step);
        let Some(member) = kind.filter(|_| !self.correction_routes.is_empty()) else {
            return true;
        };
        let Some(id) = value[member]
            .as_str()
            .and_then(|text| uuid::Uuid::parse_str(text).ok())
        else {
            return false;
        };
        let used = identities
            .used
            .iter()
            .any(|(other, ids)| field(other) == kind && ids.contains(&id));
        let ids = identities.used.entry(step.to_owned()).or_default();
        if used || id.is_nil() || ids.len() >= MAXIMUM_REVIEWS_PER_STEP {
            return false;
        }
        ids.insert(id);
        match self.steps.get(step) {
            Some(Step::WaitFor { wait_for, .. }) => {
                if let Some(request) = identities.latest.get_mut(&wait_for.step) {
                    request.answered = true;
                }
            }
            _ => {
                let request = LatestRequest {
                    request_id: id,
                    answered: false,
                };
                identities.latest.insert(step.to_owned(), request);
            }
        }
        true
    }

    pub(crate) fn party_targets(&self) -> impl Iterator<Item = &str> {
        self.steps.values().filter_map(|step| match step {
            Step::Call { call, .. } if call.call_as == CallAs::Party => {
                Some(call.connection.as_str())
            }
            _ => None,
        })
    }

    pub fn operation(&self, call: &Call) -> &ResolvedOperation {
        &self.operations[&call.alias]
    }

    /// The input an author writes for this call. For a review request it leaves
    /// out what only the engine fills in.
    pub(crate) fn authored_input(&self, call: &Call) -> Result<Cow<'_, Value>> {
        let operation = self.operation(call);
        if operation.uses == Operation::SubmitReviewRequest {
            crate::own_work::authored_input(&operation.input, operation.own_work).map(Cow::Owned)
        } else {
            Ok(Cow::Borrowed(&operation.input))
        }
    }
    /// The configured connection that a step calls. A wait observes the request
    /// of an earlier call, so it has the connection of that call.
    pub(crate) fn connection_of(&self, step: &str) -> Option<&str> {
        let caller = match self.steps.get(step)? {
            Step::WaitFor { wait_for, .. } => self.steps.get(&wait_for.step)?,
            step => step,
        };
        match caller {
            Step::Call { call, .. } => Some(call.connection.as_str()),
            _ => None,
        }
    }
    /// Whether a step can stay as it is while its connection is paused. A wait
    /// cannot, and neither can the read that waits for a correction: their time
    /// limit takes effect only through an attempt. A step with a failure route
    /// needs its attempts to get there.
    /// The answer is what a step that can wait asks of its service.
    pub(crate) fn pausable(&self, step: &str) -> Option<Asks> {
        let Some(Step::Call {
            call,
            on_failure: None,
            ..
        }) = self.steps.get(step)
        else {
            return None;
        };
        if self.corrections().any(|route| route[0] == step) {
            return None;
        }
        Some(call.operation.asks())
    }
    pub fn completion(&self, reference: &CompletionReference) -> Option<&CompletionDefinition> {
        let Step::Call { call, .. } = self.steps.get(&reference.step)? else {
            return None;
        };
        self.operations
            .get(&call.alias)?
            .completions
            .get(&reference.name)
    }
}

fn seal_revisions(workflow: &mut Workflow, sources: &BTreeMap<String, String>) -> Result<()> {
    for function in workflow.functions.values_mut() {
        let source = sources
            .get(&function.source)
            .ok_or_else(|| fail("transform.definition"))?;
        function.revision = crate::functions::revision(function, source)?;
    }
    for operation in workflow.operations.values_mut() {
        for completion in operation.completions.values_mut() {
            let function = match &completion.kind {
                CompletionKind::BoundedPoll { interpret, .. } => Some(
                    &workflow
                        .functions
                        .get(interpret)
                        .ok_or_else(|| fail("definition.abi"))?
                        .revision,
                ),
                _ => None,
            };
            completion.revision = semantic_hash(
                &serde_json::json!({"kind":completion.kind,"output":semantic_schema(&completion.output),"function":function}),
            )?;
        }
        let mut identity = serde_json::json!({"uses":operation.uses.identity(),"host":operation.uses.descriptor().host_contract(),"connection":operation.connection,
            "input":semantic_schema(&operation.input),"output":semantic_schema(&operation.output),"refusal":operation.refusal.as_ref().map(semantic_schema),
            "completions":operation.completions.iter().map(|(name,completion)| (name,&completion.revision)).collect::<BTreeMap<_,_>>(),"action":operation.action});
        // Only a command carries an interpretation, so every other
        // operation keeps its existing revision.
        if let Some(interpret) = &operation.interpret {
            let function = &workflow
                .functions
                .get(interpret)
                .ok_or_else(|| fail("definition.abi"))?
                .revision;
            identity["interpret"] = serde_json::json!(function);
        }
        if let Some(response) = &operation.response {
            identity["response"] = semantic_schema(response);
        }
        if let Some(function) = &operation.service_function {
            identity["serviceFunction"] = serde_json::json!(function);
        }
        // Only a marked request carries this member. The files stay the same. A
        // package with a review request gets a new digest when it is built
        // again, because the revision covers the whole contract of the request.
        if operation.own_work {
            identity["ownWork"] = serde_json::json!(true);
        }
        if let Some(keep) = operation.keep {
            identity["keep"] = serde_json::json!(keep);
        }
        if let Some(question) = &operation.evidence {
            identity["evidence"] = serde_json::json!(question);
        }
        operation.revision = semantic_hash(&identity)?;
    }
    Ok(())
}

/// An external command or service function call pins one interpretation
/// Transform over its exact command and response schemas, and its output and
/// refusal are exactly what that Transform declares. No other operation
/// carries an interpretation.
fn command_interpretation_valid(flow: &Workflow, operation: &ResolvedOperation) -> bool {
    if !operation.uses.interprets_response() {
        return operation.interpret.is_none() && operation.response.is_none();
    }
    let (Some(interpret), Some(response)) = (&operation.interpret, &operation.response) else {
        return false;
    };
    flow.functions.get(interpret).is_some_and(|function| {
        function.inputs.len() == 2
            && function.inputs.get("command") == Some(&operation.input)
            && function.inputs.get("response") == Some(response)
            && crate::authoring::command_interpretation(&function.output, "").is_ok_and(
                |(output, refusal)| output == operation.output && refusal == operation.refusal,
            )
    })
}

fn semantic_hash(value: &Value) -> Result<String> {
    let bytes = registry_platform_canonical_json::canonicalize_json(value)
        .map_err(|_| fail("definition.canonical"))?;
    Ok(sha256_uri(&bytes))
}

/// Remove JSON Schema presentation only in schema positions, never inside a
/// literal const/enum value whose member may itself be called title.
pub(crate) fn semantic_schema(schema: &Value) -> Value {
    let Some(object) = schema.as_object() else {
        return schema.clone();
    };
    let mut semantic = object.clone();
    for annotation in ["title", "description", "$comment", "examples"] {
        semantic.remove(annotation);
    }
    for keyword in [
        "properties",
        "patternProperties",
        "$defs",
        "definitions",
        "dependentSchemas",
    ] {
        if let Some(Value::Object(members)) = semantic.get_mut(keyword) {
            for schema in members.values_mut() {
                *schema = semantic_schema(schema);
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
        if let Some(schema) = semantic.get_mut(keyword) {
            *schema = semantic_schema(schema);
        }
    }
    for keyword in ["oneOf", "anyOf", "allOf", "prefixItems"] {
        if let Some(Value::Array(schemas)) = semantic.get_mut(keyword) {
            for schema in schemas {
                *schema = semantic_schema(schema);
            }
        }
    }
    Value::Object(semantic)
}

impl Workflow {
    fn describe_continuity(&self, target: &mut Value) {
        if !self.unchanged_records.is_empty() {
            target["unchangedRecords"] = serde_json::json!(self.unchanged_records);
        }
        if !self.correction_windows.is_empty() {
            target["correctionWindows"] = serde_json::json!(self.correction_windows);
        }
        if !self.observation_checks.is_empty() {
            target["observationChecks"] = serde_json::json!(self.observation_checks);
        }
        if !self.reminders.is_empty() {
            target["reminders"] = serde_json::json!(self.reminders);
        }
        if !self.follow_up.is_empty() {
            target["followUp"] = serde_json::json!(self.follow_up);
        }
        if let Some(work) = &self.deadline_follow_up {
            target["deadlineFollowUp"] = serde_json::json!(work);
        }
    }
}

/// Where an author writes the message of the correction wait `wait`.
fn notice_input(wait: &str) -> String {
    format!("/workflow/bindings/{wait}/notice/input")
}

fn semantic_revision(snapshot: &Snapshot) -> Result<String> {
    let flow = &snapshot.workflow;
    let mut used_operations = BTreeSet::new();
    let mut used_functions = BTreeSet::new();
    for (call, input) in flow.messages() {
        used_operations.insert(call.alias.as_str());
        if let Mapping::Function { function, .. } = input {
            used_functions.insert(function.as_str());
        }
    }
    for step in flow.steps.values() {
        if let Step::Call { call, .. } = step {
            used_operations.insert(call.alias.as_str());
        }
        if let Some(Mapping::Function { function, .. }) = step.mapping() {
            used_functions.insert(function.as_str());
        }
        if let Step::WaitFor { wait_for, .. } = step {
            if let Some(CompletionDefinition {
                kind: CompletionKind::BoundedPoll { interpret, .. },
                ..
            }) = flow.completion(wait_for)
            {
                used_functions.insert(interpret.as_str());
            }
        }
    }
    for trigger in flow.event_triggers.values() {
        if let Mapping::Function { function, .. } = &trigger.input {
            used_functions.insert(function.as_str());
        }
    }
    let operations = used_operations
        .into_iter()
        .map(|name| (name, &flow.operations[name].revision))
        .collect::<BTreeMap<_, _>>();
    let functions = used_functions
        .into_iter()
        .map(|name| {
            flow.functions
                .get(name)
                .map(|function| (name, &function.revision))
                .ok_or_else(|| fail("definition.abi"))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    let mut semantic = serde_json::json!({"id":flow.id,"input":semantic_schema(&flow.input),"start":flow.start,
        "steps":flow.steps,"outcomes":flow.outcomes.iter().map(|(name,schema)| (name,semantic_schema(schema))).collect::<BTreeMap<_,_>>(),"operations":operations,"functions":functions,
        "adapterAbi":snapshot.adapter_abi,"interpreterAbi":snapshot.interpreter_abi,"schemaAbi":snapshot.schema_abi,"valueLimits":crate::functions::value_limits()});
    // Only the form in use is a member, so a workflow in seconds keeps the
    // revision it had before calendar limits existed.
    if let Some(deadline) = &flow.deadline {
        semantic["deadline"] = serde_json::json!(deadline);
    }
    if let Some(limit) = &flow.limit {
        semantic["limit"] = serde_json::json!(limit);
    }
    if let Some(timezone) = &flow.timezone {
        semantic["timezone"] = serde_json::json!(timezone);
    }
    if let Some(source) = &flow.acting_for {
        semantic["actingFor"] = serde_json::json!(source);
    }
    if let Some(reference) = &flow.case_reference {
        semantic["caseReference"] = serde_json::json!(reference.path);
    }
    if !flow.correction_routes.is_empty() {
        semantic["correctionRoutes"] = serde_json::json!(flow.correction_routes);
    }
    flow.describe_continuity(&mut semantic);
    if !flow.completion_cutoffs.is_empty() {
        semantic["completionCutoffs"] = serde_json::json!(flow.completion_cutoffs);
    }
    if !flow.event_triggers.is_empty() {
        semantic["eventTriggers"] =
            serde_json::to_value(&flow.event_triggers).map_err(|_| fail("definition.canonical"))?;
    }
    if !flow.calendar_triggers.is_empty() {
        semantic["calendarTriggers"] = serde_json::to_value(&flow.calendar_triggers)
            .map_err(|_| fail("definition.canonical"))?;
    }
    if let Some(deadline) = &flow.service_deadline {
        semantic["serviceDeadline"] =
            serde_json::to_value(deadline).map_err(|_| fail("definition.canonical"))?;
    }
    let bytes = registry_platform_canonical_json::canonicalize_json(&semantic)
        .map_err(|_| fail("definition.canonical"))?;
    Ok(sha256_uri(&bytes))
}

/// The value a reference names. Errors carry no value.
fn resolve<'a>(
    reference: &'a Reference,
    input: &'a Value,
    outputs: &'a BTreeMap<String, Value>,
) -> Result<&'a Value> {
    let (value, path) = match reference {
        Reference::Input { path } => (input, path),
        Reference::Step { step, path } => (
            outputs
                .get(step)
                .ok_or_else(|| fail("mapping.missing-output"))?,
            path,
        ),
        Reference::Literal { value } => return Ok(value),
    };
    match path {
        None => Ok(value),
        Some(path) => value.pointer(path).ok_or_else(|| fail("mapping.path")),
    }
}

/// The object a fields mapping builds from its resolved references, nested
/// members built the same way. Errors name the member, never a value.
fn build_fields(
    fields: &BTreeMap<String, Member>,
    input: &Value,
    outputs: &BTreeMap<String, Value>,
    field: &str,
) -> Result<Value> {
    fields
        .iter()
        .map(|(name, member)| {
            let path = format!("{field}.fields.{name}");
            let value = match member {
                Member::Reference(reference) => resolve(reference, input, outputs)
                    .map_err(|error| error.at("workflow.yaml", &path))?
                    .clone(),
                Member::Fields(nested) => build_fields(&nested.fields, input, outputs, &path)?,
            };
            Ok((name.clone(), value))
        })
        .collect::<Result<serde_json::Map<_, _>>>()
        .map(Value::Object)
}

/// What computed a mapping's value, as a refusal names it.
fn producer(mapping: &Mapping) -> String {
    match mapping {
        Mapping::Function { function, .. } => format!("Transform {function}"),
        Mapping::Fields { .. } => "the fields mapping".into(),
        Mapping::Compare { .. } => "the compare".into(),
        Mapping::Reference(_) => "the reference".into(),
    }
}

/// The JSON class of a value, which a finding may name where it may not
/// repeat the value.
pub(crate) fn class(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(number) if number.is_i64() || number.is_u64() => "integer",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

/// The first rule a schema refuses a synthetic value by, and where in the
/// value it applies. Neither names the value.
pub(crate) fn schema_refusal(schema: &JSONSchema, value: &Value) -> Option<String> {
    let error = schema.validate(value).err()?.next()?;
    let at = error.instance_path.to_string();
    let rule = error.schema_path.to_string();
    Some(if at.is_empty() {
        format!(" by its rule {rule}")
    } else {
        format!(" at {at} by its rule {rule}")
    })
}

fn snapshot_bytes(snapshot: &Snapshot) -> Result<Vec<u8>> {
    let value = serde_json::to_value(snapshot).map_err(|_| fail("definition.snapshot"))?;
    let bytes = registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_| fail("definition.canonical"))?;
    if bytes.len() > MAX_SNAPSHOT_BYTES {
        return Err(fail("definition.snapshot-limit"));
    }
    Ok(bytes)
}

pub(crate) fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

/// A computed workflow revision.
pub(crate) fn valid_revision(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'))
    })
}

/// The names a diagnostic offers as alternatives, in order.
pub(crate) fn listed<'a>(names: impl IntoIterator<Item = &'a str>) -> String {
    let names = names.into_iter().collect::<Vec<_>>();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

/// The operations the catalog offers for one product.
pub(crate) fn offered(product: &str) -> String {
    listed(
        crate::operations::descriptors()
            .iter()
            .filter(|operation| operation.product == product)
            .map(|operation| operation.id),
    )
}

/// Every independent refusal of a workflow's shape, names and graph. The
/// graph is walked only once start and every transition name a declared
/// step, since reachability and cycles mean nothing across a broken edge.
fn workflow_findings(flow: &Workflow, functions: Option<&Transforms>) -> Vec<CoordinatorError> {
    let mut findings = crate::event_trigger::workflow_findings(flow);
    findings.extend(crate::evidence::workflow_findings(flow));
    for name in &flow.completion_cutoffs {
        if !matches!(flow.steps.get(name), Some(Step::WaitFor {wait_for,..})
            if wait_for.name=="result" && matches!(flow.completion(wait_for),
                Some(CompletionDefinition {kind: CompletionKind::CaseworkResult {}, ..})))
        {
            findings.push(authored(
                "definition.cutoff", &format!("steps.{name}.completion"),
                "Only a Casework review result supplies an authoritative decision time.",
                "Apply the completedAt cutoff to a wait for the result of a Casework review request.",
            ));
        }
    }
    if flow.calendar_triggers.len() > 1 {
        findings.push(authored(
            "definition.calendar-trigger",
            "calendarTriggers",
            "expected at most one calendar trigger",
            "Keep one reviewed calendar trigger in a Workflow; use separate Workflows for different schedules.",
        ));
    }
    for (name, trigger) in &flow.calendar_triggers {
        if !valid_name(name) || trigger.schedule().is_err() {
            findings.push(authored(
                "definition.calendar-trigger",
                &format!("calendarTriggers.{name}"),
                "calendar trigger must name a valid local ID, `MIN HOUR 1|L * *`, and a named IANA timezone",
                "Use one monthly first-day or last-day cron expression and an IANA timezone such as Asia/Bangkok.",
            ));
        }
    }
    for (field, size, minimum, maximum) in [
        ("steps", flow.steps.len(), 1, MAXIMUM_STEPS),
        ("connections", flow.connections.len(), 0, 16),
        ("outcomes", flow.outcomes.len(), 1, 64),
        ("operations", flow.operations.len(), 0, 64),
        ("transforms", flow.functions.len(), 0, 128),
        ("types", flow.types.len(), 0, 128),
        ("contracts", flow.contracts.len(), 0, 16),
    ] {
        if !(minimum..=maximum).contains(&size) {
            findings.push(authored(
                "definition.shape",
                field,
                &format!("expected {minimum} to {maximum} entries"),
                "Adjust the number of entries within the stated bound.",
            ));
        }
    }
    if !valid_name(&flow.version) {
        findings.push(authored(
            "definition.shape",
            "version",
            "expected 1 to 64 ASCII letters, digits, hyphens or underscores",
            "Use a bounded version identifier, such as v1.",
        ));
    }
    let steps = listed(flow.steps.keys().map(String::as_str));
    let mut broken = false;
    if !flow.steps.contains_key(&flow.start) {
        broken = true;
        findings.push(authored(
            "definition.shape",
            "start",
            &format!("start names step {}, which is not declared", flow.start),
            &format!("Set start to one of the declared steps: {steps}."),
        ));
    }
    if flow.api_version != API_VERSION || flow.kind != "Workflow" {
        findings.push(fail("definition.shape"));
    }
    if LocalId::new(flow.id.as_str()).is_err() {
        findings.push(authored(
            "definition.shape",
            "project.id",
            "workflow id is not a valid local identifier (expected a lowercase letter followed by up to 63 lowercase letters, digits, hyphens or underscores)",
            "Change project.id to a valid local identifier, rerun coordinatorctl check, repackage the workflow, and pin the new digest.",
        ));
    }
    match flow.run_limit() {
        Err(error) => findings.push(error.at("workflow.yaml", "deadline")),
        Ok(hard)
            if flow.service_deadline.as_ref().is_some_and(|deadline| {
                deadline.seconds == 0 || !TimeLimit::Seconds(deadline.seconds).fits_in(hard)
            }) =>
        {
            findings.push(authored(
                "definition.deadline",
                "serviceDeadlineSeconds",
                "The service deadline must come before the run deadline.",
                "Use a positive serviceDeadlineSeconds shorter than the time for the whole case.",
            ));
        }
        Ok(_) => {}
    }
    findings.extend(timezone_finding(flow));
    if let Some(deadline) = &flow.service_deadline {
        if !flow.steps.contains_key(&deadline.next) {
            broken = true;
            findings.push(authored(
                "definition.deadline",
                "onDeadline",
                "The service deadline names an undeclared step.",
                &format!("Set onDeadline to one of the declared steps: {steps}."),
            ));
        }
    }
    for (name, kind) in &flow.connections {
        if !valid_name(name)
            || !crate::operations::descriptors()
                .iter()
                .any(|operation| operation.product == kind)
        {
            findings.push(fail("definition.connection").at("workflow.yaml", "connections"));
        }
    }
    for (alias, operation) in &flow.operations {
        for (name, completion) in &operation.completions {
            let valid = match &completion.kind {
                CompletionKind::CaseworkResult {} => {
                    operation.uses == Operation::SubmitReviewRequest
                        && completion.output == *crate::contracts::casework_completion_schema()
                }
                CompletionKind::BregProposal {} => {
                    operation.action.as_ref().is_some_and(|action| {
                        action.mode == registry_breg_client::BRegActionMode::Proposal
                    }) && crate::breg_proposal::completion_matches(
                        operation.uses,
                        &completion.output,
                    )
                }
                CompletionKind::PaymentCollection {} => {
                    operation.uses.follows_collection()
                        && completion.output == *crate::contracts::payment_completion_schema()
                }
                CompletionKind::PaymentDisbursement {} => {
                    operation.uses.follows_disbursement()
                        && completion.output
                            == *crate::contracts::payment_disbursement_completion_schema()
                }
                CompletionKind::BoundedPoll {
                    interpret,
                    interval_seconds,
                } => {
                    operation.uses == Operation::ExternalGet
                        && (crate::operations::MINIMUM_OBSERVATION_INTERVAL_SECONDS..=86_400)
                            .contains(interval_seconds)
                        && flow.functions.get(interpret).is_some_and(|function| {
                            function.inputs.len() == 2
                                && function.inputs.get("command") == Some(&operation.input)
                                && function.inputs.get("response") == Some(&operation.output)
                                && crate::authoring::terminal_schema(&function.output, "")
                                    .is_ok_and(|output| output == completion.output)
                        })
                }
            };
            if !valid {
                findings.push(authored("definition.abi", &format!("/operations/{alias}/completions/{name}"),
                "the completion does not match its host-enforced Operation contract", "Recompile the canonical project; local metadata cannot widen host completion capabilities."));
            }
        }
        if operation.refusal.is_some() && !operation.uses.descriptor().declared_refusal {
            findings.push(fail("definition.abi"));
        }
        if !command_interpretation_valid(flow, operation) {
            findings.push(authored("definition.abi", &format!("/operations/{alias}/interpret"),
                "the command interpretation does not match its host-enforced Operation contract", "Recompile the canonical project; local metadata cannot change how a provider response is interpreted."));
        }
        if operation.own_work && operation.uses != Operation::SubmitReviewRequest {
            findings.push(authored(
                "definition.abi",
                &format!("/operations/{alias}/ownWork"),
                "only a Casework review request can be a question of the procedure's owner",
                "Remove ownWork, or use casework.submit-review-request/v1.",
            ));
        }
        if operation.keep.is_some() {
            let declared = operation.response.as_ref().unwrap_or(&operation.output);
            let refusal = if operation.uses.hears_an_outside_reply() {
                crate::kept::undeclared(declared).map(|(place, reason)| {
                    let place = if place.is_empty() { "/" } else { place.as_str() };
                    format!("keep needs to know each field that stays. In responseSchema at {place}, {reason}.")
                })
            } else {
                Some("Only external.get/v1, external.command/v1 and service.invoke-function/v1 accept keep.".to_owned())
            };
            if let Some(refusal) = refusal {
                findings.push(authored(
                    "definition.abi",
                    &format!("/operations/{alias}/keep"),
                    &refusal,
                    "Describe each field that the run needs in responseSchema, or remove keep.",
                ));
            }
        }
        let names_function = operation
            .service_function
            .as_deref()
            .is_some_and(|name| registry_platform_yaml::LocalId::new(name).is_ok());
        if (operation.uses == Operation::InvokeServiceFunction) != names_function
            || (operation.uses != Operation::InvokeServiceFunction
                && operation.service_function.is_some())
        {
            findings.push(authored(
                "definition.abi",
                &format!("/operations/{alias}/serviceFunction"),
                "the operation does not name exactly one valid service function",
                "Recompile the canonical project with its checked service function name.",
            ));
        }
    }
    // A command keeps only what its Transform makes of the reply.
    let kept_reads = flow
        .steps
        .values()
        .filter(|step| {
            matches!(step, Step::Call { call, .. } if call.operation == Operation::ExternalGet
                && flow.operations.get(&call.alias).is_some_and(|operation| operation.keep.is_some()))
        })
        .count();
    if kept_reads > crate::kept::MAXIMUM_KEPT_READS {
        findings.push(authored(
            "definition.kept-reads",
            "steps",
            &format!("{kept_reads} steps read with keep. A run keeps the replies of at most {} such steps.", crate::kept::MAXIMUM_KEPT_READS),
            "Read with fewer steps, or move some of them to a follow-up workflow.",
        ));
    }
    for (name, step) in &flow.steps {
        if let Step::Call { call, .. } = step {
            if flow.operations.get(&call.alias).is_none_or(|resolved| {
                resolved.uses != call.operation || resolved.connection != call.connection
            }) {
                findings.push(authored(
                    "definition.operation",
                    &format!("steps.{name}.operation"),
                    "the compiled call does not match its resolved Operation alias",
                    "Recompile the project from its canonical Operation aliases.",
                ));
            }
        }
    }
    for (name, step) in &flow.steps {
        if let Some((code, message, action)) = cancel_not_run_owned(flow, step) {
            findings.push(authored(
                code,
                &format!("steps.{name}.input"),
                message,
                action,
            ));
        }
    }
    let mut resolved_connections = BTreeMap::new();
    for (target, work) in flow
        .follow_up
        .iter()
        .map(|(name, work)| (Some(name), work))
        .chain(flow.deadline_follow_up.iter().map(|work| (None, work)))
    {
        if let Some(policy) = &work.late_decision {
            if target.and_then(|end| policy.plan(flow, end)).is_none() {
                findings.push(authored("definition.follow-up-evidence", &target.map_or_else(|| "deadlineFollowUp".into(), |name| format!("steps.{name}.followUp.lateDecision")),
                    "A late decision needs a direct review expiry and bounded approval and refusal paths for the same record.",
                    "Use a single record read and review. Assess approval before a conditional action. Route refusal straight to its own action."));
            }
        }
        if work.confirmation.as_ref().is_some_and(|confirmation| {
            !confirmation.well_formed(flow)
                || work.late_decision.is_some()
                || work.resolution != WorkResolution::SourceConfirmationRequired
        }) {
            findings.push(authored("definition.follow-up-evidence", &target.map_or_else(|| "deadlineFollowUp.confirmation".into(), |name| format!("steps.{name}.followUp.confirmation")),
                "Source confirmation must name a service function call, a closing state and the member that carries its time.",
                "Name the call that returns the receipt as receipt. Keep the default resolution and omit lateDecision."));
        }
        // A person may always close the duty of a stopped case, so only an
        // ending can wrongly promise that a reference confirms the source.
        if target.is_some()
            && work.resolution == WorkResolution::RecordedReference
            && !work.closed_by_person
            && flow.steps.values().any(
                |step| matches!(step, Step::Call { call, .. } if call.operation.writes_records()),
            )
        {
            findings.push(authored("definition.follow-up-evidence", &format!("workLists.{}.resolution",work.office),
                "This procedure can change a record. An operator reference cannot confirm the source outcome.",
                "Remove recorded-reference and keep the handover open for source confirmation. If a person may close the work of one ending, set resolution on its followUp."));
        }
        if work.closed_by_person
            && (target.is_none()
                || work.late_decision.is_some()
                || work.resolution != WorkResolution::RecordedReference)
        {
            findings.push(authored("definition.follow-up-evidence", &target.map_or_else(|| "deadlineFollowUp.resolution".into(), |name| format!("steps.{name}.followUp.resolution")),
                "Only an ending without a late decision can let a person close its work with a reference.",
                "Remove resolution. A person may always close the work of a case that stopped at its limit, and a late decision closes its own work."));
        }
        if target.is_some_and(|name| !matches!(flow.steps.get(name), Some(Step::Finish { .. })))
            || LocalId::new(work.office.as_str()).is_err()
            || work.work.trim().is_empty()
            || work.work.len() > 512
            || work.work.chars().any(char::is_control)
        {
            findings.push(authored("definition.follow-up", &target.map_or_else(|| "deadlineFollowUp".into(), |name| format!("steps.{name}.followUp")),
                "A handover must identify an office and its work at a finish or run deadline.",
                "Name a local office and describe the outstanding work in up to 512 bytes on one line."));
        }
    }
    for (wait, reminder) in &flow.reminders {
        let call = &reminder.call;
        if !flow.completion_cutoffs.contains(wait)
            || reminder.after_seconds == 0
            || !flow
                .steps
                .get(wait)
                .and_then(Step::wait_limit)
                .is_some_and(|limit| TimeLimit::Seconds(reminder.after_seconds).fits_in(limit))
            || !flow.sends_message(call)
        {
            findings.push(authored("definition.reminder",&format!("steps.{wait}.reminder"),
                "A reminder requires a service Messaging call strictly before a completedAt decision cutoff.",
                "Use a positive offset shorter than the wait and a messaging.submit-message/v1 operation."));
        }
        resolved_connections.insert(call.connection.clone(), call.operation.product().to_owned());
    }
    for window in flow.correction_windows.values() {
        let Some(CorrectionNotice { call, .. }) = &window.notice else {
            continue;
        };
        if !flow.sends_message(call) {
            findings.push(authored(
                "definition.correction-notice",
                &format!("/workflow/bindings/{}/notice/operation", window.step),
                "The notice of a correction requires a service Messaging call.",
                "Select an alias for messaging.submit-message/v1.",
            ));
        }
        resolved_connections.insert(call.connection.clone(), call.operation.product().to_owned());
    }
    for (name, step) in &flow.steps {
        let Step::Call { call, .. } = step else {
            continue;
        };
        let Some(operation) = flow.operations.get(&call.alias) else {
            continue;
        };
        if resolved_connections
            .insert(
                operation.connection.clone(),
                operation.uses.product().to_owned(),
            )
            .is_some_and(|product| product != operation.uses.product())
        {
            findings.push(authored(
                "definition.connection",
                &format!("/operations/{name}/connection"),
                "one logical connection cannot bind different Operation interfaces",
                "Use a separate logical connection for each interface.",
            ));
        }
    }
    if resolved_connections != flow.connections {
        findings.push(fail("definition.abi"));
    }
    let connections = listed(flow.connections.keys().map(String::as_str));
    let declared_outcomes = listed(flow.outcomes.keys().map(String::as_str));
    let mut incoming: Incoming = flow.steps.keys().map(|k| (k.as_str(), vec![])).collect();
    let mut outcomes = BTreeSet::new();
    for (name, step) in &flow.steps {
        if !valid_name(name) || name == "input" {
            broken = true;
            findings.push(fail("definition.step"));
            continue;
        }
        for (member, target) in flow.edges(name) {
            match incoming.get_mut(target) {
                Some(sources) => sources.push((name, member)),
                None => {
                    broken = true;
                    findings.push(authored(
                        "definition.target",
                        &format!("steps.{name}.{member}"),
                        &format!("the transition names step {target}, which is not declared"),
                        &format!("Point the transition at one of the declared steps: {steps}."),
                    ));
                }
            }
        }
        if let Some(Mapping::Function { function, inputs }) = step.mapping() {
            match flow.functions.get(function) {
                None => findings.push(authored("mapping.transform", &format!("steps.{name}.{}.transform", step.role()),
                    &format!("Transform {function} is not declared; available Transforms are {}", listed(flow.functions.keys().map(String::as_str))),
                    "Name one of the declared Transforms, or add its typed signature and reviewed source asset.")),
                Some(signature) if inputs.keys().ne(signature.inputs.keys()) => findings.push(authored("mapping.transform", &format!("steps.{name}.{}.inputs",step.role()),
                    "the named Transform inputs must match its declared signature exactly", "Supply every declared input name once and remove undeclared names.")),
                _ => {},
            }
        }
        match step {
            Step::WaitFor { wait_for, .. } => {
                findings.extend(wait_findings(flow, name, wait_for, step.wait_limit()));
            }
            Step::Call {
                call,
                on_failure,
                on_declared_refusal,
                ..
            } => {
                match flow.connections.get(&call.connection) {
                    None => findings.push(authored(
                        "definition.connection",
                        &format!("steps.{name}.call.connection"),
                        &format!(
                            "connection {} is not declared; the declared connections are {connections}",
                            call.connection
                        ),
                        &format!(
                            "Name one of the declared connections, or declare {} under connections.",
                            call.connection
                        ),
                    )),
                    Some(kind) if kind != call.operation.product() => findings.push(authored(
                        "definition.operation",
                        &format!("steps.{name}.call.operation"),
                        &format!(
                            "operation {} belongs to {}, but connection {} is a {kind} connection, which offers {}",
                            call.operation.as_str(),
                            call.operation.product(),
                            call.connection,
                            offered(kind)
                        ),
                        &format!(
                            "Name an operation {kind} offers, or call a {} connection.",
                            call.operation.product()
                        ),
                    )),
                    Some(_) => {}
                }
                if call.call_as == CallAs::Party {
                    if flow.acting_for.is_none() {
                        findings.push(authored(
                            "acting-for.unverified-source",
                            &format!("steps.{name}.as"),
                            "A party call needs a verified actor and party.",
                            "Declare workflow.actingFor with type starter or context.",
                        ));
                    } else if !call.operation.permits_party() {
                        findings.push(authored(
                            "acting-for.unsupported-operation",
                            &format!("steps.{name}.as"),
                            &format!("{} cannot act for a party.", call.operation.as_str()),
                            "Use a supported BReg v1 operation for a party call.",
                        ));
                    }
                } else if on_declared_refusal.is_some()
                    && (!call.operation.descriptor().declared_refusal
                        || flow
                            .operations
                            .get(&call.alias)
                            .is_none_or(|operation| operation.refusal.is_none()))
                {
                    findings.push(authored(
                        "definition.operation",
                        &format!("steps.{name}.onDeclaredRefusal"),
                        &format!(
                            "operation {} does not declare a routable business refusal",
                            call.operation.as_str()
                        ),
                        "Remove onDeclaredRefusal, or use it on an invoke-breg-action call.",
                    ));
                }
                if on_failure.is_some() && !call.operation.permits_failure_route() {
                    findings.push(authored(
                        "definition.operation",
                        &format!("steps.{name}.onFailure"),
                        &format!(
                            "operation {} may have a product effect and cannot route an operational failure",
                            call.operation.as_str()
                        ),
                        "Remove onFailure, or use it only on a read or evaluation Operation.",
                    ));
                }
                if call.operation == Operation::ReadInForce && on_declared_refusal.is_none() {
                    findings.push(authored(
                        "definition.operation",
                        &format!("steps.{name}.onDeclaredRefusal"),
                        "breg.read-in-force/v1 requires onDeclaredRefusal: no record in force is a routine answer that needs its own next step",
                        "Add onDeclaredRefusal naming the step that handles no record in force.",
                    ));
                }
                if call.operation == Operation::LookupRecord {
                    if let Some(Step::Call { call: target, .. }) = on_declared_refusal
                        .as_ref()
                        .and_then(|route| flow.steps.get(route))
                    {
                        if target.operation.writes_records() {
                            findings.push(authored(
                                "definition.unresolved-route",
                                &format!("steps.{name}.onDeclaredRefusal"),
                                "A lookup is unresolved when no record matches, but also when two records match or a record is hidden from this profile, so creating a record from this route can make a duplicate.",
                                &format!(
                                    "Route unresolved to a finish, another read or a Casework review request, and create the record from a later step. Step {} ({}) can create or change a record.",
                                    on_declared_refusal.as_deref().unwrap_or_default(),
                                    target.operation.as_str()
                                ),
                            ));
                        }
                    }
                }
            }
            Step::Choose { cases, .. }
                if cases.is_empty()
                    || cases.len() > MAXIMUM_CASES
                    || !cases.keys().all(|k| valid_name(k)) =>
            {
                findings.push(
                    fail("definition.cases").at("workflow.yaml", format!("steps.{name}.cases")),
                )
            }
            Step::Finish { finish, .. } => {
                if flow.outcomes.contains_key(finish) {
                    outcomes.insert(finish);
                } else {
                    findings.push(authored(
                        "definition.outcome",
                        &format!("steps.{name}.finish"),
                        &format!(
                            "step {name} finishes with outcome {finish}, which outcomes does not declare; the declared outcomes are {declared_outcomes}"
                        ),
                        &format!(
                            "Name one of the declared outcomes, or declare {finish} under outcomes with its schema."
                        ),
                    ));
                }
            }
            _ => {}
        }
    }
    for outcome in flow.outcomes.keys() {
        if !valid_name(outcome) {
            findings.push(fail("definition.outcome").at("workflow.yaml", "outcomes"));
        } else if !outcomes.contains(outcome) {
            findings.push(authored(
                "definition.outcome",
                &format!("outcomes.{outcome}"),
                &format!("no finish step ends with outcome {outcome}"),
                &format!("Finish a step with outcome {outcome}, or remove it from outcomes."),
            ));
        }
    }
    if !broken {
        findings.extend(graph_findings(flow, &incoming, functions));
    }
    findings
}

/// Each step's incoming transitions: the step they leave and the authored
/// member that holds them.
type Incoming<'a> = BTreeMap<&'a str, Vec<(&'a str, &'static str)>>;

/// A wait may observe only a named completion on its accepted call.
fn correlates(flow: &Workflow, completion: &CompletionReference) -> bool {
    match flow.steps.get(&completion.step) {
        Some(Step::Call { call, .. }) => flow
            .operations
            .get(&call.alias)
            .is_some_and(|operation| operation.completions.contains_key(&completion.name)),
        _ => false,
    }
}

fn wait_findings(
    flow: &Workflow,
    name: &str,
    completion: &CompletionReference,
    limit: Option<TimeLimit>,
) -> Vec<CoordinatorError> {
    let mut findings = Vec::new();
    if !correlates(flow, completion) {
        findings.push(authored("definition.wait", &format!("steps.{name}.completion"),
            "the completion must name a call step and one completion declared by that call's Operation",
            "Name an earlier accepted call under completion.step and one of its completion names."));
    } else if matches!(
        flow.completion(completion).map(|c| &c.kind),
        Some(CompletionKind::BoundedPoll { .. })
    ) && !matches!(flow.steps.get(&completion.step), Some(Step::Call { next, .. }) if next == name)
    {
        findings.push(authored(
            "definition.wait",
            &format!("steps.{name}.completion"),
            "the opening observation must belong to exactly one bounded wait",
            "Place the wait directly after its read. For another check, add another read.",
        ));
    }
    let case = flow.run_limit().ok();
    // An answer in time is only sure to be read when the decision has a
    // cutoff, which also makes the last read mandatory. A person who counts
    // dates relies on the last day, so no other wait ends on a date.
    if limit.is_some_and(TimeLimit::is_calendar) && !flow.completion_cutoffs.contains(name) {
        findings.push(authored(
            "definition.wait",
            &format!("steps.{name}.limit"),
            "Only a wait for an office's decision with a cutoff can end on a calendar date. Any other wait can miss an answer that came on the last day.",
            "Wait for the result of a Casework review and set cutoff to completedAt. For any other wait, write a length such as P14D in the timer of procedure.bpmn and remove limit.",
        ));
    }
    if let (Some(limit), Some(case)) = (limit, case) {
        if (limit.is_calendar() || case.is_calendar()) && !limit.fits_in(case) {
            let member = if limit.is_calendar() {
                "limit"
            } else {
                "timeoutSeconds"
            };
            findings.push(authored(
                "definition.wait",
                &format!("steps.{name}.{member}"),
                &format!("This wait takes {limit} and the whole case takes {case}. On some dates the case ends first or on the same day, and an answer on the last day is then lost."),
                "Give the whole case more time, or shorten this wait.",
            ));
            return findings;
        }
    }
    let timeout = match limit {
        Some(TimeLimit::Calendar(_)) => return findings,
        Some(TimeLimit::Seconds(seconds)) => seconds,
        None => 0,
    };
    if !(1..=MAXIMUM_WAIT_SECONDS).contains(&timeout)
        || case.is_some_and(|case| !TimeLimit::Seconds(timeout).fits_in(case))
    {
        findings.push(authored(
            "definition.wait",
            &format!("steps.{name}.timeoutSeconds"),
            "expected a wait from 1 to 31536000 seconds shorter than the workflow deadline",
            if flow.references.contains_key("/workflow/procedure") {
                "In procedure.bpmn, shorten the boundary timer's timeDuration to fit within workflow.deadlineSeconds."
            } else {
                "Set timeoutSeconds below workflow.deadlineSeconds."
            },
        ));
    }
    findings
}

/// A calendar limit has no end without a time zone, and a time zone that no
/// limit uses would suggest that the times in seconds follow it.
fn timezone_finding(flow: &Workflow) -> Option<CoordinatorError> {
    let used = flow.limit.is_some()
        || flow
            .steps
            .values()
            .any(|step| step.wait_limit().is_some_and(TimeLimit::is_calendar));
    let (message, suggestion) = match flow.timezone.as_deref() {
        None if used => (
            "A limit in calendar days, months or years needs the time zone of the institution.",
            "Add timezone under workflow, such as timezone: Africa/Dakar.",
        ),
        Some(_) if !used => (
            "No limit of this workflow counts calendar dates, so nothing uses the time zone.",
            "Remove timezone, or write a limit in calendarDays, months or years.",
        ),
        Some(name) if !is_timezone(name) => (
            "The time zone is not an IANA time zone name.",
            "Write a name such as Africa/Dakar, Asia/Colombo or UTC.",
        ),
        _ => return None,
    };
    Some(authored(
        "definition.timezone",
        "/workflow/timezone",
        message,
        suggestion,
    ))
}

/// Reachability, finiteness and reference dominance over a graph whose
/// transitions all name declared steps.
/// Steps in the order a reader follows them from start: each step after
/// every step that leads to it, and a choice's branches in case order. A
/// checked workflow reaches every step on its first pass. Any other step
/// follows in name order.
fn graph_order(flow: &Workflow) -> Vec<&str> {
    let mut pending = flow
        .steps
        .keys()
        .map(|name| (name.as_str(), 0_usize))
        .collect::<BTreeMap<_, _>>();
    for next in flow
        .steps
        .keys()
        .flat_map(|name| flow.forward_targets(name))
    {
        if let Some(count) = pending.get_mut(next) {
            *count += 1;
        }
    }
    let mut order = Vec::with_capacity(flow.steps.len());
    let mut ready = std::collections::VecDeque::from([flow.start.as_str()]);
    if let Some(deadline) = &flow.service_deadline {
        ready.push_back(deadline.next.as_str());
    }
    while let Some(name) = ready.pop_front() {
        order.push(name);
        for next in flow.forward_targets(name) {
            if let Some(count) = pending.get_mut(next) {
                *count -= 1;
                if *count == 0 {
                    ready.push_back(next);
                }
            }
        }
    }
    for name in flow.steps.keys() {
        if !order.contains(&name.as_str()) {
            order.push(name);
        }
    }
    order
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum OutputRoute {
    CallSuccess,
    DeclaredRefusal,
    Completion,
}

pub(crate) type AvailableOutputs = BTreeMap<String, OutputRoute>;

fn party_refusal(native: Option<&Value>) -> Value {
    let mandate = serde_json::json!({
        "type":"object", "additionalProperties":false,
        "required":["refusalCode"],
        "properties":{"refusalCode":{"const":MANDATE_NOT_HELD}}
    });
    match native {
        Some(native) => serde_json::json!({"anyOf":[native, mandate]}),
        None => mandate,
    }
}

fn check_mappings(flow: &Workflow) -> Vec<CoordinatorError> {
    if flow.acting_for.is_none() {
        return crate::mapping_check::check(flow);
    }
    // The mapping checker looks up refusal schemas by alias. Specialize its
    // view only, so a service step using the same alias keeps its own contract.
    let mut checked = flow.clone();
    for step in checked.steps.values_mut() {
        let Step::Call {
            call,
            on_declared_refusal: Some(_),
            ..
        } = step
        else {
            continue;
        };
        if call.call_as != CallAs::Party {
            continue;
        }
        let alias = format!("{}:party", call.alias);
        checked.operations.entry(alias.clone()).or_insert_with(|| {
            let mut operation = flow.operation(call).clone();
            operation.refusal = Some(party_refusal(operation.refusal.as_ref()));
            operation
        });
        call.alias = alias;
    }
    crate::mapping_check::check(&checked)
}

/// Endings whose work a person closes with a reference, although a change can
/// be missing or a request can be open without an answer. Nothing else would
/// show that afterwards.
fn person_close_warnings(flow: &Workflow, document: &mut Document) {
    for (end, _) in flow
        .follow_up
        .iter()
        .filter(|(_, work)| work.closed_by_person)
    {
        let (mut refused, mut unanswered) = (Vec::new(), Vec::new());
        for (name, step) in &flow.steps {
            match step {
                Step::Call {
                    call,
                    on_failure,
                    on_declared_refusal,
                    ..
                } if call.operation.writes_records() => {
                    let mut routes = on_failure.iter().chain(on_declared_refusal);
                    if routes.any(|next| reachable_from(flow, next).contains(end.as_str())) {
                        refused.push(name.as_str());
                    }
                }
                Step::WaitFor { wait_for, .. } if ends_unanswered(flow, step, wait_for, end) => {
                    unanswered.push(name.as_str());
                }
                _ => {}
            }
        }
        let mut reasons = Vec::new();
        if !refused.is_empty() {
            reasons.push(format!(
                "a change was refused or failed at {}",
                listed(refused)
            ));
        }
        if !unanswered.is_empty() {
            reasons.push(format!(
                "a payment or request got no final answer at {}",
                listed(unanswered)
            ));
        }
        if reasons.is_empty() {
            continue;
        }
        let warning = document.diagnostic_at_value(
            Severity::Warning,
            UNSETTLED_WORK_HIDDEN,
            &format!("/workflow/bindings/{end}/followUp/resolution"),
            &format!(
                "A person can close the work of {end} with a reference although {}.",
                reasons.join(", or ")
            ),
            "Give this result an ending of its own without resolution. Keep this if the office checks the change, the payment or the request itself before it closes the work.",
        );
        document.push_warning(warning);
    }
}

pub(crate) const UNSETTLED_WORK_HIDDEN: &str = "coordinator.follow-up.unsettled-work-hidden";

/// Whether a case can come to this ending from this wait while its payment,
/// review or Proposal has no final answer. A later answer to the same request
/// settles it, and so does an accepted withdrawal.
fn ends_unanswered(
    flow: &Workflow,
    step: &Step,
    wait_for: &CompletionReference,
    end: &str,
) -> bool {
    let Step::WaitFor {
        on_timeout,
        on_cancel,
        ..
    } = step
    else {
        return false;
    };
    let withdrawal = match flow.completion(wait_for).map(|completion| &completion.kind) {
        Some(CompletionKind::CaseworkResult {}) => {
            Some((Operation::CancelReviewRequest, "request"))
        }
        Some(CompletionKind::BregProposal {}) => Some((Operation::CancelProposal, "proposalId")),
        Some(CompletionKind::PaymentCollection {} | CompletionKind::PaymentDisbursement {}) => None,
        _ => return false,
    };
    // The withdrawal names the step that opened the request it takes back.
    let settles = |step: &Step, member: &str| {
        match step {
        Step::WaitFor { wait_for: next, .. } => member == "next" && next.step == wait_for.step,
        Step::Call {
            call,
            input: Mapping::Fields { fields },
            ..
        } => {
            matches!(member, "next" | "resultOf")
                && withdrawal.is_some_and(|(operation, request)| {
                    call.operation == operation
                        && matches!(fields.get(request), Some(Member::Reference(Reference::Step { step, .. })) if *step == wait_for.step)
                })
        }
        _ => false,
    }
    };
    let deadline = flow.service_deadline.as_ref().map(|limit| &limit.next);
    let mut open: Vec<&str> = on_timeout
        .iter()
        .chain(on_cancel)
        .chain(deadline)
        .map(String::as_str)
        .collect();
    let mut seen = BTreeSet::new();
    while let Some(name) = open.pop() {
        if name == end {
            return true;
        }
        if seen.insert(name) {
            let step = &flow.steps[name];
            let edges = flow.edges(name).into_iter();
            open.extend(
                edges
                    .filter(|(member, _)| !settles(step, member))
                    .map(|(_, next)| next),
            );
        }
    }
    false
}

/// Warnings about the time for the whole case. A run that was admitted under
/// it goes on, so a restored snapshot never comes here.
fn case_limit_warnings(flow: &Workflow, document: &mut Document) {
    let Ok(case) = flow.run_limit() else {
        return;
    };
    let pointer = if case.is_calendar() {
        "/workflow/limit"
    } else {
        "/workflow/deadlineSeconds"
    };
    if case.most_seconds() > crate::follow_check::LONG_FOLLOW_SECONDS {
        let warning = document.diagnostic_at_value(
            Severity::Warning,
            "coordinator.case.long",
            pointer,
            "This case can stay open for more than 90 days. Open cases do not survive an upgrade that changes the Coordinator database.",
            "Shorten the time for the whole case to 90 days or less, or agree with the operator how open cases are finished before such an upgrade.",
        );
        document.push_warning(warning);
    }
    if let Some(message) = long_route(flow, case) {
        let warning = document.diagnostic_at_value(
            Severity::Warning,
            "coordinator.wait.longer-than-case",
            pointer,
            &message,
            "Give the whole case more time, or shorten one of these waits.",
        );
        document.push_warning(warning);
    }
}

/// Each wait is checked alone against the case. Waits that follow each other
/// can still take longer together, and the case then cuts the last one short.
/// Time for a corrected record is not counted: it opens only when an office
/// asks for a correction. A wait that takes all the time a wait can take stays
/// open until the case ends, which more time for the case would not change. It
/// is not counted either.
fn long_route(flow: &Workflow, case: TimeLimit) -> Option<String> {
    fn longest<'a>(
        flow: &'a Workflow,
        name: &'a str,
        longest_wait: u32,
        known: &mut BTreeMap<&'a str, (u64, Vec<&'a str>)>,
    ) -> (u64, Vec<&'a str>) {
        if let Some(found) = known.get(name) {
            return found.clone();
        }
        let (mut seconds, mut waits) = flow
            .forward_targets(name)
            .map(|next| longest(flow, next, longest_wait, known))
            .max_by_key(|(seconds, _)| *seconds)
            .unwrap_or_default();
        let limit = flow.steps.get(name).and_then(Step::wait_limit);
        let limit = limit.map(TimeLimit::most_seconds);
        if let Some(limit) = limit.filter(|limit| *limit < longest_wait) {
            seconds += u64::from(limit);
            waits.insert(0, name);
        }
        known.insert(name, (seconds, waits.clone()));
        (seconds, waits)
    }
    // A wait always ends before the case does, by one second at the least.
    let longest_wait = case.least_seconds().saturating_sub(1);
    let (seconds, waits) = longest(flow, &flow.start, longest_wait, &mut BTreeMap::new());
    (seconds >= u64::from(case.least_seconds())).then(|| {
        format!("The waits on one route can together take longer than the whole case ({case}): {}. The case then ends before the last wait does.", waits.join(", "))
    })
}

/// A call that changes something, or a wait on another service, can stop with
/// work outstanding. A stopped read leaves nothing to take over. An open review
/// already requires an office, so only other work reaches this warning.
fn unowned_stop_warning(flow: &Workflow, document: &mut Document) {
    let can_stop = |step: &Step| match step {
        Step::Call { call, .. } => call.operation.is_mutating(),
        Step::WaitFor { .. } => true,
        _ => false,
    };
    if flow.deadline_follow_up.is_some() || !flow.steps.values().any(can_stop) {
        return;
    }
    let suggestion = if crate::authoring::step_path(document) == "/workflow/bindings" {
        "Set deadlineFollowUp (the office and its work for a case that stops or reaches the run deadline)."
    } else {
        "Move the routes to procedure.bpmn, then set deadlineFollowUp (the office and its work for a case that stops or reaches the run deadline)."
    };
    let warning = document.diagnostic_at_value(
        Severity::Warning,
        "coordinator.follow-up.stopped-unowned",
        "/workflow",
        "This procedure can stop with work outstanding, and no office is named to take over the case.",
        suggestion,
    );
    document.push_warning(warning);
}

impl Workflow {
    /// Every schema that checks a value of a case, each once, with the place where
    /// the author writes it. What a completion or the reading of a reply gives is
    /// a part of the output of its Transform. The first ones, marked with `true`,
    /// belong to a start or an event: the input, the events, and the Transforms
    /// that run before the case is saved.
    fn checked_schemas(&self) -> Vec<(String, &Value, bool)> {
        fn of<'a>(
            name: &str,
            transform: &'a FunctionDefinition,
            start: bool,
        ) -> Vec<(String, &'a Value, bool)> {
            let mut checked = Vec::new();
            for (input, schema) in &transform.inputs {
                checked.push((format!("/transforms/{name}/inputs/{input}"), schema, start));
            }
            checked.push((
                format!("/transforms/{name}/output"),
                &transform.output,
                start,
            ));
            checked
        }
        let mut checked = vec![("/workflow/input".to_owned(), &self.input, true)];
        let mut mappings = Vec::new();
        for (name, trigger) in &self.event_triggers {
            let field = format!("/workflow/eventTriggers/{name}/event");
            checked.push((field, &trigger.event, true));
            mappings.push(&trigger.input);
        }
        if let Some(Step::WaitUntil { wait_until, .. }) = self.steps.get(&self.start) {
            mappings.push(wait_until);
        }
        let (first, later): (Vec<_>, Vec<_>) = self.functions.iter().partition(|(name, _)| {
            mappings.iter().any(
                |mapping| matches!(mapping, Mapping::Function { function, .. } if function == *name),
            )
        });
        for (name, transform) in first {
            checked.extend(of(name, transform, true));
        }
        for (name, operation) in &self.operations {
            let field = |part| format!("/operations/{name}/{part}");
            checked.push((field("input"), &operation.input, false));
            if operation.uses.hears_an_outside_reply() {
                let reply = operation.response.as_ref().unwrap_or(&operation.output);
                checked.push((field("responseSchema"), reply, false));
            } else {
                checked.push((field("output"), &operation.output, false));
            }
        }
        for (name, transform) in later {
            checked.extend(of(name, transform, false));
        }
        for (name, schema) in &self.outcomes {
            checked.push((format!("/workflow/outcomes/{name}"), schema, false));
        }
        let mut known = Vec::new();
        checked.retain(|(_, schema, _)| {
            let first = !known.contains(schema);
            known.push(*schema);
            first
        });
        checked
    }
}

/// The place of a word in its schema, for a message.
fn named_place(place: &str) -> &str {
    if place.is_empty() {
        "its top level"
    } else {
        place
    }
}

/// Refuse the words whose check can be slow in every schema of the package. The
/// schemas have to be quick to check for every text. Outside of a start or an
/// event a `$ref` can lead back to itself through a field or an entry of a list.
fn slow_checks(flow: &Workflow) -> Vec<CoordinatorError> {
    flow.checked_schemas()
        .into_iter()
        .filter_map(|(field, schema, start)| {
            let (place, word) = crate::kept::comes_back(schema)
                .filter(|_| start)
                .map(|place| (place, "the $ref that can lead back to itself"))
                .or_else(|| crate::kept::slow_word(schema, true))?;
            let place = named_place(&place);
            let instead = if word.contains("$ref") {
                "Write out the levels that you need, and name each type with a path such as #/$defs/node."
            } else if word == "unevaluatedProperties" {
                "Put all fields into one properties and write additionalProperties beside it."
            } else if word == "format: regex" {
                "Write maxLength, and check the expression where it is used."
            } else {
                "To find a whole word, name the characters around it, as in (^|[^A-Za-z0-9_])word([^A-Za-z0-9_]|$). For other rules write a pattern that reads the text once."
            };
            Some(authored(
                "definition.slow-check",
                &field,
                &format!("the check of this schema can be slow because of {word} at {place}"),
                &format!("Remove {word}. {instead}"),
            ))
        })
        .collect()
}

fn acting_for_warnings(flow: &Workflow, document: &mut Document) {
    if flow.acting_for.is_none() {
        return;
    }
    let base = crate::authoring::step_path(document);
    // At a join, even one path without a party call warrants a warning.
    // The deadline path can only be taken from a wait.
    let mut unchecked = BTreeSet::new();
    let mut pending = vec![flow.start.as_str()];
    while let Some(name) = pending.pop() {
        if !unchecked.insert(name) {
            continue;
        }
        let step = &flow.steps[name];
        match step {
            Step::Call { call, .. } if call.call_as == CallAs::Party => continue,
            Step::WaitUntil { .. } | Step::WaitFor { .. } => {
                if let Some(deadline) = &flow.service_deadline {
                    pending.push(&deadline.next);
                }
            }
            _ => {}
        }
        pending.extend(flow.edges(name).into_iter().map(|(_, next)| next));
    }
    for (name, step) in &flow.steps {
        let Step::Call {
            call,
            on_declared_refusal,
            ..
        } = step
        else {
            continue;
        };
        let warning = if call.call_as == CallAs::Party {
            if on_declared_refusal.is_some() {
                continue;
            }
            document.diagnostic_at_value(
                Severity::Warning,
                "coordinator.acting-for.not-held-unrouted",
                &format!("{base}/{name}/as"),
                "If the actor lacks a mandate for this party, the run fails with mandate-not-held.",
                if base == "/workflow/bindings" {
                    "In procedure.bpmn, route a declared-refusal boundary error to the step that handles a missing mandate."
                } else {
                    "Add onDeclaredRefusal naming the step that handles a missing mandate."
                },
            )
        } else if call.operation.is_mutating() && unchecked.contains(name.as_str()) {
            document.diagnostic_at_value(
                Severity::Warning,
                "coordinator.acting-for.effect-before-check",
                &format!("{base}/{name}/operation"),
                "This step can change product state before BReg checks the mandate.",
                "Place a BReg read with as: party before this step on every route to it.",
            )
        } else {
            continue;
        };
        document.push_warning(warning);
    }
}

fn reachable_steps(flow: &Workflow) -> BTreeSet<&str> {
    let mut reachable = reachable_from(flow, &flow.start);
    if let Some(deadline) = &flow.service_deadline {
        reachable.extend(reachable_from(flow, &deadline.next));
    }
    reachable
}

fn reachable_from<'a>(flow: &'a Workflow, start: &'a str) -> BTreeSet<&'a str> {
    reachable_until(flow, start, None)
}

/// The steps a route from `start` can reach without going on after `last`.
fn reachable_until<'a>(
    flow: &'a Workflow,
    start: &'a str,
    last: Option<&str>,
) -> BTreeSet<&'a str> {
    let mut reachable = BTreeSet::from([start]);
    let mut frontier = vec![start];
    while let Some(name) = frontier.pop() {
        if Some(name) == last {
            continue;
        }
        for (_, next) in flow.edges(name) {
            if reachable.insert(next) {
                frontier.push(next);
            }
        }
    }
    reachable
}

/// The output a transition carries, with the step whose name it is stored under.
fn edge_output<'a>(
    flow: &'a Workflow,
    source: &'a str,
    member: &str,
) -> Option<(&'a str, OutputRoute)> {
    match (&flow.steps[source], member) {
        (Step::Call { .. }, "next") => Some((source, OutputRoute::CallSuccess)),
        (Step::Call { .. }, "onDeclaredRefusal") => Some((source, OutputRoute::DeclaredRefusal)),
        (Step::Call { result_of, .. }, "resultOf") => result_of
            .as_deref()
            .map(|wait| (wait, OutputRoute::Completion)),
        (Step::WaitFor { .. }, "next") => Some((flow.answer_step(source), OutputRoute::Completion)),
        _ => None,
    }
}

fn propagated_outputs<'a>(
    flow: &'a Workflow,
    incoming: &Incoming<'a>,
    reachable: &BTreeSet<&'a str>,
) -> BTreeMap<&'a str, AvailableOutputs> {
    let predecessors = |name: &str| {
        incoming[name]
            .iter()
            .copied()
            .filter(|(source, _)| {
                reachable.contains(source)
                    && flow.correction_routes.get(*source).map(String::as_str) != Some(name)
            })
            .collect::<Vec<_>>()
    };
    let mut pending = reachable
        .iter()
        .map(|name| (*name, predecessors(name).len()))
        .collect::<BTreeMap<_, _>>();
    let mut ready = pending
        .iter()
        .filter_map(|(&step, &count)| (count == 0).then_some(step))
        .collect::<Vec<_>>();
    let mut available: BTreeMap<&str, AvailableOutputs> = BTreeMap::new();
    while let Some(name) = ready.pop() {
        let outputs = predecessors(name)
            .into_iter()
            .map(|(source, member)| {
                let mut carried = available[source].clone();
                if let Some((producer, route)) = edge_output(flow, source, member) {
                    carried.insert(producer.to_owned(), route);
                }
                carried
            })
            .reduce(|mut common, incoming| {
                // A producer stays available only when every incoming route
                // carries the same output shape. Authors consume or normalize
                // success and declared-refusal values before their paths join.
                common.retain(|producer, route| incoming.get(producer) == Some(route));
                common
            })
            .unwrap_or_default();
        available.insert(name, outputs);
        for next in flow.forward_targets(name) {
            if let Some(count) = pending.get_mut(next) {
                *count -= 1;
                if *count == 0 {
                    ready.push(next);
                }
            }
        }
    }
    available
}

/// The output shape each producer has on every route to each consumer. The
/// workflow has already passed structural graph checks when the mapping checker
/// calls this helper.
pub(crate) fn output_routes(flow: &Workflow) -> BTreeMap<String, AvailableOutputs> {
    let mut incoming: Incoming = flow
        .steps
        .keys()
        .map(|name| (name.as_str(), vec![]))
        .collect();
    for name in flow.steps.keys() {
        for (member, target) in flow.edges(name) {
            if let Some(sources) = incoming.get_mut(target) {
                sources.push((name, member));
            }
        }
    }
    let reachable = reachable_steps(flow);
    propagated_outputs(flow, &incoming, &reachable)
        .into_iter()
        .map(|(name, outputs)| (name.to_owned(), outputs))
        .collect()
}

/// Why a step may not deliver the result of an earlier wait. The wait's result
/// has one source for each request: no step that could deliver it follows an
/// answer or a withdrawal, whichever step received that, before the request is
/// asked again. Only a correction asks again.
fn result_of_findings(flow: &Workflow, incoming: &Incoming<'_>) -> Vec<CoordinatorError> {
    let mut findings = Vec::new();
    for (name, step) in &flow.steps {
        let Some(wait) = step.result_of() else {
            continue;
        };
        let mut refuse = |message: &str, action: &str| {
            findings.push(authored(
                "definition.result-of",
                &format!("steps.{name}.resultOf"),
                message,
                action,
            ));
        };
        if matches!(step, Step::Call { call, .. } if call.operation != Operation::CancelReviewRequest)
        {
            refuse(
                "Only a withdrawal of a review request, or a later wait for it, can deliver the result of an earlier wait.",
                "Remove resultOf, or use it on a casework.cancel-review-request/v1 call.",
            );
            continue;
        }
        let Some(Step::WaitFor {
            wait_for,
            next,
            result_of: None,
            ..
        }) = flow.steps.get(wait).filter(|_| wait != name)
        else {
            refuse(
                &format!(
                    "resultOf names {wait}, which is not an earlier wait with a result of its own."
                ),
                "Name the first wait for the review result of this request.",
            );
            continue;
        };
        if !flow
            .completion(wait_for)
            .is_some_and(|completion| matches!(completion.kind, CompletionKind::CaseworkResult {}))
        {
            refuse(
                &format!("Wait {wait} does not wait for a Casework review result."),
                "Name a wait for the result of a casework.submit-review-request/v1 call.",
            );
            continue;
        }
        let same = match step {
            Step::WaitFor {
                wait_for: again, ..
            } => again == wait_for,
            _ => flow.withdraws(name) == Some(wait_for.step.as_str()),
        };
        if !same {
            refuse(
                &format!("Step {name} is about another review request than wait {wait}."),
                &format!("Use the request that step {} submitted.", wait_for.step),
            );
            continue;
        }
        let correction = flow.correction_routes.iter().find_map(|(gateway, read)| {
            let steps = flow.correction_steps(gateway, read);
            (steps.contains(name.as_str()) || steps.contains(wait)).then_some((gateway, steps))
        });
        if let Some((gateway, steps)) = correction {
            let Step::Call {
                next: withdrawn, ..
            } = step
            else {
                refuse(
                    &format!("The correction at {gateway} asks for the review of wait {wait} again, so a second wait cannot deliver its result."),
                    &format!("Withdraw the request at the time limit of {wait}, with resultOf on the withdrawal, or remove resultOf."),
                );
                continue;
            };
            // The request it withdraws is then always the one of this visit.
            if incoming[name.as_str()].as_slice() != [(wait, "onTimeout")] {
                refuse(
                    &format!("The correction at {gateway} repeats withdrawal {name}, and a route reaches it without the time limit of wait {wait}."),
                    &format!("Reach {name} only from the time limit of {wait}."),
                );
                continue;
            }
            // Without a decision on this version, the previous one still
            // stands under the wait. No step of the correction may follow it.
            if next == gateway && steps.contains(withdrawn.as_str()) {
                refuse(
                    &format!("After withdrawal {name} there is no decision on this version, and next leads back into the correction at {gateway}."),
                    &format!("Send next of {name} to a step outside the correction."),
                );
                continue;
            }
        }
        if flow.steps.values().any(|other| {
            matches!(other, Step::WaitFor { on_cancel: Some(target), .. }
                if reachable_from(flow, target).contains(name.as_str()))
        }) {
            refuse(
                &format!("An operator's cancel can reach step {name}, and an earlier answer would then continue the case."),
                "Give onCancel its own withdrawal without resultOf.",
            );
            continue;
        }
        // After any wait for this request has its answer, or any withdrawal of
        // it its reply, the request is settled.
        let settled = flow
            .steps
            .iter()
            .filter_map(|(at, step)| match step {
                Step::WaitFor {
                    wait_for: again,
                    next,
                    ..
                } if again.step == wait_for.step => Some(next),
                Step::Call { next, .. } if flow.withdraws(at) == Some(wait_for.step.as_str()) => {
                    Some(next)
                }
                _ => None,
            })
            .chain([next])
            .flat_map(|next| reachable_until(flow, next, Some(&wait_for.step)))
            .collect::<BTreeSet<_>>();
        // The wait and every step that delivers its result.
        if let Some((door, _)) = flow
            .steps
            .iter()
            .filter(|(door, step)| *door == wait || step.result_of() == Some(wait))
            .find(|(door, _)| settled.contains(door.as_str()))
        {
            refuse(
                &format!("Step {door} can run after the request of wait {wait} was answered or withdrawn."),
                &format!("Reach {door} only from routes on which {wait} has no answer and the request is still open."),
            );
        }
    }
    findings
}

fn graph_findings<'a>(
    flow: &'a Workflow,
    incoming: &Incoming<'a>,
    functions: Option<&Transforms>,
) -> Vec<CoordinatorError> {
    let mut findings = Vec::new();
    for (step, read) in &flow.unchanged_records {
        if flow.guarded_target(step, read).is_none() {
            return vec![authored(
                "procedure.binding",
                &format!("/workflow/bindings/{step}/ifUnchanged"),
                "This Action needs one conditional target from the named BReg read and one required result.",
                "Choose an Action that returns one record. Use the same service connection for both calls and supply the target from the read's /data/recordId.",
            )];
        }
    }
    let mut windows = BTreeSet::new();
    for (read, window) in &flow.correction_windows {
        if !flow.correction_routes.values().any(|target| target == read)
            || !valid_field_name(&window.status_field)
            || !valid_field_name(&window.submitted_at_field)
            || window.status_field == window.submitted_at_field
            || !window.statuses.distinct()
            || !windows.insert(&window.step)
        {
            return vec![fail("definition.correction")];
        }
    }
    let misplaced = result_of_findings(flow, incoming);
    if !misplaced.is_empty() {
        return misplaced;
    }
    for (gateway, read) in &flow.correction_routes {
        if let Some(finding) = flow.correction_finding(gateway, read, incoming, functions) {
            return vec![finding];
        }
    }
    if let Some(deadline) = &flow.service_deadline {
        let ordinary = reachable_from(flow, &flow.start);
        let late = reachable_from(flow, &deadline.next);
        if !ordinary.is_disjoint(&late) {
            findings.push(authored(
                "definition.deadline",
                "onDeadline",
                "The service deadline path overlaps the ordinary workflow path.",
                "Give the deadline path its own steps. It can run before any ordinary step output is available.",
            ));
        }
    }
    let reachable = reachable_steps(flow);
    for name in flow.steps.keys() {
        if !reachable.contains(name.as_str()) {
            findings.push(authored(
                "definition.unreachable",
                &format!("steps.{name}"),
                &format!(
                    "step {name} is not reachable from start step {}",
                    flow.start
                ),
                &format!("Point a transition at {name}, or remove the step if no route needs it."),
            ));
        }
    }
    let available = propagated_outputs(flow, incoming, &reachable);
    for [read, _, wait, gateway] in flow.corrections() {
        let window = flow.correction_windows.get(read);
        if let Some((window, notice)) = window.and_then(|w| Some((w, w.notice.as_ref()?))) {
            if let Some(outputs) = available.get(gateway) {
                findings.extend(notice_finding(flow, window, notice, read, wait, outputs));
            }
        }
    }
    for (name, outputs) in &available {
        if let Some(reminder) = flow.reminders.get(*name) {
            if let Err(error) = validate_mapping(flow, name, &reminder.input, outputs) {
                findings.push(error);
            } else if flow.operations.contains_key(&reminder.call.alias) {
                let call = Step::Call {
                    call: reminder.call.clone(),
                    input: reminder.input.clone(),
                    next: String::new(),
                    on_failure: None,
                    on_declared_refusal: None,
                    result_of: None,
                };
                if let Err(error) = crate::mapping_check::check_step(flow, name, &call, outputs) {
                    findings.push(error);
                }
            }
        }
        if let Some(mapping) = flow.steps[*name].mapping() {
            if let Err(error) = validate_mapping(flow, name, mapping, outputs) {
                findings.push(error);
            }
        }
        if let Step::WaitFor {
            wait_for,
            on_cancel,
            ..
        } = &flow.steps[*name]
        {
            if correlates(flow, wait_for) {
                if outputs.get(&wait_for.step) != Some(&OutputRoute::CallSuccess) {
                    findings.push(authored(
                        "definition.wait",
                        &format!("steps.{name}.completion.step"),
                        &format!(
                            "the review request of step {} is not submitted on every route to this step",
                            wait_for.step
                        ),
                        "Move the submitting call before the branch, so every route to the wait submits the request it waits for.",
                    ));
                }
                let direct = flow.start != *name
                    && flow
                        .service_deadline
                        .as_ref()
                        .is_none_or(|deadline| deadline.next != *name)
                    && matches!(
                        incoming.get(*name).map(Vec::as_slice),
                        Some([(source, "next")]) if *source == wait_for.step.as_str()
                    );
                if on_cancel.is_some() && !direct {
                    findings.push(authored(
                        "definition.wait",
                        &format!("steps.{name}.onCancel"),
                        &format!(
                            "wait {name} declares onCancel, so its only incoming transition must be next of step {}",
                            wait_for.step
                        ),
                        "Place the wait directly after the call it observes, or remove onCancel.",
                    ));
                }
            }
        }
    }
    if available.len() != reachable.len() {
        findings.push(cycle(flow));
    }
    findings
}

/// The first cycle a depth-first walk from start meets, named step by step
/// and placed at the transition that closes it.
fn cycle(flow: &Workflow) -> CoordinatorError {
    let mut route = vec![flow.start.as_str()];
    let mut finished = BTreeSet::new();
    let mut branches = vec![flow.forward_edges(&flow.start)];
    while let Some(edges) = branches.last_mut() {
        let Some((member, next)) = edges.next() else {
            if let Some(done) = route.pop() {
                finished.insert(done);
            }
            branches.pop();
            continue;
        };
        if let Some(index) = route.iter().position(|name| *name == next) {
            let closing = route[route.len() - 1];
            let mut members = route[index..].to_vec();
            members.push(next);
            return authored(
                "definition.cycle",
                &format!("steps.{closing}.{member}"),
                &format!("the steps form a cycle: {}", members.join(" -> ")),
                "Point one transition in the cycle at a step outside it: a workflow is a finite graph that runs each step at most once.",
            );
        }
        if !finished.contains(next) {
            route.push(next);
            branches.push(flow.forward_edges(next));
        }
    }
    fail("definition.cycle").at("workflow.yaml", "steps")
}

/// The first mistake in the message about a correction. It reads what the
/// gateway that asks for the correction can read, including the decision.
fn notice_finding(
    flow: &Workflow,
    window: &CorrectionWindow,
    notice: &CorrectionNotice,
    read: &str,
    wait: &str,
    outputs: &AvailableOutputs,
) -> Option<CoordinatorError> {
    let base = format!("/workflow/bindings/{}/notice", window.step);
    let refusal = |member: &str, message: &str, action: &str| {
        let field = format!("{base}/{member}");
        Some(authored(
            "definition.correction-notice",
            &field,
            message,
            action,
        ))
    };
    match (&notice.without_reason, notice.reason_required) {
        (Some(_), true) => {
            return refusal(
                "reasonRequired",
                "A decision that always gives a public reason needs no text for a missing one.",
                "Keep withoutReason, or keep reasonRequired if the review policy requires a public reason.",
            )
        }
        (Some(text), false) if registry_review_protocol::check_public_reason(text).is_err() => {
            return refusal(
                "withoutReason",
                "The text for a missing reason is not a valid public reason.",
                "Write one line of text of at most 2000 bytes.",
            )
        }
        (None, false) if notice.reads_reason(wait) => {
            return refusal(
                "input",
                "The message can read a public reason that the decision may not give.",
                "Set withoutReason to the text for a decision without a reason. Set reasonRequired: true instead if the review policy requires one, or read only the members that the message needs.",
            )
        }
        (Some(_), false) if !notice.reads_reason(wait) => {
            return refusal(
                "withoutReason",
                "The message does not read the public reason, so this text is never used.",
                "Read /publicReason of the decision in input, or remove withoutReason.",
            )
        }
        _ => {}
    }
    if !flow.operations.contains_key(&notice.call.alias) {
        return None;
    }
    // Checked like the call of a step. The read of the wait stands in for it,
    // so a finding names the member of the notice instead.
    let call = Step::Call {
        call: notice.call.clone(),
        input: notice.input.clone(),
        next: String::new(),
        on_failure: None,
        on_declared_refusal: None,
        result_of: None,
    };
    let error = validate_mapping(flow, read, &notice.input, outputs)
        .and_then(|()| crate::mapping_check::check_step(flow, read, &call, outputs))
        .err()?;
    let stand_in = format!("steps.{read}.{}", call.role());
    let member = error
        .field
        .as_deref()
        .and_then(|field| field.strip_prefix(stand_in.as_str()))
        .unwrap_or_default()
        .replace('.', "/");
    Some(error.at(
        "workflow.yaml",
        format!("{}{member}", notice_input(&window.step)),
    ))
}

/// Check one mapping's form for its step, its bounds, and that each step
/// reference names a call or wait whose output every route to this step
/// carries.
pub(crate) fn validate_mapping(
    flow: &Workflow,
    name: &str,
    mapping: &Mapping,
    available: &AvailableOutputs,
) -> Result<()> {
    let step = &flow.steps[name];
    let base = format!("steps.{name}.{}", step.role());
    match (step, mapping) {
        (Step::WaitUntil { .. } | Step::Choose { .. }, Mapping::Fields { .. }) => {
            return Err(authored(
                "mapping.reference",
                &base,
                "waitUntil and choose take a Transform or a single reference, not fields",
                "Select the instant or label with one reference, or compute it in a Transform.",
            ))
        }
        (_, Mapping::Function { function, .. }) if !valid_name(function) => {
            return Err(fail("mapping.transform").at("workflow.yaml", format!("steps.{name}")))
        }
        (_, Mapping::Fields { fields }) => fields_bounds(fields, &base, 1, &mut 0)?,
        (_, Mapping::Compare { compare }) => compare.check(step, name)?,
        _ => {}
    }
    for (member, reference) in mapping.references() {
        let field = format!("{base}{member}");
        let (step, path) = match reference {
            Reference::Input { path } => (None, path),
            Reference::Step { step, path } => (Some(step), path),
            Reference::Literal { value } => {
                check_value(value).map_err(|_| {
                    authored(
                        "mapping.literal",
                        &format!("{field}.value"),
                        "the literal exceeds the structured value bounds",
                        "Shorten the literal or build the value in a Transform; literals hold at most 32 levels, 4096 nodes, 16384-byte strings, 131072 canonical bytes, and integers within 2^53 - 1.",
                    )
                })?;
                continue;
            }
        };
        if path.as_deref().is_some_and(|path| !valid_pointer(path)) {
            return Err(authored(
                "mapping.reference",
                &format!("{field}.path"),
                "expected a JSON Pointer of at most 256 characters, such as /member/0",
                "Start the path with /, write ~0 for ~ and ~1 for / inside a member name, or omit path to use the whole value.",
            ));
        }
        if let Some(prior) = step {
            if !available.contains_key(prior.as_str())
                || !matches!(
                    flow.steps.get(prior),
                    Some(Step::Call { .. } | Step::WaitFor { .. })
                )
            {
                return Err(authored("mapping.dominance", &field, "the referenced step output is not available on every incoming path", "Move the call or wait before the branch, read a wait's output only after it continues with next, or pass a value available on every route to this step."));
            }
        }
    }
    Ok(())
}

fn parse_duration(text: &str) -> Result<Duration> {
    let end = text
        .len()
        .checked_sub(1)
        .ok_or_else(|| fail("definition.deadline"))?;
    let digits = text.get(..end).ok_or_else(|| fail("definition.deadline"))?;
    let unit = text.get(end..).ok_or_else(|| fail("definition.deadline"))?;
    let amount = digits
        .parse::<i64>()
        .map_err(|_| fail("definition.deadline"))?;
    let multiplier = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(fail("definition.deadline")),
    };
    let seconds = amount
        .checked_mul(multiplier)
        .filter(|s| *s > 0 && *s <= 31_536_000)
        .ok_or_else(|| fail("definition.deadline"))?;
    Ok(Duration::seconds(seconds))
}

pub(crate) fn parse_timestamp(value: &Value) -> Result<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value.as_str().ok_or_else(|| fail("mapping.timestamp"))?)
        .map(|value| value.with_timezone(&Utc))
        .map_err(|_| fail("mapping.timestamp"))
}

struct NoRemoteSchemas;
impl SchemaResolver for NoRemoteSchemas {
    fn resolve(
        &self,
        _: &Value,
        _: &url::Url,
        _: &str,
    ) -> std::result::Result<Arc<Value>, SchemaResolverError> {
        Err(std::io::Error::other("external schema resolution is disabled").into())
    }
}

pub(crate) fn compile_schema(schema: &Value) -> Result<JSONSchema> {
    fn local(value: &Value, depth: usize) -> bool {
        if depth > 32 {
            return false;
        }
        let Some(fields) = value.as_object() else {
            return value.is_boolean();
        };
        if fields.contains_key("$id")
            || ["$ref", "$dynamicRef", "$recursiveRef"]
                .iter()
                .any(|keyword| {
                    fields.get(*keyword).is_some_and(|reference| {
                        !reference.as_str().is_some_and(|text| text.starts_with('#'))
                    })
                })
        {
            return false;
        }
        // Walk schema positions only. A const/enum/default may contain ordinary
        // JSON members named $id or $ref without declaring schema resources. In a
        // schema with a $ref none of them holds an $id with a text.
        for keyword in [
            "properties",
            "patternProperties",
            "$defs",
            "definitions",
            "dependentSchemas",
        ] {
            if let Some(Value::Object(members)) = fields.get(keyword) {
                if !members.values().all(|schema| local(schema, depth + 1)) {
                    return false;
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
            if fields
                .get(keyword)
                .is_some_and(|schema| !local(schema, depth + 1))
            {
                return false;
            }
        }
        for keyword in ["oneOf", "anyOf", "allOf", "prefixItems"] {
            if let Some(Value::Array(schemas)) = fields.get(keyword) {
                if !schemas.iter().all(|schema| local(schema, depth + 1)) {
                    return false;
                }
            }
        }
        true
    }
    check_value(schema)?;
    if !(schema.is_object() || schema.is_boolean()) || !local(schema, 0) {
        return Err(fail("definition.schema"));
    }
    // This is the schema that the validator reads, with each part where it stands.
    if let Some(place) = registry_platform_yaml::circular_reference(schema) {
        let place = named_place(&place);
        return Err(CoordinatorError::new(
            "coordinator.definition.circular-reference",
            format!("the $ref at {place} leads back to itself, or to no place in this schema"),
        )
        .suggest("Remove this $ref, or write out the levels that you need. Write a $ref as # and a path to a place in the same schema, such as #/$defs/node. Use no $id with a text anywhere in this schema, also not in an example, and no unevaluatedProperties in a schema with a tree."));
    }
    // Numeric width annotations from owner-generated contracts become explicit
    // validation bounds without changing the governed schema or its digest.
    let mut validation = schema.clone();
    crate::contracts::bound_numbers(&mut validation);
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .should_validate_formats(true)
        .should_ignore_unknown_formats(false)
        // jsonschema 0.18 only registers UUID natively for draft 2019-09.
        // Keep the authored 2020-12 boundary explicit and versioned.
        .with_format("uuid", |value| uuid::Uuid::parse_str(value).is_ok())
        .with_resolver(NoRemoteSchemas)
        .compile(&validation)
        .map_err(|_| fail("definition.schema"))
}

fn read_text(path: &Path, maximum: usize) -> Result<String> {
    let bytes = read_bytes(path, maximum)?;
    if bytes.len() > maximum {
        return Err(fail("definition.file").at(path, ""));
    }
    String::from_utf8(bytes).map_err(|_| fail("definition.read").at(path, ""))
}

pub(crate) fn read_bytes(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    let metadata =
        std::fs::symlink_metadata(path).map_err(|_| fail("definition.read").at(path, ""))?;
    if !metadata.is_file() || metadata.file_type().is_symlink() {
        return Err(fail("definition.file").at(path, ""));
    }
    let file = std::fs::File::open(path).map_err(|_| fail("definition.read").at(path, ""))?;
    let mut bytes = Vec::new();
    // Keep one lookahead byte so the owning decoder can diagnose its bound.
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| fail("definition.read").at(path, ""))?;
    Ok(bytes)
}

fn fail(code: &'static str) -> CoordinatorError {
    if code == "definition.snapshot-limit" {
        return CoordinatorError::new(code, "the workflow snapshot exceeds the 393216-byte limit")
            .suggest("Reduce workflow/schema annotations or functions.rhai source until the canonical snapshot is at most 393216 bytes, then rerun check and package. Admitted runs keep their original snapshot.");
    }
    CoordinatorError::new(code, match code {
        "definition.cycle" => "the graph contains a cycle",
        "definition.unreachable" => "a step is not reachable from start",
        "definition.deadline" => "deadline must be a positive s, m, h or d duration no longer than 365 days",
        "mapping.branch" => "the Transform did not return a declared branch label",
        "mapping.timestamp" => "waitUntil did not return an RFC 3339 instant",
        "mapping.missing-output" => "a declared prior call output is absent",
        "mapping.path" => "the reference path names no member of the value it reads",
        "mapping.call-shape" => "the call input Transform did not return an object",
        "definition.input" => "the start input does not satisfy its authored schema",
        "definition.outcome" => "the final output does not satisfy the declared outcome schema",
        "definition.schema" => "the schema is invalid or uses an unsupported format or external reference",
        _ => "the workflow definition or mapping was refused",
    }).suggest("Inspect the authored field and Transform, correct the definition, then rerun check. Admitted runs keep their original snapshot.")
}

/// A run cancels only work it opened, so a cancel's input is a fields
/// mapping whose target member reads a call step of this run that opened it:
///
/// - a Proposal cancel's `proposalId` is the `/proposalId` a
///   `breg.start-proposal/v1` or `breg.submit-proposal/v1` step returned;
/// - a review cancel's `request` is the whole accepted request, with no path,
///   a `casework.submit-review-request/v1` step returned.
///
/// Any other source, such as the run input, a literal, a Transform, a nested
/// object or another step, is refused with the code, message and suggestion
/// returned here. Ordinary step reference checks then hold that the step ran
/// on every route here.
fn cancel_not_run_owned(
    flow: &Workflow,
    step: &Step,
) -> Option<(&'static str, &'static str, &'static str)> {
    let Step::Call { call, input, .. } = step else {
        return None;
    };
    let (member, path, opened, refusal): (_, _, &[Operation], _) = match call.operation {
        Operation::CancelProposal => (
            "proposalId",
            Some("/proposalId"),
            &[Operation::StartProposal, Operation::SubmitProposal],
            (
                "definition.proposal-not-run-owned",
                "Cancel only a request this run started or submitted: map proposalId from that step's output.",
                "Map proposalId from the output of the breg.start-proposal/v1 or breg.submit-proposal/v1 step that opened the request.",
            ),
        ),
        Operation::CancelReviewRequest => (
            "request",
            None,
            &[Operation::SubmitReviewRequest],
            (
                "definition.review-request-not-run-owned",
                "Cancel only a review request this run submitted: map request from that step's output.",
                "Map request from the whole output of the casework.submit-review-request/v1 step that submitted it, with no path.",
            ),
        ),
        _ => return None,
    };
    let owned = matches!(input, Mapping::Fields { fields } if matches!(
        fields.get(member),
        Some(Member::Reference(Reference::Step { step, path: read }))
            if read.as_deref() == path
                && matches!(
                    flow.steps.get(step),
                    Some(Step::Call { call, .. }) if opened.contains(&call.operation)
                )
    ));
    (!owned).then_some(refusal)
}

pub(crate) fn authored(
    code: &'static str,
    field: &str,
    message: &str,
    action: &str,
) -> CoordinatorError {
    CoordinatorError::new(code, message)
        .at("workflow.yaml", field)
        .suggest(action)
}

#[cfg(test)]
mod draft_projection;
mod time_limit;
pub(crate) use time_limit::{is_timezone, TimeLimit};
pub use time_limit::{
    CalendarAmount, RunAnchor, RunAnchorType, RunLimit, WaitAnchor, WaitAnchorType, WaitLimit,
};

#[cfg(test)]
mod correction_tests {
    use super::*;

    #[test]
    fn a_reviewed_action_needs_one_guaranteed_result_before_dispatch() {
        let source = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/permit-decision"),
        )
        .unwrap();
        assert!(workflow_findings(&source.workflow, None).is_empty());
        for change in ["optional", "extra", "open", "missing-results"] {
            let mut flow = source.workflow.clone();
            let output = &mut flow
                .operations
                .get_mut("approve-application")
                .unwrap()
                .output;
            let results = &mut output["properties"]["results"];
            match change {
                "optional" => results["required"] = serde_json::json!([]),
                "extra" => {
                    results["properties"]["another"] =
                        results["properties"]["decided-application"].clone()
                }
                "open" => results["additionalProperties"] = Value::Bool(true),
                "missing-results" => {
                    output["required"] = serde_json::json!(["action", "applicationId"])
                }
                _ => unreachable!(),
            }
            assert!(
                workflow_findings(&flow, None)
                    .iter()
                    .any(|finding| finding.code == "procedure.binding"),
                "accepted {change} result contract for a reviewed write"
            );
        }
    }

    #[test]
    fn register_changes_never_settle_by_reference_alone() {
        let source = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/permit-decision"),
        )
        .unwrap();
        let mut selected: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
        selected["workflow"]["followUp"]["review-timed-out"]["resolution"] =
            serde_json::json!("recorded-reference");
        assert!(
            matches!(Definition::from_snapshot(&selected.to_string()), Err(error) if error.code=="definition.follow-up-evidence")
        );
        // An ending that itself chose a person is an open statement, not a promise.
        selected["workflow"]["followUp"]["review-timed-out"]["closedByPerson"] =
            serde_json::json!(true);
        assert!(Definition::from_snapshot(&selected.to_string()).is_ok());
        let mut mixed = selected.clone();
        mixed["workflow"]["followUp"]["review-timed-out"]["resolution"] =
            serde_json::json!("source-confirmation-required");
        let mut deadline = selected.clone();
        deadline["workflow"]["deadlineFollowUp"]["resolution"] =
            serde_json::json!("recorded-reference");
        deadline["workflow"]["deadlineFollowUp"]["closedByPerson"] = serde_json::json!(true);
        for wrong in [mixed, deadline] {
            assert!(
                matches!(Definition::from_snapshot(&wrong.to_string()), Err(error) if error.code=="definition.follow-up-evidence")
            );
        }
        // A person may close the duty of a stopped case in any procedure.
        let mut stopped: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
        stopped["workflow"]["deadlineFollowUp"]["resolution"] =
            serde_json::json!("recorded-reference");
        assert!(Definition::from_snapshot(&stopped.to_string()).is_ok());
    }

    #[test]
    fn only_a_bounded_message_can_remind_a_pinned_review() {
        let source = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/revise-application"),
        )
        .unwrap();
        let mut selected: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
        selected["workflow"]["completionCutoffs"] = serde_json::json!(["await-review"]);
        selected["workflow"]["reminders"] = serde_json::json!({"await-review":{
            "afterSeconds":60,
            "call":selected["workflow"]["steps"]["notify"]["call"],
            "input":{"type":"literal","value":{
                "senderProfile":"transactional","to":{"email":"permits@example.invalid"},
                "template":{"id":"pending-review","version":"1"},"locale":"en","data":{}
            }}
        }});
        let valid = Definition::from_snapshot(&selected.to_string()).unwrap();
        assert_ne!(source.digest, valid.digest);
        let mut changed = selected.clone();
        changed["workflow"]["followUp"]["review-timed-out"] =
            serde_json::json!({"office":"permits","work":"Check the original review"});
        let with_work = Definition::from_snapshot(&changed.to_string()).unwrap();
        assert_ne!(valid.digest, with_work.digest);
        assert_eq!(
            with_work.explain().unwrap()["followUp"],
            changed["workflow"]["followUp"]
        );
        for offset in [
            0,
            selected["workflow"]["steps"]["await-review"]["timeoutSeconds"]
                .as_u64()
                .unwrap(),
        ] {
            let mut bad = selected.clone();
            bad["workflow"]["reminders"]["await-review"]["afterSeconds"] =
                serde_json::json!(offset);
            assert!(Definition::from_snapshot(&bad.to_string()).is_err());
        }
        let mut bad = selected.clone();
        bad["workflow"]["reminders"]["await-review"]["input"] =
            selected["workflow"]["steps"]["notify"]["input"].clone();
        assert!(
            Definition::from_snapshot(&bad.to_string()).is_err(),
            "a reminder cannot read the future decision"
        );
        selected["workflow"]["completionCutoffs"] = serde_json::json!([]);
        assert!(Definition::from_snapshot(&selected.to_string()).is_err());
    }

    #[test]
    fn review_identity_capacity_never_evicts_an_earlier_identity() {
        let definition = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/revise-application"),
        )
        .unwrap();
        let flow = &definition.workflow;
        let mut identities = ReviewIdentities::default();
        assert_eq!(definition.explain().unwrap()["maximumReviewsPerStep"], 256);
        for index in 1..=256 {
            assert!(flow.review_capacity("request-review", &identities));
            let id = uuid::Uuid::from_u128(index);
            assert!(flow.record_review_identity(
                "request-review",
                &serde_json::json!({"requestId":id}),
                &mut identities
            ));
            assert!(flow.record_review_identity(
                "await-review",
                &serde_json::json!({"resultId":id}),
                &mut identities
            ));
        }
        assert!(!flow.review_capacity("request-review", &identities));
        assert!(flow.review_capacity("notify", &identities));
        assert!(identities.used["request-review"].contains(&uuid::Uuid::from_u128(1)));
        assert!(!flow.record_review_identity(
            "request-review",
            &serde_json::json!({"requestId":uuid::Uuid::from_u128(257)}),
            &mut identities
        ));
        assert_eq!(identities.used["request-review"].len(), 256);
    }

    /// The output of a repeated withdrawal is dropped on the next visit, so
    /// the request itself must say that it ended.
    #[test]
    fn a_withdrawal_with_result_of_ends_its_request() {
        use serde_json::json;
        let mut flow = repeated_checks();
        let id = uuid::Uuid::from_u128(1);
        for (named, open) in [(Some("await-answer".to_owned()), None), (None, Some(id))] {
            let mut withdraw = flow.steps["ask-site"].clone();
            let Step::Call {
                call,
                input,
                result_of,
                ..
            } = &mut withdraw
            else {
                unreachable!()
            };
            call.operation = Operation::CancelReviewRequest;
            *input = serde_json::from_value(
                json!({"fields":{"request":{"type":"step","step":"ask-site"}}}),
            )
            .unwrap();
            *result_of = named;
            flow.steps.insert("withdraw".into(), withdraw);
            let mut identities = ReviewIdentities::default();
            assert!(flow.record_review_identity(
                "ask-site",
                &json!({"requestId":id}),
                &mut identities
            ));
            assert_eq!(identities.open_request("ask-site"), Some(id));
            assert!(flow.record_review_identity("withdraw", &json!({}), &mut identities));
            assert_eq!(identities.open_request("ask-site"), open);
        }
    }

    #[test]
    fn completion_cutoffs_are_opt_in_pinned_and_casework_only() {
        let source = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/standalone-review"),
        )
        .unwrap();
        let mut selected: Value = serde_json::from_str(&source.snapshot().unwrap()).unwrap();
        assert_eq!(
            selected["workflow"]
                .as_object_mut()
                .unwrap()
                .remove("completionCutoffs"),
            Some(serde_json::json!(["await-result"]))
        );
        let source = Definition::from_snapshot(&selected.to_string()).unwrap();
        assert!(!source.snapshot().unwrap().contains("completionCutoffs"));
        assert!(source.explain().unwrap().get("completionCutoffs").is_none());
        selected["workflow"]["completionCutoffs"] = serde_json::json!(["await-result"]);
        let definition = Definition::from_snapshot(&selected.to_string()).unwrap();
        assert_ne!(definition.digest, source.digest);
        assert_eq!(
            definition.explain().unwrap()["completionCutoffs"],
            serde_json::json!(["await-result"])
        );
        selected["workflow"]["completionCutoffs"] = serde_json::json!(["submit"]);
        assert!(Definition::from_snapshot(&selected.to_string()).is_err());
        let external = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/external-job"),
        )
        .unwrap();
        let mut selected: Value = serde_json::from_str(&external.snapshot().unwrap()).unwrap();
        let (name, _) = external
            .workflow
            .steps
            .iter()
            .find(|(_, step)| matches!(step, Step::WaitFor { .. }))
            .unwrap();
        selected["workflow"]["completionCutoffs"] = serde_json::json!([name]);
        assert!(Definition::from_snapshot(&selected.to_string()).is_err());
    }

    #[test]
    fn a_correction_uses_only_the_register_fields_its_binding_names() {
        let window: CorrectionWindow = serde_json::from_value(serde_json::json!({
            "step":"revision", "request":"request", "timeoutSeconds":60, "expired":"overdue",
            "statusField":"state", "submittedAtField":"receivedOn",
            "statuses":{"submitted":"LODGED","draft":"IN PREPARATION"}
        }))
        .unwrap();
        let requested = DateTime::from_timestamp(0, 0).unwrap();
        let cutoff = requested + chrono::Duration::seconds(60);
        let old = serde_json::json!({"version":"1"});
        let mut newer = serde_json::json!({"data":{"revisionId":"2","domainData":{
            "status":"submitted", "submittedAt":requested, "state":"IN PREPARATION"
        }}});
        let observe =
            |record: &Value| window.observe(&old, record, requested, cutoff, requested, cutoff);
        let pending = |record: &Value, finding: Option<&str>| {
            matches!(observe(record), RevisionObservation::Pending)
                && window.finding(&old, record, requested) == finding
        };
        let unrecognized = Some("revision-unrecognized");
        assert!(pending(&newer, None));
        newer["data"]["domainData"]["state"] = serde_json::json!("LODGED");
        assert!(pending(&newer, unrecognized));
        for (at, finding) in [
            (serde_json::json!("last Tuesday"), unrecognized),
            (
                serde_json::json!(requested - chrono::Duration::microseconds(1)),
                Some("revision-before-request"),
            ),
            (
                serde_json::json!(cutoff + chrono::Duration::microseconds(1)),
                None,
            ),
        ] {
            newer["data"]["domainData"]["receivedOn"] = at;
            assert!(pending(&newer, finding));
        }
        for at in [requested, cutoff] {
            newer["data"]["domainData"]["receivedOn"] = serde_json::json!(at);
            assert!(matches!(observe(&newer), RevisionObservation::Submitted));
            assert_eq!(window.finding(&old, &newer, requested), None);
        }
        // A conventional name, another spelling, a code the binding leaves out
        // and a withheld status prove no submission.
        for unproven in ["submitted", "draft", "withdrawn", "lodged", "PULLED"] {
            newer["data"]["domainData"]["state"] = serde_json::json!(unproven);
            assert!(pending(&newer, unrecognized), "{unproven}");
        }
        for withheld in [
            Value::Null,
            serde_json::json!(1),
            serde_json::json!(["LODGED"]),
        ] {
            newer["data"]["domainData"]["state"] = withheld;
            assert!(pending(&newer, unrecognized));
        }
        newer["data"]["domainData"]
            .as_object_mut()
            .unwrap()
            .remove("state");
        assert!(pending(&newer, unrecognized));
        // The reviewed revision itself is only waiting to be replaced.
        newer["data"]["revisionId"] = serde_json::json!("1");
        assert!(pending(&newer, None));
    }

    #[test]
    fn a_read_started_before_the_cutoff_cannot_prove_expiry_when_it_returns() {
        let window = CorrectionWindow {
            step: "revision".into(),
            request: "request".into(),
            status_field: "status".into(),
            submitted_at_field: "submittedAt".into(),
            statuses: RevisionStatuses::default(),
            timeout_seconds: 60,
            expired: "overdue".into(),
            notice: None,
        };
        let old = serde_json::json!({"version":"1"});
        let unchanged = serde_json::json!({"data":{"revisionId":"1"}});
        let requested = DateTime::from_timestamp(0, 0).unwrap();
        let cutoff = requested + chrono::Duration::seconds(60);
        let before = cutoff - chrono::Duration::microseconds(1);
        let after = cutoff + chrono::Duration::microseconds(1);
        assert!(matches!(
            window.observe(&old, &unchanged, requested, cutoff, before, after),
            RevisionObservation::Pending
        ));
        assert!(matches!(
            window.observe(&old, &unchanged, requested, cutoff, cutoff, after),
            RevisionObservation::Expired
        ));
    }

    fn repeated_checks() -> Workflow {
        Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/repeat-checks"),
        )
        .unwrap()
        .workflow
    }

    #[test]
    fn a_correction_repeats_only_reads_report_checks_and_questions() {
        use serde_json::json;
        let source = repeated_checks();
        assert!(workflow_findings(&source, None).is_empty());
        let [route] = source.corrections().collect::<Vec<_>>()[..] else {
            panic!("one correction")
        };
        assert_eq!(
            source.correction_steps(route[3], route[0]),
            BTreeSet::from([
                "read-application",
                "check-site",
                "await-site",
                "report-state",
                "site-finding",
                "ask-site",
                "await-answer",
                "site-answer",
                "request-review",
                "await-review",
                "decide",
            ])
        );
        let refusal = |flow: &Workflow, step: &str| {
            let findings = workflow_findings(flow, None);
            let finding = findings
                .into_iter()
                .find(|finding| finding.code == "definition.correction")
                .unwrap_or_else(|| panic!("a correction may not repeat {step}"));
            assert!(finding.message.contains(step), "{finding:?}");
            assert!(
                finding
                    .suggested_action
                    .as_deref()
                    .is_some_and(|action| action.contains("after the decision")),
                "{finding:?}"
            );
            finding.message
        };
        let repeatable = [
            "breg.read-record",
            "breg.lookup-record",
            "breg.read-in-force",
            "external.get",
            "casework.submit-review-request",
        ];
        for descriptor in crate::operations::descriptors() {
            let operation = Operation::parse(descriptor.id).unwrap();
            if repeatable.contains(&operation.as_str().split('/').next().unwrap()) {
                continue;
            }
            let mut flow = source.clone();
            let Some(Step::Call { call, .. }) = flow.steps.get_mut("check-site") else {
                unreachable!()
            };
            call.operation = operation;
            assert!(refusal(&flow, "check-site").contains(operation.as_str()));
        }
        let mut timer = source.clone();
        timer.steps.insert(
            "pause".into(),
            serde_json::from_value(json!({"type":"wait-until",
                "waitUntil":{"type":"literal","value":"2026-12-02T09:00:00Z"},
                "next":"request-review"}))
            .unwrap(),
        );
        let Some(Step::Choose { cases, .. }) = timer.steps.get_mut("site-answer") else {
            unreachable!()
        };
        cases.insert("answered".into(), "pause".into());
        refusal(&timer, "pause");

        // A wait may not outlive the request that it answers.
        let mut earlier = source.clone();
        earlier.start = "ask-first".into();
        let mut asked = earlier.steps["ask-office"].clone();
        let Step::Call { next, .. } = &mut asked else {
            unreachable!()
        };
        *next = "read-application".into();
        earlier.steps.insert("ask-first".into(), asked);
        let Some(Step::WaitFor { wait_for, .. }) = earlier.steps.get_mut("await-answer") else {
            unreachable!()
        };
        wait_for.step = "ask-first".into();
        refusal(&earlier, "await-answer");
    }

    #[test]
    fn a_repeated_question_may_not_name_a_fixed_subject_version() {
        use serde_json::json;
        let source = repeated_checks();
        let version = |version: Value| {
            json!({"fields":{
                "policy":{"type":"literal","value":{"id":"site-question"}},
                "subject":{"type":"fields","fields":{
                    "source":{"type":"literal","value":"permits"},
                    "type":{"type":"literal","value":"permit-application"},
                    "id":{"type":"step","step":"read-application","path":"/data/recordId"},
                    "version":version}}}})
        };
        let from = |step: &str, path: &str| json!({"type":"step","step":step,"path":path});
        for (input, fixed) in [
            (version(json!({"type":"literal","value":"4"})), true),
            (
                version(json!({"type":"input","path":"/applicationId"})),
                true,
            ),
            (
                json!({"function":"site-question","inputs":{"record":{"type":"input","path":""}}}),
                true,
            ),
            (version(from("read-application", "/data/revisionId")), false),
            // Another repeated check may repeat the corrected revision.
            (version(from("await-site", "/result/revision")), false),
        ] {
            let mut flow = source.clone();
            let Some(Step::Call { input: mapping, .. }) = flow.steps.get_mut("ask-site") else {
                unreachable!()
            };
            *mapping = serde_json::from_value(input.clone()).unwrap();
            let finding = workflow_findings(&flow, None).into_iter().find(|finding| {
                finding.code == "definition.correction" && finding.message.contains("ask-site")
            });
            assert_eq!(finding.is_some(), fixed, "{input}: {finding:?}");
            if let Some(finding) = finding {
                let repair = finding.suggested_action.unwrap();
                assert!(repair.contains("read-application"), "{repair}");
                assert!(repair.contains("after the decision"), "{repair}");
            }
        }
    }

    #[test]
    fn repeated_steps_are_entered_only_through_the_fresh_read() {
        use serde_json::json;
        let source = repeated_checks();
        let refused = |flow: &Workflow| {
            workflow_findings(flow, None).iter().any(|finding| {
                finding.code == "definition.correction"
                    && finding.message.contains("without the fresh read")
            })
        };
        // A step before the read skips it.
        let mut bypass = source.clone();
        bypass.start = "first".into();
        bypass.steps.insert(
            "first".into(),
            serde_json::from_value(json!({"type":"choose",
                "choose":{"type":"input","path":"/applicationId"},
                "cases":{"read":"read-application","skip":"site-finding"}}))
            .unwrap(),
        );
        assert!(refused(&bypass));
        // The read fails, or a question is withdrawn, into a repeated step.
        let mut failure = source.clone();
        let Some(Step::Call { on_failure, .. }) = failure.steps.get_mut("read-application") else {
            unreachable!()
        };
        *on_failure = Some("check-site".into());
        assert!(refused(&failure));
        let mut withdrawn = source.clone();
        let Some(Step::WaitFor { on_cancel, .. }) = withdrawn.steps.get_mut("await-answer") else {
            unreachable!()
        };
        *on_cancel = Some("request-review".into());
        assert!(refused(&withdrawn));
        // An expired correction may not resume the checks.
        for (target, valid) in [
            ("read-application", false),
            ("request-review", false),
            ("not-approved", false),
            ("unanswered", true),
            ("ask-office", true),
        ] {
            let mut flow = source.clone();
            flow.correction_windows
                .get_mut("read-application")
                .unwrap()
                .expired = target.into();
            // Without its route the office question is unreachable.
            if target != "ask-office" {
                for step in ["ask-office", "await-office", "office-answered"] {
                    flow.steps.remove(step);
                    flow.completion_cutoffs.remove(step);
                }
                flow.outcomes.remove("office-answered");
            }
            let findings = workflow_findings(&flow, None);
            assert_eq!(findings.is_empty(), valid, "{target}: {findings:?}");
        }
    }

    #[test]
    fn a_new_visit_forgets_the_earlier_checks() {
        use serde_json::json;
        let flow = repeated_checks();
        let record = |revision: &str| json!({"data":{"recordId":"r","revisionId":revision}});
        let mut outputs = BTreeMap::from([("read-application".to_owned(), record("1"))]);
        for step in ["check-site", "ask-site", "request-review"] {
            assert_eq!(flow.command_name(step, &outputs), step);
        }
        for step in [
            "check-site",
            "await-site",
            "ask-site",
            "await-answer",
            "request-review",
            "await-review",
        ] {
            outputs.insert(step.into(), json!({}));
        }
        // An expired correction keeps what the officer decided on.
        let mut expired = outputs.clone();
        flow.start_visit("read-application", "ask-office", &mut expired);
        assert_eq!(expired, outputs);
        let routes = output_routes(&flow);
        for step in ["read-application", "await-site", "await-review"] {
            assert!(routes["ask-office"].contains_key(step), "{step}");
        }

        outputs.insert("read-application".into(), record("2"));
        flow.start_visit("read-application", "check-site", &mut outputs);
        assert_eq!(
            outputs.keys().map(String::as_str).collect::<Vec<_>>(),
            ["await-review", "read-application", "request-review"]
        );
        assert_eq!(
            flow.command_name("ask-site", &outputs),
            "ask-site/revision/2"
        );
        assert_eq!(flow.command_name("ask-office", &outputs), "ask-office");
        let routes = output_routes(&flow);
        assert!(!routes["check-site"].contains_key("await-review"));
        assert!(!routes["ask-site"].contains_key("request-review"));
    }

    /// The reviewed notice with its request marked as the owner's question.
    fn asked_by_the_owner() -> Workflow {
        let mut flow = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/reviewed-notice"),
        )
        .unwrap()
        .workflow;
        let Step::Call { call, .. } = &flow.steps["submit-review"] else {
            unreachable!()
        };
        let alias = call.alias.clone();
        flow.operations.get_mut(&alias).unwrap().own_work = true;
        flow
    }

    /// Only the withdrawal of the same request settles it.
    #[test]
    fn the_withdrawal_of_another_request_leaves_this_one_open() {
        let examples =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator/examples");
        for (example, opened, wait, withdrawal, member, end) in [
            (
                "reviewed-notice",
                "submit-review",
                "await-review",
                "withdraw-timeout",
                "request",
                "timeout-withdrawn",
            ),
            (
                "seed-production",
                "start-inspection",
                "inspection-settled",
                "withdraw-inspection-late",
                "proposalId",
                "no-response",
            ),
        ] {
            let mut flow = Definition::load(&examples.join(example)).unwrap().workflow;
            let unanswered = |flow: &Workflow| {
                let step = &flow.steps[wait];
                let Step::WaitFor { wait_for, .. } = step else {
                    unreachable!()
                };
                ends_unanswered(flow, step, wait_for, end)
            };
            assert!(!unanswered(&flow), "{example}");
            let again = flow.steps[opened].clone();
            flow.steps.insert("open-other".into(), again);
            let Some(Step::Call {
                input: Mapping::Fields { fields },
                ..
            }) = flow.steps.get_mut(withdrawal)
            else {
                unreachable!()
            };
            let Some(Member::Reference(Reference::Step { step, .. })) = fields.get_mut(member)
            else {
                unreachable!()
            };
            assert_eq!(step, opened);
            *step = "open-other".into();
            assert!(unanswered(&flow), "{example}");
        }
    }

    #[test]
    fn an_owners_question_never_repeats_another_step() {
        use serde_json::json;
        let mut flow = asked_by_the_owner();
        flow.correction_routes
            .insert("decide".into(), "read-for-review".into());
        flow.steps
            .insert("ask-again".into(), flow.steps["submit-review"].clone());
        let request =
            json!({"policy":{"id":"p"},"subject":{"id":"r","version":"2","source":"s","type":"t"}});
        let outputs = BTreeMap::from([
            (
                "read-for-review".to_owned(),
                json!({"data":{"recordId":"r","revisionId":"2"}}),
            ),
            ("submit-review".to_owned(), request.clone()),
        ]);
        let code = |flow: &Workflow| {
            flow.question_refusal("ask-again", &request, &outputs)
                .map(|refusal| refusal.code)
        };
        // Two steps of one operation each name themselves to Casework.
        assert_ne!(code(&flow), Some("review-already-requested"));
        for operation in flow.operations.values_mut() {
            operation.own_work = false;
        }
        assert_eq!(code(&flow), Some("review-already-requested"));
        // Another connection can lead to another Casework, which never saw
        // the first request.
        let mut elsewhere = flow.clone();
        let Some(Step::Call { call, .. }) = elsewhere.steps.get_mut("ask-again") else {
            unreachable!()
        };
        call.connection = "other-review".into();
        assert_ne!(code(&elsewhere), Some("review-already-requested"));
        // The rule needs no correction.
        flow.correction_routes.clear();
        assert_eq!(code(&flow), Some("review-already-requested"));
    }

    #[test]
    fn only_a_review_request_can_be_the_owners_question() {
        let mut flow = asked_by_the_owner();
        for operation in flow.operations.values_mut() {
            operation.own_work = true;
        }
        let findings = workflow_findings(&flow, None);
        for (alias, operation) in &flow.operations {
            let place = format!("/operations/{alias}/ownWork");
            let refused = findings
                .iter()
                .any(|finding| finding.field.as_deref() == Some(place.as_str()));
            assert_eq!(
                refused,
                operation.uses != Operation::SubmitReviewRequest,
                "{alias}"
            );
        }
    }

    #[test]
    fn correction_requires_the_current_result_and_a_fresh_record_read() {
        let mut flow = Definition::load(
            &Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../products/coordinator/examples/reviewed-notice"),
        )
        .unwrap()
        .workflow;
        flow.steps.remove("verify-review-subject");
        flow.steps.remove("changed-before-review");
        let Step::Call { next, .. } = flow.steps.get_mut("read-for-review").unwrap() else {
            unreachable!()
        };
        *next = "submit-review".into();
        let Step::Choose { cases, .. } = flow.steps.get_mut("decide").unwrap() else {
            unreachable!()
        };
        cases.insert("changes-requested".into(), "read-for-review".into());
        assert!(workflow_findings(&flow, None)
            .iter()
            .any(|error| error.code == "definition.cycle"));
        flow.correction_routes
            .insert("decide".into(), "read-for-review".into());
        let errors = workflow_findings(&flow, None);
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(graph_order(&flow).len(), flow.steps.len());
        let routes = output_routes(&flow);
        assert!(routes["read-for-review"].is_empty());
        assert_eq!(routes["notify"]["await-review"], OutputRoute::Completion);
        use serde_json::json;
        let mut outputs = BTreeMap::from([(
            "read-for-review".to_owned(),
            json!({"data":{"recordId":"r","revisionId":"2"}}),
        )]);
        let request = json!({"subject":{"id":"r","version":"2","source":"s","type":"t"}});
        assert!(flow
            .question_refusal("submit-review", &request, &outputs)
            .is_none());
        outputs.insert("submit-review".into(), request.clone());
        assert!(flow
            .question_refusal("submit-review", &request, &outputs)
            .is_some());
        outputs.get_mut("submit-review").unwrap()["subject"]["version"] = json!("3");
        assert!(flow
            .question_refusal("submit-review", &request, &outputs)
            .is_some());
        outputs.insert(
            "submit-review".into(),
            json!({"subject":{"id":"r","version":"1","source":"s","type":"t"}}),
        );
        assert!(flow
            .question_refusal("submit-review", &request, &outputs)
            .is_none());
        assert!(flow
            .question_refusal(
                "submit-review",
                &json!({"subject":{"id":"r","version":"1"}}),
                &outputs
            )
            .is_some());
        assert!(flow
            .question_refusal(
                "submit-review",
                &json!({"subject":{"id":"other","version":"2"}}),
                &outputs
            )
            .is_some());
        let mut payment = flow.clone();
        let Step::Call { call, .. } = payment.steps.get_mut("read-for-review").unwrap() else {
            unreachable!()
        };
        call.operation = Operation::RequestDisbursement;
        assert!(workflow_findings(&payment, None)
            .iter()
            .any(|error| error.code == "definition.correction"));
        let Step::Choose { cases, .. } = flow.steps.get_mut("decide").unwrap() else {
            unreachable!()
        };
        cases.insert("approved".into(), "read-for-review".into());
        assert!(workflow_findings(&flow, None)
            .iter()
            .any(|error| error.code == "definition.correction"));
    }

    #[test]
    fn guarded_target_receipt_requires_exact_next_revision() {
        let project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples/permit-decision");
        let definition = Definition::load(&project).unwrap();
        let Step::Call { call, .. } = &definition.workflow.steps["approve"] else {
            panic!("expected approve call step");
        };
        let id = serde_json::json!("00000000-0000-4000-8000-000000000001");
        let kind = serde_json::json!("permit-application");
        let act = serde_json::json!("approve-application");
        let record = |id: &Value, kind: &Value, rev: Value| serde_json::json!({"data": {"recordId": id, "revisionId": rev}, "meta": {"recordTypeId": kind}});
        let receipt = |act: &Value, id: &Value, kind: &Value, rev: Value| {
            serde_json::json!({
                "action": act,
                "applicationId": "00000000-0000-4000-8000-000000000002",
                "results": {"decided-application": {"recordType": kind, "recordId": id, "revision": rev}}
            })
        };
        let matches = |r: &Value, v: &Value| definition.workflow.target_receipt_matches(call, r, v);

        // Exact +1 successors match, including i64::MAX - 1 -> i64::MAX.
        for (prior, next) in [
            ("1".to_owned(), 2),
            ("3".to_owned(), 4),
            ((i64::MAX - 1).to_string(), i64::MAX),
        ] {
            assert!(matches(
                &record(&id, &kind, prior.into()),
                &receipt(&act, &id, &kind, next.into()),
            ));
        }

        // Skipped, equal, lower, non-positive, invalid, missing, and overflow revisions fail.
        let r3 = record(&id, &kind, "3".into());
        for bad in [
            serde_json::json!(5),
            serde_json::json!(i64::MAX),
            serde_json::json!(3),
            serde_json::json!(2),
            serde_json::json!(0),
            serde_json::json!(-1),
            serde_json::json!("4"),
            serde_json::json!(4.0),
            serde_json::json!(true),
            serde_json::json!(u64::MAX),
            Value::Null,
        ] {
            assert!(!matches(&r3, &receipt(&act, &id, &kind, bad)));
        }
        let mut no_rev = receipt(&act, &id, &kind, 4.into());
        no_rev["results"]["decided-application"]
            .as_object_mut()
            .unwrap()
            .remove("revision");
        assert!(!matches(&r3, &no_rev));

        let r_max = record(&id, &kind, i64::MAX.to_string().into());
        for cand in [
            serde_json::json!(i64::MAX),
            serde_json::json!(0),
            serde_json::json!(i64::MIN),
            serde_json::json!(u64::MAX),
        ] {
            assert!(!matches(&r_max, &receipt(&act, &id, &kind, cand)));
        }

        for bad_prior in [
            Value::Null,
            serde_json::json!(""),
            serde_json::json!("0"),
            serde_json::json!("-1"),
            serde_json::json!("01"),
            serde_json::json!(" 1"),
            serde_json::json!("9223372036854775808"),
            serde_json::json!(1),
        ] {
            assert!(!matches(
                &record(&id, &kind, bad_prior),
                &receipt(&act, &id, &kind, 2.into()),
            ));
        }

        // Missing/null/empty/mismatched identity, action, or extra result entries fail.
        for (bad_id, bad_kind, bad_act) in [
            (Value::Null, kind.clone(), act.clone()),
            (id.clone(), Value::Null, act.clone()),
            (serde_json::json!(""), kind.clone(), act.clone()),
            (id.clone(), serde_json::json!(""), act.clone()),
            (
                id.clone(),
                kind.clone(),
                serde_json::json!("refuse-application"),
            ),
        ] {
            assert!(!matches(
                &record(&bad_id, &bad_kind, "1".into()),
                &receipt(&bad_act, &bad_id, &bad_kind, 2.into()),
            ));
        }
        let mut two = receipt(&act, &id, &kind, 2.into());
        two["results"]["extra"] = two["results"]["decided-application"].clone();
        assert!(!matches(&record(&id, &kind, "1".into()), &two));

        // Ordinary record reads with non-unit revision jumps remain allowed.
        let read_req = CallRequest {
            connection: "permits".into(),
            operation: Operation::ReadRecord,
            operation_contract: None,
            input: serde_json::json!({"collection": "applications", "recordId": id}),
            idempotency_key: None,
        };
        assert!(definition.workflow.record_read_matches(
            "read-application",
            &read_req,
            &record(&id, &kind, "5".into()),
            &BTreeMap::new(),
        ));
    }
}

#[cfg(test)]
mod acting_for_tests {
    use super::*;
    use serde_json::json;

    fn read_workflow(uses: &str) -> Definition {
        let root = tempfile::tempdir().unwrap();
        let project = json!({
            "apiVersion": crate::authoring::API_VERSION, "kind": crate::authoring::KIND,
            "project": {"id":"party-read","version":"1"},
            "operations": {"read":{"uses":uses,"connection":"records"}},
            "workflow": {
                "actingFor":{"type":"context"},
                "input":true, "deadlineSeconds":300, "start":"routed",
                "steps":{
                    "routed":{"type":"call","operation":"read","as":"party","input":{"type":"input"},
                        "next":"unrouted","onDeclaredRefusal":"refused"},
                    "unrouted":{"type":"call","operation":"read","as":"party","input":{"type":"input"},
                        "next":"service"},
                    "service":{"type":"call","operation":"read","input":{"type":"input"},"next":"done"},
                    "refused":{"type":"finish","outcome":"refused",
                        "output":{"type":"step","step":"routed","path":"/refusalCode"}},
                    "done":{"type":"finish","outcome":"done"}
                },
                "outcomes":{"done":{"type":"null"},"refused":{"type":"string"}}
            }
        });
        std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        Definition::load(root.path()).unwrap()
    }

    fn read_contract<'a>(
        definition: &'a Definition,
        step: &str,
    ) -> &'a crate::contracts::OperationContract {
        let Step::Call { call, .. } = &definition.workflow.steps[step] else {
            panic!("expected a call at {step}")
        };
        definition.operation_contract(call).unwrap()
    }

    const COLLIDING_CODES: &[&str] = &["invalid-reason", "mandate-not-held"];

    fn action_workflow(call_as: CallAs, codes: &[&str]) -> Result<Definition> {
        let root = tempfile::tempdir().unwrap();
        let mut export: Value = serde_json::from_str(include_str!(
            "../../../products/coordinator/examples/governed-action-follow-up/generated/applications.contract.json"
        ))
        .unwrap();
        export["actions"][0]["declaredRefusal"]["properties"]["refusalCode"]["enum"] = json!(codes);
        std::fs::write(root.path().join("applications.json"), export.to_string()).unwrap();
        let mut project = json!({
            "apiVersion": crate::authoring::API_VERSION, "kind": crate::authoring::KIND,
            "project":{"id":"party-action","version":"1"},
            "contracts":{"applications":{"type":"breg","source":"applications.json"}},
            "operations":{"invoke":{"uses":"breg.invoke-action/v1","connection":"applications",
                "action":{"contract":"applications","id":"request-information"}}},
            "workflow":{
                "input":{"operationInput":"invoke"}, "deadlineSeconds":300, "start":"ask",
                "steps":{
                    "ask":{"type":"call","operation":"invoke","as":call_as,"input":{"type":"input"},
                        "next":"done","onDeclaredRefusal":"refused"},
                    "refused":{"type":"finish","outcome":"refused","output":{"type":"step","step":"ask"}},
                    "done":{"type":"finish","outcome":"done"}
                },
                "outcomes":{"done":{"type":"null"},"refused":{"type":"object"}}
            }
        });
        if call_as == CallAs::Party {
            project["workflow"]["actingFor"] = json!({"type":"context"});
        }
        std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
        Definition::load(root.path())
    }

    #[test]
    fn party_invoke_of_an_action_that_declares_mandate_not_held_is_refused_at_check() {
        let Err(error) = action_workflow(CallAs::Party, COLLIDING_CODES) else {
            panic!("a native refusal would be indistinguishable from a missing mandate")
        };
        let [finding] = error.diagnostics.as_ref() else {
            panic!("expected one collision diagnostic: {error}")
        };
        assert_eq!(finding.severity, Severity::Error);
        assert_eq!(finding.code, "coordinator.acting-for.unsupported-operation");
        assert_eq!(finding.path, "/workflow/steps/ask/as");
        assert_eq!(
            finding.message,
            "Action request-information declares the refusal code mandate-not-held. A party call uses that code for a missing mandate, so the two could not be told apart."
        );
        assert_eq!(
            finding.suggested_action,
            "Rename that refusal code in the registry, or call this step as the service."
        );
    }

    #[test]
    fn service_invoke_of_the_same_action_checks_and_routes_its_own_refusal() {
        let definition = action_workflow(CallAs::Service, COLLIDING_CODES).unwrap();
        let scenario = serde_json::from_value(json!({
            "name":"native-refusal", "admittedAt":"2026-10-10T09:00:00Z",
            "input":{"input":{"applicationId":"00000000-0000-4000-8000-000000000001",
                "reason":"Please provide proof of address"}},
            "replies":{"ask":[{"declaredRefusal":"mandate-not-held"}]},
            "expect":{"path":["ask","refused"],"state":"completed","outcome":"refused",
                "output":{"refusalCode":"mandate-not-held"}}
        }))
        .unwrap();
        crate::scenarios::run(&definition, &scenario).unwrap();
    }

    #[test]
    fn party_invoke_of_an_action_with_other_refusal_codes_still_checks() {
        let definition = action_workflow(CallAs::Party, &["invalid-reason"]).unwrap();
        let contract = read_contract(&definition, "ask");
        for code in ["invalid-reason", "mandate-not-held"] {
            assert_eq!(contract.check_refusal(&json!({"refusalCode":code})), Ok(()));
        }
    }

    #[test]
    fn only_party_reads_accept_mandate_not_held_with_or_without_a_route() {
        let definition = read_workflow("breg.read-record/v1");
        let mandate = json!({"refusalCode":"mandate-not-held"});
        assert!(read_contract(&definition, "service")
            .check_refusal(&mandate)
            .is_err());
        for step in ["routed", "unrouted"] {
            let contract = read_contract(&definition, step);
            assert_eq!(contract.check_refusal(&mandate), Ok(()), "{step}");
            assert!(contract
                .check_refusal(&json!({"refusalCode":"unresolved"}))
                .is_err());
            assert!(contract
                .check_refusal(&json!({"refusalCode":"mandate-not-held","detail":"extra"}))
                .is_err());
        }
    }

    #[test]
    fn party_and_service_lookups_keep_their_unresolved_refusal() {
        let definition = read_workflow("breg.lookup-record/v1");
        let service = read_contract(&definition, "service");
        let party = read_contract(&definition, "routed");
        let unresolved = json!({"refusalCode":"unresolved"});
        let mandate = json!({"refusalCode":"mandate-not-held"});
        assert_eq!(service.check_refusal(&unresolved), Ok(()));
        assert_eq!(party.check_refusal(&unresolved), Ok(()));
        assert!(service.check_refusal(&mandate).is_err());
        assert_eq!(party.check_refusal(&mandate), Ok(()));
    }

    #[test]
    fn snapshot_restore_refuses_acting_for_without_a_party_step_before_execution() {
        let mut frozen = action_workflow(CallAs::Service, &["invalid-reason"])
            .unwrap()
            .frozen;
        for source in [
            ActingFor::Starter {
                party: PartyInput {
                    input: "/input/applicationId".into(),
                },
            },
            ActingFor::Context {},
        ] {
            frozen.workflow.acting_for = Some(source);
            let snapshot = String::from_utf8(snapshot_bytes(&frozen).unwrap()).unwrap();
            let Err(error) = Definition::from_snapshot(&snapshot) else {
                panic!("a workflow without a party step must refuse restore")
            };
            assert_eq!(
                error.report().diagnostics()[0].code,
                "coordinator.acting-for.unverified-source"
            );
        }
    }

    #[test]
    fn party_refusal_mapping_is_local_to_the_step_and_changes_the_revision() {
        let root = tempfile::tempdir().unwrap();
        let mut project = json!({
            "apiVersion": crate::authoring::API_VERSION, "kind": "CoordinatorProject",
            "project": {"id":"check-party","version":"1"},
            "operations": {"read":{"uses":"breg.read-record/v1","connection":"records"}},
            "workflow": {
                "input":true, "deadlineSeconds":300, "start":"read",
                "steps":{
                    "read":{"type":"call","operation":"read","input":{"type":"input"},"next":"done"},
                    "done":{"type":"finish","outcome":"done"}
                },
                "outcomes":{"done":{"type":"null"}}
            }
        });
        let load = |project: &Value| {
            std::fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
            Definition::load(root.path())
        };
        let original = load(&project).unwrap();
        project["workflow"]["steps"]["read"]["as"] = json!("service");
        let explicit = load(&project).unwrap();
        assert_eq!(original.digest, explicit.digest);
        assert!(!explicit.snapshot().unwrap().contains("\"as\""));
        // Isolate the source's contribution to the revision without loading
        // a workflow that declares a party but never calls as one.
        let mut service = explicit.frozen;
        service.workflow.acting_for = Some(ActingFor::Context {});
        let service_digest = semantic_revision(&service).unwrap();
        assert_ne!(original.digest, service_digest);
        project["workflow"]["actingFor"] = json!({"type":"context"});
        project["workflow"]["steps"]["read"]["as"] = json!("party");
        let party = load(&project).unwrap();
        assert_ne!(service_digest, party.digest);
        let snapshot = party.snapshot().unwrap();
        let restored = Definition::from_snapshot(&snapshot).unwrap();
        assert_eq!(restored.digest, party.digest);
        assert_eq!(restored.workflow.acting_for, Some(ActingFor::Context {}));
        let Step::Call { call, .. } = &restored.workflow.steps["read"] else {
            panic!("expected a read call")
        };
        assert_eq!(call.call_as, CallAs::Party);
        let mandate = json!({"refusalCode":"mandate-not-held"});
        let contract = restored.operation_contract(call).unwrap();
        assert_eq!(contract.check_refusal(&mandate), Ok(()));
        assert!(read_contract(&original, "read")
            .check_refusal(&mandate)
            .is_err());
        let steps = &mut project["workflow"]["steps"];
        steps["read"]["onDeclaredRefusal"] = json!("refused");
        steps["refused"] = json!({"type":"finish","outcome":"refused",
            "output":{"type":"step","step":"read","path":"/refusalCode"}});
        project["workflow"]["outcomes"]["refused"] = json!({"type":"string"});
        load(&project).unwrap();
        project["workflow"]["steps"]["refused"]["output"]["path"] = json!("/detail");
        let Err(error) = load(&project) else {
            panic!("a refusal has no detail member")
        };
        assert_eq!(error.code, "coordinator.mapping.path");
        project["workflow"]
            .as_object_mut()
            .unwrap()
            .remove("actingFor")
            .unwrap();
        project["workflow"]["steps"]["read"]["as"] = json!("service");
        let Err(error) = load(&project) else {
            panic!("a service read cannot route a mandate refusal")
        };
        assert_eq!(error.code, "coordinator.definition.operation");
    }

    #[test]
    fn acting_for_compiled_tag_uses_type_and_rejects_source() {
        let starter = ActingFor::Starter {
            party: PartyInput {
                input: "/company".into(),
            },
        };
        let starter_json = serde_json::to_value(&starter).unwrap();
        assert_eq!(
            starter_json,
            json!({"type":"starter","party":{"input":"/company"}})
        );
        assert_eq!(
            serde_json::from_value::<ActingFor>(starter_json).unwrap(),
            starter
        );

        let context = ActingFor::Context {};
        let context_json = serde_json::to_value(&context).unwrap();
        assert_eq!(context_json, json!({"type":"context"}));
        assert_eq!(
            serde_json::from_value::<ActingFor>(context_json).unwrap(),
            context
        );

        for rejected in [
            json!({"source":"starter","party":{"input":"/company"}}),
            json!({"source":"context"}),
            json!({"type":"starter","source":"starter","party":{"input":"/company"}}),
            json!({"type":"context","source":"context"}),
        ] {
            assert!(
                serde_json::from_value::<ActingFor>(rejected.clone()).is_err(),
                "compiled actingFor must reject previous source tag: {rejected}"
            );
        }

        let definition = read_workflow("breg.read-record/v1");
        let explain = definition.explain().unwrap();
        assert_eq!(explain["actingFor"], json!({"type":"context"}));
        let mut snapshot: Value = serde_json::from_str(&definition.snapshot().unwrap()).unwrap();
        assert_eq!(snapshot["workflow"]["actingFor"], json!({"type":"context"}));
        snapshot["workflow"]["actingFor"] = json!({"source":"context"});
        let Err(error) = Definition::from_snapshot(&snapshot.to_string()) else {
            panic!("snapshot restore must reject previous source tag")
        };
        assert_eq!(error.code, "definition.snapshot");
    }

    #[cfg(feature = "schema")]
    #[test]
    fn project_schema_tags_acting_for_by_type_without_source() {
        let schema: Value =
            serde_json::from_str(&crate::authoring::project_schema().unwrap()).unwrap();
        let variants = schema
            .pointer("/$defs/AuthoredActingFor/oneOf")
            .and_then(Value::as_array)
            .expect("AuthoredActingFor oneOf variants");
        assert_eq!(variants.len(), 2);
        let mut tags = Vec::new();
        for variant in variants {
            let properties = variant["properties"].as_object().unwrap();
            assert!(
                !properties.contains_key("source"),
                "AuthoredActingFor variant must not declare source: {variant}"
            );
            let tag = properties
                .get("type")
                .expect("AuthoredActingFor variant must declare type");
            assert!(tag["description"].as_str().is_some());
            assert_eq!(tag["description"], variant["description"]);
            tags.push(tag["const"].as_str().unwrap().to_owned());
            let required = variant["required"].as_array().unwrap();
            assert!(required.iter().any(|item| item == "type"));
            assert!(!required.iter().any(|item| item == "source"));
        }
        assert_eq!(tags, ["starter", "context"]);
    }
}
