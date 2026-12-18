// SPDX-License-Identifier: Apache-2.0
//! Closed, finite workflow authoring and immutable execution snapshots.

use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Read as _,
    path::Path,
    sync::{Arc, Mutex, PoisonError},
};

use chrono::{DateTime, Duration, Utc};
use jsonschema::{Draft, JSONSchema, SchemaResolver, SchemaResolverError};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{Document, LocalId, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{
    functions::{
        check_value, Transforms, INTERPRETER_ABI, MAXIMUM_FUNCTION_ARRAY_ITEMS,
        MAXIMUM_FUNCTION_CALL_LEVELS, MAXIMUM_FUNCTION_EXPRESSION_DEPTH,
        MAXIMUM_FUNCTION_MAP_ENTRIES, MAXIMUM_FUNCTION_OPERATIONS, MAXIMUM_FUNCTION_SOURCE_BYTES,
        MAXIMUM_FUNCTION_STRING_BYTES,
    },
    operations::OperationIdentity,
    protocol::Operation,
    CoordinatorError, Result,
};

/// The compiled snapshot format, carried by its workflow.
pub(crate) const API_VERSION: &str =
    "id.registrystack.org/formats/coordinator/definition-snapshot/v1alpha1";
/// The reason a run is held when this version does not restore its retained
/// definition.
pub const DEFINITION_REFUSED: &str = "definition-refused";

/// Operator advice for a run held because its retained definition does not
/// restore.
pub const HELD_RUN_ADVICE: &str = "This run's retained definition no longer restores, so nothing will run for it. Only a release that accepts that definition can end the run. See https://docs.registrystack.org/operate/coordinator/#apply-and-start.";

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
    pub connections: BTreeMap<String, String>,
    pub functions: BTreeMap<String, FunctionDefinition>,
    pub operations: BTreeMap<String, ResolvedOperation>,
    pub types: BTreeMap<String, Value>,
    pub contracts: BTreeMap<String, Value>,
    pub presentation: Presentation,
    pub references: BTreeMap<String, SourceReference>,
    pub deadline: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_deadline: Option<ServiceDeadline>,
    pub start: String,
    pub steps: BTreeMap<String, Step>,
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
        #[serde(rename = "timeoutSeconds")]
        timeout_seconds: u32,
        next: String,
        #[serde(rename = "onTimeout", default, skip_serializing_if = "Option::is_none")]
        on_timeout: Option<String>,
        #[serde(rename = "onCancel", default, skip_serializing_if = "Option::is_none")]
        on_cancel: Option<String>,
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

/// The authored label of `step` in a sealed workflow snapshot, or `None` when
/// the step has none. It reads only the presentation metadata and never
/// compiles the snapshot, so status stays readable for a run whose definition
/// this version refuses.
pub(crate) fn snapshot_step_label(snapshot: &str, step: &str) -> Result<Option<String>> {
    #[derive(Deserialize)]
    struct Frozen {
        workflow: FrozenWorkflow,
    }
    #[derive(Deserialize)]
    struct FrozenWorkflow {
        #[serde(default)]
        presentation: FrozenPresentation,
    }
    #[derive(Default, Deserialize)]
    struct FrozenPresentation {
        #[serde(default)]
        steps: BTreeMap<String, Value>,
    }
    let frozen: Frozen = serde_json::from_str(snapshot).map_err(|_| fail("definition.snapshot"))?;
    Ok(frozen
        .workflow
        .presentation
        .steps
        .get(step)
        .and_then(|metadata| metadata.get("label"))
        .and_then(Value::as_str)
        .map(str::to_owned))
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

impl Definition {
    pub fn load(project: &Path) -> Result<Self> {
        Self::load_project(project).map(|(definition, _)| definition)
    }

    /// Load an authored project with the workflow document its findings are
    /// placed in.
    pub(crate) fn load_project(project: &Path) -> Result<(Self, Document)> {
        let (definition, document) = Self::load_for_check(project)?;
        definition
            .require_party_step()
            .map_err(|error| crate::authoring::positioned(&document, error))?;
        Ok((definition, document))
    }

    /// Only `check` defers the party-step finding to the directory check so
    /// it can also report a calendar-only runtime's missing starter.
    pub(crate) fn load_for_check(project: &Path) -> Result<(Self, Document)> {
        let project = project
            .canonicalize()
            .map_err(|_| fail("definition.read").at(project, ""))?;
        let path = project.join("workflow.yaml");
        let bytes = read_bytes(&path, MAX_DOCUMENT_BYTES)?;
        let (mut workflow, mut document) = crate::authoring::parse_project(&path, &bytes)?;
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
        seal_revisions(&mut workflow, &sources)?;
        let definition = Self::restore_checked(Snapshot {
            operation_identities: operation_identities(&workflow),
            workflow,
            sources,
            adapter_abi: ADAPTER_ABI.into(),
            interpreter_abi: INTERPRETER_ABI.into(),
            schema_abi: SCHEMA_ABI.into(),
        })
        .map_err(|findings| crate::authoring::placed(&document, findings))?;
        // Authoring holds a project to the static mapping checks; a restored
        // snapshot is not, so an admitted run never fails on a stricter check.
        let mut findings = check_mappings(&definition.workflow);
        findings.extend(crate::event_trigger::mapping_findings(&definition.workflow));
        if !findings.is_empty() {
            return Err(crate::authoring::placed(&document, findings));
        }
        for warning in crate::follow_check::warnings(&definition.workflow, &document) {
            document.push_warning(warning);
        }
        acting_for_warnings(&definition.workflow, &mut document);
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
    pub fn package_refused(
        mut finding: CoordinatorError,
        digest: &str,
        snapshot: &str,
    ) -> CoordinatorError {
        let workflow = serde_json::from_str::<Value>(snapshot)
            .ok()
            .and_then(|value| value["workflow"]["id"].as_str().map(str::to_owned))
            .unwrap_or_else(|| "that cannot be read".to_owned());
        finding.message = format!(
            "this Coordinator version does not restore pinned package {digest} of workflow {workflow} ({})",
            finding.code
        );
        finding.suggested_action = Some(PACKAGE_REFUSED_ADVICE.into());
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
                "run {run} of workflow {workflow} is held: this Coordinator version does not restore its retained definition ({})",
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
        let mut findings = workflow_findings(&frozen.workflow);
        let mut resealed = frozen.workflow.clone();
        match seal_revisions(&mut resealed, &frozen.sources) {
            Ok(()) if resealed != frozen.workflow => findings.push(fail("definition.abi")),
            Err(error) => findings.push(error),
            _ => {}
        }
        let functions = Transforms::compile(&frozen.sources, &frozen.workflow.functions)
            .map_err(|refused| findings.extend(refused))
            .ok();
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
                    }
                    Step::WaitFor {
                        wait_for,
                        timeout_seconds,
                        on_timeout,
                        on_cancel,
                        ..
                    } => {
                        item["completion"] = serde_json::json!(wait_for);
                        item["timeoutSeconds"] = serde_json::json!(timeout_seconds);
                        item["onTimeout"] = serde_json::json!(on_timeout);
                        item["onCancel"] = serde_json::json!(on_cancel);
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
                    Step::Finish { finish, .. } => item["outcome"] = serde_json::json!(finish),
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
            "start":self.workflow.start,"deadlineSeconds":parse_duration(&self.workflow.deadline)?.num_seconds(),
            "contracts":contracts,"operations":self.workflow.operations,"operationContracts":operation_contracts,"calendarTriggers":self.workflow.calendar_triggers,"eventTriggers":event_triggers,"transforms":self.workflow.functions,"types":self.workflow.types,"references":self.workflow.references,"presentation":self.workflow.presentation,"connections":self.workflow.connections,"outcomes":self.workflow.outcomes.keys().collect::<Vec<_>>(),"steps":steps,
            "limits":crate::functions::limits(),"valueLimits":crate::functions::value_limits(),"interpreterAbi":self.frozen.interpreter_abi,"schemaAbi":self.frozen.schema_abi,"adapterAbi":self.frozen.adapter_abi,

            "recovery":"A run restores this exact snapshot. retry-same preserves a frozen command and cannot adopt edited mappings or repeat an uncertain hold-after-dispatch evaluation."});
        if let Some(source) = &self.workflow.acting_for {
            report["actingFor"] = serde_json::json!(source);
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
        if let Err(errors) = schema.validate(output) {
            let field = errors
                .into_iter()
                .next()
                .map(|error| format!("outcomes.{outcome}{}", error.schema_path))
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
            _ => {}
        }
        Ok(value)
    }

    pub fn deadline_at(&self, admitted_at: DateTime<Utc>) -> Result<DateTime<Utc>> {
        self.check_integrity()?;
        admitted_at
            .checked_add_signed(parse_duration(&self.workflow.deadline)?)
            .ok_or_else(|| fail("definition.deadline"))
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
        match self.workflow.steps.get(&self.workflow.start) {
            Some(Step::WaitUntil { .. }) => {
                let due = parse_timestamp(&self.evaluate(
                    &self.workflow.start,
                    input,
                    &BTreeMap::new(),
                )?)?;
                Ok(Some(due.max(admitted_at)))
            }
            _ => Ok(None),
        }
    }
}

impl Workflow {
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

fn semantic_revision(snapshot: &Snapshot) -> Result<String> {
    let flow = &snapshot.workflow;
    let mut used_operations = BTreeSet::new();
    let mut used_functions = BTreeSet::new();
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
    let mut semantic = serde_json::json!({"id":flow.id,"input":semantic_schema(&flow.input),"deadline":flow.deadline,"start":flow.start,
        "steps":flow.steps,"outcomes":flow.outcomes.iter().map(|(name,schema)| (name,semantic_schema(schema))).collect::<BTreeMap<_,_>>(),"operations":operations,"functions":functions,
        "adapterAbi":snapshot.adapter_abi,"interpreterAbi":snapshot.interpreter_abi,"schemaAbi":snapshot.schema_abi,"valueLimits":crate::functions::value_limits()});
    if let Some(source) = &flow.acting_for {
        semantic["actingFor"] = serde_json::json!(source);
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
fn workflow_findings(flow: &Workflow) -> Vec<CoordinatorError> {
    let mut findings = crate::event_trigger::workflow_findings(flow);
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
        ("steps", flow.steps.len(), 1, 64),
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
    match parse_duration(&flow.deadline) {
        Err(error) => findings.push(error.at("workflow.yaml", "deadline")),
        Ok(hard)
            if flow.service_deadline.as_ref().is_some_and(|deadline| {
                deadline.seconds == 0 || i64::from(deadline.seconds) >= hard.num_seconds()
            }) =>
        {
            findings.push(authored(
                "definition.deadline",
                "serviceDeadlineSeconds",
                "The service deadline must come before the run deadline.",
                "Use a positive serviceDeadlineSeconds shorter than deadlineSeconds.",
            ));
        }
        Ok(_) => {}
    }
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
                        && (1..=86_400).contains(interval_seconds)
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
        for (member, target) in step.edges() {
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
            Step::WaitFor {
                wait_for,
                timeout_seconds,
                ..
            } => findings.extend(wait_findings(flow, name, wait_for, *timeout_seconds)),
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
                if cases.is_empty() || cases.len() > 32 || !cases.keys().all(|k| valid_name(k)) =>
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
        findings.extend(graph_findings(flow, &incoming));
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
    timeout: u32,
) -> Vec<CoordinatorError> {
    let mut findings = Vec::new();
    if !correlates(flow, completion) {
        findings.push(authored("definition.wait", &format!("steps.{name}.completion"),
            "the completion must name a call step and one completion declared by that call's Operation",
            "Name an earlier accepted call under completion.step and one of its completion names."));
    }
    let deadline = parse_duration(&flow.deadline)
        .ok()
        .map(|deadline| deadline.num_seconds());
    if !(1..=MAXIMUM_WAIT_SECONDS).contains(&timeout)
        || deadline.is_some_and(|deadline| i64::from(timeout) >= deadline)
    {
        findings.push(authored(
            "definition.wait",
            &format!("steps.{name}.timeoutSeconds"),
            "expected a wait from 1 to 31536000 seconds shorter than the workflow deadline",
            "Set timeoutSeconds below workflow.deadlineSeconds.",
        ));
    }
    findings
}

/// Reachability, finiteness and reference dominance over a graph whose
/// transitions all name declared steps.
/// Steps in the order a reader follows them from start: each step after
/// every step that leads to it, and a choice's branches in case order. A
/// checked workflow reaches every step without a cycle; any other step
/// follows in name order.
fn graph_order(flow: &Workflow) -> Vec<&str> {
    let mut pending = flow
        .steps
        .keys()
        .map(|name| (name.as_str(), 0_usize))
        .collect::<BTreeMap<_, _>>();
    for next in flow.steps.values().flat_map(Step::targets) {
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
        for next in flow.steps[name].targets() {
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

fn acting_for_warnings(flow: &Workflow, document: &mut Document) {
    if flow.acting_for.is_none() {
        return;
    }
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
        pending.extend(step.targets());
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
                &format!("/workflow/steps/{name}/as"),
                "If the actor lacks a mandate for this party, the run fails with mandate-not-held.",
                "Add onDeclaredRefusal naming the step that handles a missing mandate.",
            )
        } else if call.operation.is_mutating() && unchecked.contains(name.as_str()) {
            document.diagnostic_at_value(
                Severity::Warning,
                "coordinator.acting-for.effect-before-check",
                &format!("/workflow/steps/{name}/operation"),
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
    let mut reachable = BTreeSet::from([start]);
    let mut frontier = vec![start];
    while let Some(name) = frontier.pop() {
        for next in flow.steps[name].targets() {
            if reachable.insert(next) {
                frontier.push(next);
            }
        }
    }
    reachable
}

fn edge_output(step: &Step, member: &str) -> Option<OutputRoute> {
    match (step, member) {
        (Step::Call { .. }, "next") => Some(OutputRoute::CallSuccess),
        (Step::Call { .. }, "onDeclaredRefusal") => Some(OutputRoute::DeclaredRefusal),
        (Step::WaitFor { .. }, "next") => Some(OutputRoute::Completion),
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
            .filter(|(source, _)| reachable.contains(source))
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
                if let Some(route) = edge_output(&flow.steps[source], member) {
                    carried.insert(source.to_owned(), route);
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
        for next in flow.steps[name].targets() {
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
    for (name, step) in &flow.steps {
        for (member, target) in step.edges() {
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

fn graph_findings<'a>(flow: &'a Workflow, incoming: &Incoming<'a>) -> Vec<CoordinatorError> {
    let mut findings = Vec::new();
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
    for (name, outputs) in &available {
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
    let mut branches = vec![flow.steps[&flow.start].edges().into_iter()];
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
            branches.push(flow.steps[next].edges().into_iter());
        }
    }
    fail("definition.cycle").at("workflow.yaml", "steps")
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
        // JSON members named $id or $ref without declaring schema resources.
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
