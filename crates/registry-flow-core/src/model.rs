// SPDX-License-Identifier: Apache-2.0
use crate::Decision;
use registry_platform_yaml::{BoundedU32, LocalId, ProjectIdentity, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub type Index<T> = BTreeMap<String, T>;

/// Resolve the service role key without changing the provider identity pinned
/// by the contract, installation and existing runs.
pub fn provider_role_product(provider: &str) -> Option<&str> {
    let (namespace, _) = provider.split_once('.')?;
    Some(match namespace {
        "render" => "document-generation",
        "messaging" => "notifications",
        other => other,
    })
}
pub type Fields = Index<Field>;
pub type Settings = Index<String>;

// Authored selections are constrained both by this native vocabulary and the
// exact approved settings in the provider export.
pub(crate) const CALL_SETTINGS: &[&str] = &[
    "projection",
    "policy",
    "action",
    "template",
    "version",
    "locale",
    "evidence",
    "sender",
    "custodian",
    "expiryHours",
    "office",
    "recordType",
    "selector",
    "documentType",
    "request",
    "operationName",
    "granteeKind",
];

/// Normalized project data after checking composition and schedules.
#[derive(Debug, Clone)]
pub(crate) struct FlowProject {
    pub project: ProjectIdentity,
    pub processes: BTreeMap<LocalId, ProcessFile>,
    pub decisions: UniqueList<String>,
    pub connections: BTreeMap<LocalId, String>,
    pub copies: BTreeMap<LocalId, CopyOrigin>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CopyOrigin {
    pub source: LocalId,
    pub version: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProcessFile {
    /// Relative BPMN file in the project's processes directory.
    #[cfg_attr(
        feature = "schema",
        schemars(regex(pattern = r"^processes/[a-z][a-z0-9_-]{0,63}\.bpmn$"))
    )]
    pub file: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub callers: Option<Callers>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_service: Option<Service>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Callers {
    /// People who sign in and use a page.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<Page>,
    /// Other systems with their own identity.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub machine: Option<Machine>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Page {
    /// Human roles from service.yaml. Leave them out for everybody who signs in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<UniqueList<LocalId>>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Machine {
    pub roles: UniqueList<LocalId>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Service {
    pub role: LocalId,
    pub products: UniqueList<LocalId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FlowProvider {
    pub provider: String,
    pub version: String,
    #[serde(default)]
    pub requests: Index<Trigger>,
    #[serde(default)]
    pub events: Index<Trigger>,
    #[serde(default)]
    pub operations: Index<Vec<Operation>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Trigger {
    pub version: String,
    pub fields: Fields,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Activity {
    ReadRecord,
    #[cfg_attr(feature = "schema", schemars(skip))]
    CallExternal,
    #[cfg_attr(feature = "schema", schemars(skip))]
    HttpRequest,
    #[cfg_attr(feature = "schema", schemars(skip))]
    CheckEvidence,
    #[cfg_attr(feature = "schema", schemars(skip))]
    RequestPresentation,
    #[cfg_attr(feature = "schema", schemars(skip))]
    OfferCredential,
    #[cfg_attr(feature = "schema", schemars(skip))]
    CheckCredentialStatus,
    #[cfg_attr(feature = "schema", schemars(skip))]
    ProposalOperation,
    #[cfg_attr(feature = "schema", schemars(skip))]
    AwaitProposal,

    AskAnOffice,
    RequestDecision,
    RunRegistryAction,
    RenderDocument,
    StoreDocument,
    GrantDocumentAccess,
    SendMessage,
}
impl Activity {
    pub fn human(self) -> bool {
        matches!(self, Self::AskAnOffice | Self::RequestDecision)
    }

    pub(crate) fn changes_register(self) -> bool {
        matches!(self, Self::RunRegistryAction | Self::ProposalOperation)
    }
}

fn nothing_hidden(names: &UniqueList<registry_platform_yaml::ExternalId>) -> bool {
    names.is_empty()
}

/// Whether the contract of an action demands an office decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Gate {
    /// The contract names the approval that must come first.
    Required,
    /// The action may run without an office decision.
    None,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Operation {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub native: Option<crate::export::Native>,
    pub activity: Activity,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub http: Option<crate::external::Http>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub function: Option<crate::external::Function>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub evidence: Option<crate::evidence::Evidence>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub proposal: Option<crate::proposal::Command>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub wait: Option<crate::proposal::Wait>,
    pub recipient: LocalId,
    pub purpose: LocalId,
    /// Every action answers: must an office decide before it runs? A read and a
    /// question to an office leave this out.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decision: Option<Gate>,
    /// Inputs that the action sends although the deciding office did not see
    /// them. The check names every other value that the office did not see.
    #[serde(default, skip_serializing_if = "nothing_hidden")]
    pub not_shown: UniqueList<registry_platform_yaml::ExternalId>,
    #[serde(default)]
    pub settings: Settings,
    pub inputs: Fields,
    /// The product fills in the results of a rendered document or a message in v1alpha2.
    #[serde(default)]
    pub outputs: Fields,
    pub origins: Index<Origin>,
    /// Required evidence that must exist but must not be sent to this recipient.
    #[serde(default)]
    pub requires: Vec<Origin>,
    /// Output references that must match the corresponding invocation input.
    #[serde(default)]
    pub correlates: Index<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator: Option<Origin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exclusive_key: Option<String>,
    /// An owner-approved exclusive action once per verified row identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub per_item: bool,
    #[serde(default)]
    pub enforces_expiry: bool,
    /// This binding needs an owner-enforced deadline on every use.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub deadline_required: bool,
    /// When a deadline is present, restrict it to these elapsed durations.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub permitted_deadline_seconds: Option<UniqueList<BoundedU32<1, 31536000>>>,
    /// In v1alpha2 a step that makes, stores or opens a document or sends a message may
    /// leave this out: 10 attempts, 120 seconds apart, within one hour. So may an office
    /// task or a register action: 3 attempts, 5 seconds apart, within one hour. Every
    /// other operation states it.
    #[serde(default = "Recovery::left_out")]
    pub recovery: Recovery,
}

/// A result that an immediate register action cannot give. `at` is a pointer
/// inside the operation.
pub struct ResultIssue {
    pub at: String,
    pub message: &'static str,
    pub fix: &'static str,
}

impl Operation {
    /// The register answers an immediate action with a commit receipt or a
    /// refusal, so no other code can ever reach the process. A refusal is a
    /// result only when settlement by key can confirm that nothing was saved.
    /// Export, the checker and the host all apply this rule.
    pub fn immediate_result_issue(&self) -> Option<ResultIssue> {
        const COMMITTED: &str = "committed";
        let codes = self
            .outputs
            .get("status")
            .filter(|f| f.kind == Type::Code)
            .map_or(&[][..], |f| &f.codes[..]);
        if !codes.iter().any(|code| code.as_str() == COMMITTED)
            || codes
                .iter()
                .any(|code| !matches!(code.as_str(), COMMITTED | "refused" | "conflict"))
        {
            return Some(ResultIssue {
                at: "/outputs/status/codes".into(),
                message: "An immediate action reports only committed, refused or conflict, and it must declare committed.",
                fix: "Declare status as a code with committed. Add refused or conflict only when the process has a path for it.",
            });
        }
        if codes.len() == 1 {
            return None;
        }
        if self.recovery.settlement != Some(Settlement::ByKey) {
            return Some(ResultIssue {
                at: "/recovery/settlement".into(),
                message: "Without by-key settlement the register cannot confirm that a refused action saved nothing.",
                fix: "Use by-key settlement in a v1alpha2 contract, or remove refused and conflict and their routes.",
            });
        }
        self.outputs
            .iter()
            .find(|(name, f)| {
                *name != "status" && !(f.on.len() == 1 && f.on[0].as_str() == COMMITTED)
            })
            .map(|(name, _)| ResultIssue {
                at: format!("/outputs/{name}/on"),
                message: "A refused action saved nothing, so it has no such result.",
                fix: "Give this output only on committed.",
            })
    }
}

/// Repeated group names must bind the same task occurrence. A nested constraint
/// follows a producer's actual input, not a value or a user-selected label.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// Only a data input can opt in to a proposed value. Never authority.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub basis: Option<Basis>,
    pub group: LocalId,
    pub field: String,
    /// The named provider output must be confirmed as this exact code on every route.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub code: Option<LocalId>,
    #[serde(default)]
    pub start: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<TriggerOrigin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<LocalId>,
    #[serde(default)]
    pub settings: Settings,
    /// Each additional permitted selection is a complete tuple.
    #[serde(
        rename = "alternativeSettings",
        skip_serializing_if = "Option::is_none"
    )]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 127)))]
    pub alternative_settings: Option<UniqueList<Settings>>,
    #[serde(default)]
    pub inputs: Index<Origin>,
}

/// A provider may constrain start fields to the declared trigger, even if a
/// second installed source offers an identical projection.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TriggerOrigin {
    pub provider: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request: Option<LocalId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Recovery {
    /// The contract does not have this block. Never written back.
    #[serde(skip)]
    pub left_out: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub settlement: Option<Settlement>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub reconciliation_interval_seconds: Option<BoundedU32<1, 31536000>>,
    pub method: Method,
    pub protection: Protection,
    pub maximum_attempts: BoundedU32<1, 100>,
    pub retry_delay_seconds: BoundedU32<1, 86400>,
    pub window_seconds: BoundedU32<1, 31536000>,
    pub evidence_seconds: BoundedU32<1, 31536000>,
    /// The partner knows every key that it ever took, whichever account sent
    /// it, also after it closed the key or forgot the answer. Absent means no.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub keeps_every_key: bool,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Method {
    Read,
    Lookup,
    Reconcile,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Protection {
    None,
    BusinessKey,
    AcceptanceDeadline,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
#[derive(Default)]
pub enum Type {
    #[default]
    String,
    Integer,
    Boolean,
    Decimal,
    Code,
    Date,
    Instant,
    Reference,
    Collection,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Resource {
    pub source: String,
    pub kind: String,
    pub name: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Basis {
    #[default]
    Unclassified,
    Confirmed,
    Derived,
    Proposed,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Field {
    /// Checked conditional return. An owner output called outcome still
    /// uses its declared status discriminator.
    #[serde(skip)]
    pub on_outcome: bool,
    #[serde(rename = "type")]
    pub kind: Type,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<Resource>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub items: Option<Fields>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<BoundedU32<1, 10000>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_bytes: Option<BoundedU32<2, 1048576>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum: Option<i64>,
    /// Legal numeric integers are congruent to origin modulo step.
    #[serde(
        default,
        deserialize_with = "crate::fields::integer_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub step: Option<i64>,
    #[serde(
        default,
        deserialize_with = "crate::fields::integer_option",
        skip_serializing_if = "Option::is_none"
    )]
    pub origin: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_length: Option<BoundedU32<1, 65536>>,
    /// Minimum Unicode scalar count. Omit for the original allowEmpty rule.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub minimum_length: Option<BoundedU32<1, 65536>>,
    /// Additional limit on the decoded string, in UTF-8 bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_utf8_bytes: Option<BoundedU32<1, 262144>>,
    /// Require a non-whitespace character and reject Unicode control characters.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub nonblank_without_controls: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scale: Option<BoundedU32<0, 18>>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub allow_empty: bool,
    #[serde(default)]
    pub constant: bool,
    #[serde(default)]
    pub publish: bool,
    #[serde(default)]
    pub basis: Basis,
    #[serde(default)]
    pub codes: UniqueList<LocalId>,
    #[serde(default)]
    pub on: UniqueList<LocalId>,
}

/// The checked example input and expectations. Events run on its timeline.
#[derive(Debug, Clone, Serialize)]
pub struct FlowExample {
    pub process: LocalId,
    pub input: Value,
    pub expect: Expectation,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ClockAdvance {
    pub step: LocalId,
    pub advance_seconds: BoundedU32<1, 31536000>,
    pub state: Pending,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Pending {
    Waiting,
    Queued,
}
/// Independent disclosure assertion in an example. Field order is stable
/// because the checked projection is built from ordered mapping keys.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Disclosure {
    pub operation: String,
    pub recipient: LocalId,
    pub purpose: LocalId,
    pub settings: Settings,
    pub fields: UniqueList<String>,
    pub verified_initiator: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Expectation {
    #[serde(default)]
    pub rule: Index<String>,
    #[serde(default)]
    pub values: Index<Value>,
    pub calls: Vec<Call>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub disclosures: Option<Index<Disclosure>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub route: Option<Vec<String>>,
    pub end: LocalId,
    pub output: Value,
}
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Call {
    pub step: String,
    pub operation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub initiator: Option<String>,
    pub values: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(with = "Option<BoundedU32<1,31536000>>"))]
    pub deadline_seconds: Option<u64>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub composition: Option<crate::Composition>,
    pub profile: &'static str,
    pub project: ProjectIdentity,
    pub processes: Index<Process>,
    pub decisions: Index<Decision>,
    pub contracts: Index<FlowProvider>,
    pub copies: Index<CopyOrigin>,
    pub provider_digests: Index<String>,
    pub(crate) local: Index<Fields>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Process {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub work: Option<crate::Work>,
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    // The name on the canvas. A new name leaves the compiled plan as it was.
    #[serde(skip)]
    pub label: String,
    pub definition: ProcessFile,
    pub start: String,
    pub steps: Index<Step>,
    pub routes: Index<Route>,
    /// Round limits by exclusive merge. The checker derives the region from the arrows.
    #[serde(skip_serializing_if = "Index::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub rounds: Index<Rounds>,
    /// Some route through the procedure needs no owner or wait.
    #[serde(skip)]
    pub(crate) automatic: bool,
    pub timers: Index<Timer>,
    /// What is read again while a step waits, by the waiting step.
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub rechecks: Index<Recheck>,
    pub input: Fields,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Rounds {
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<2, 10000>"))]
    pub maximum_rounds: u32,
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub exhausted: String,
    #[serde(skip)]
    pub back: BTreeSet<String>,
    #[serde(skip)]
    pub members: BTreeSet<String>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Step {
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub control: Option<Control>,
    #[serde(skip)]
    pub(crate) item_identity: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub label: String,
    pub kind: Kind,
    pub reference: String,
    pub settings: Settings,
    pub inputs: Index<Mapping>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub sources: Index<String>,
    /// Named private source on the producer identified by `sources[role]`.
    #[serde(skip_serializing_if = "Index::is_empty")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub source_names: Index<String>,
    /// A standalone wait has no owner task or interrupting boundary.
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub wait: Option<Wait>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub local: Option<crate::local::Local>,
    #[serde(default, skip_serializing_if = "Index::is_empty")]
    pub local_outputs: Fields,
    /// The domain proved at this use, for the authoring view only. A shared
    /// table may have different domains at a procedure and a per-item use.
    #[serde(skip)]
    pub(crate) decision_inputs: Fields,
    /// Producer occurrences computed by the checker, never provided as call data.
    #[serde(skip)]
    pub roles: Index<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<String>,
    pub outgoing: Vec<String>,
    pub incoming: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) initiator: Option<String>,
    /// Authoring assistance computed from the same route state as validation.
    /// No role in the executable plan or in package identity.
    #[serde(skip)]
    pub(crate) eligible_inputs: Index<Vec<String>>,
    #[serde(skip)]
    pub(crate) evidence_sources: Vec<String>,
    #[serde(skip)]
    pub(crate) exit_codes: Index<UniqueList<LocalId>>,
}

/// A checked decoration on one callable activity. The operator never grants
/// control flow an identity or the ability to dispatch work of its own.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(
    tag = "type",
    rename_all = "camelCase",
    rename_all_fields = "camelCase"
)]
pub enum Control {
    Items {
        source: String,
        item: String,
        output: String,
        concurrency: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        maximum_items: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        maximum_bytes: Option<u32>,
    },
    Repeat {
        while_outcome: String,
        delay_days: u32,
        maximum: u32,
        exhausted: String,
    },
}

impl Step {
    /// Identity of a row in the checked, frozen collection, if applicable.
    pub fn item_identity(&self) -> Option<&str> {
        self.item_identity.as_deref()
    }

    pub(crate) fn sources(&self) -> impl Iterator<Item = &str> {
        self.inputs
            .values()
            .filter_map(Mapping::source)
            .chain(match &self.wait {
                Some(Wait::Field(path)) => Some(path.as_str()),
                _ => None,
            })
            .chain(self.initiator.as_deref())
            .chain(self.evidence_sources.iter().map(String::as_str))
    }

    /// Qualified source of an initiator reference. The value itself is protected.
    pub fn initiator_source(&self) -> Option<&str> {
        self.initiator.as_deref()
    }

    /// Qualified fields satisfying the selected operation's prerequisites,
    /// in declaration order. The host must verify the corresponding owner
    /// receipts in protected state. These names never enter the call payload.
    pub fn evidence_sources(&self) -> &[String] {
        &self.evidence_sources
    }
}

impl Operation {
    /// Only a filed record can come back corrected. In a case of the run itself
    /// the author draws where a returned request goes.
    pub fn formal_return(&self) -> bool {
        self.activity == Activity::RequestDecision
            && self.initiator.is_some()
            && self.outputs.get("status").is_some_and(|field| {
                field
                    .codes
                    .iter()
                    .any(|c| c.as_str() == "changes-requested")
            })
    }

    /// A read that changes nothing at its owner and answers at once.
    pub fn plain_read(&self) -> bool {
        self.recovery.method == Method::Read
            && matches!(
                self.activity,
                Activity::ReadRecord
                    | Activity::CheckEvidence
                    | Activity::CallExternal
                    | Activity::HttpRequest
            )
    }
}

impl Process {
    /// The events on the edge of this step. Each has a path of its own.
    pub fn events<'a>(&'a self, step: &str) -> impl Iterator<Item = &'a String> + 'a {
        self.timers.get(step).map(|t| &t.id).into_iter().chain(
            self.rechecks
                .get(step)
                .into_iter()
                .flat_map(|r| r.exits.keys()),
        )
    }

    /// The step with this event on its edge.
    pub fn guarded(&self, event: &str) -> Option<&Step> {
        self.steps
            .values()
            .find(|step| self.events(&step.id).any(|id| id == event))
    }

    /// The argument scope of a callable is always named start. Its
    /// BPMN none start need not have that XML ID.
    pub(crate) fn source_step(&self, id: &str) -> Option<&Step> {
        if id == "start" && self.steps.get(&self.start)?.kind == Kind::Callable {
            return self.steps.get(&self.start);
        }
        self.steps.get(id)
    }

    /// Return the original field after zero or more one-to-one projections.
    /// Filters, aggregates, decisions and iterations remain distinct producers.
    pub fn direct_source<'a>(&'a self, mut path: &'a str) -> Option<&'a str> {
        for _ in 0..=self.steps.len() {
            let (id, key) = path.split_once('.')?;
            let step = self.source_step(id)?;
            let Some(crate::local::Local::Prepare(ops)) = &step.local else {
                return Some(path);
            };
            let Some(crate::local::Transform::Project(input)) = ops.get(key) else {
                return Some(path);
            };
            path = step.inputs.get(input)?.source()?;
        }
        None
    }

    /// External producers selected by this checked call, including the inputs
    /// of its prerequisites and decisions. Control flow alone conveys no data.
    pub fn receipt_sources(&self, id: &str) -> Option<BTreeMap<&str, &Step>> {
        let mut pending = vec![self.steps.get(id)?];
        let mut seen = std::collections::BTreeSet::new();
        let mut sources = BTreeMap::new();
        while let Some(step) = pending.pop() {
            for source in step.sources() {
                let (name, _) = source.split_once('.')?;
                if seen.insert(name) {
                    let producer = self.source_step(name)?;
                    if matches!(producer.kind, Kind::Service | Kind::User) {
                        sources.insert(name, producer);
                    }
                    pending.push(producer);
                }
            }
        }
        Some(sources)
    }
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq, Copy)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Kind {
    Event,
    Request,
    User,
    Service,
    Decide,
    Local,
    Split,
    Merge,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Fork,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Join,
    End,
    Timer,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Recheck,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Callable,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Call,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Wait,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum Wait {
    #[serde(rename = "waitForSeconds")]
    Delay(#[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1,31536000>"))] u64),
    Instant(String),
    Field(String),
}
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Timer {
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1,31536000>"))]
    pub seconds: u64,
}
/// A read that is repeated while another step waits. Only a listed answer
/// ends the wait. No answer, a refusal and any other answer leave it open.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Recheck {
    /// The shortest time between two reads.
    #[cfg_attr(feature = "schema", schemars(with = "BoundedU32<1,31536000>"))]
    pub seconds: u64,
    /// The events and their conditions, all on one field of one read.
    pub exits: Index<Condition>,
    /// Codes without an event. The step stays open on them.
    pub open: Vec<String>,
}

impl Recheck {
    /// The usual time between two reads.
    pub const SECONDS: u64 = 300;

    /// The code to compare, as `step.field` of the read to repeat.
    pub fn field(&self) -> &str {
        self.exits.values().next().map_or("", |c| &c.field)
    }

    /// The read to repeat.
    pub fn step(&self) -> &str {
        self.field().split_once('.').map_or("", |(step, _)| step)
    }

    /// The event for this answer. Without one, the wait goes on.
    pub fn event(&self, output: &Value) -> Option<&str> {
        self.exits
            .iter()
            .find(|(_, condition)| condition.holds(|field| output.get(field.split_once('.')?.1)))
            .map(|(event, _)| event.as_str())
    }
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Route {
    #[cfg_attr(feature = "schema", schemars(with = "LocalId"))]
    pub id: String,
    pub source: String,
    pub target: String,
    pub label: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub condition: Option<Condition>,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Condition {
    pub field: String,
    pub code: String,
}

impl Condition {
    /// An empty code is reserved for the unquoted BPMN null test. A quoted
    /// code must be a nonempty local identifier, including the code "null".
    pub fn missing(&self) -> bool {
        self.code.is_empty()
    }

    /// The one place that decides a condition, for a gateway and for an event.
    pub fn holds<'a>(&self, value: impl FnOnce(&str) -> Option<&'a Value>) -> bool {
        let actual = value(&self.field);
        if self.missing() {
            actual.is_none()
        } else {
            actual.and_then(Value::as_str) == Some(self.code.as_str())
        }
    }
}
#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub enum Mapping {
    From(String),
    Value(String),
}
impl Mapping {
    pub(crate) fn source(&self) -> Option<&str> {
        match self {
            Self::From(f) => Some(f),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Settlement {
    ByKey,
    /// Read only to say what to use instead. No host can settle this way.
    AfterCutoff,
    Manual,
}
