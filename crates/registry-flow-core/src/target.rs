// SPDX-License-Identifier: Apache-2.0
//! A service-scoped, offline description. No part of this document is an
//! installation, an identity assertion or authority to execute an operation.
use crate::{Activity, Bounds, Errors, Settings, Work};
use registry_platform_yaml::{
    ApiVersion, BoundedU32, Digest, EnvelopeRule, ExternalId, FormatSpec, LocalId, UniqueList,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

mod check;
mod comparison;
pub use check::read;
pub use comparison::{compare, Comparison, Finding, Status};
#[cfg(feature = "schema")]
mod schema;
#[cfg(feature = "schema")]
pub use schema::schema;

pub const API_VERSION: &str = "id.registrystack.org/formats/flow/target/v1alpha1";
pub const KIND: &str = "FlowTarget";
pub const FORMAT: FormatSpec = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};
pub const MAXIMUM_BYTES: usize = registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES;
pub const MAXIMUM_PROVIDERS: usize = 64;
pub const MAXIMUM_OPERATIONS: usize = 512;
pub const MAXIMUM_VARIANTS: usize = 128;
pub const MAXIMUM_HOOKS: usize = 64;
pub const MAXIMUM_FIELDS: usize = 1024;
pub const MAXIMUM_ROLES: usize = 256;
pub const MAXIMUM_UNRESOLVED: usize = 512;

fn version() -> &'static str {
    API_VERSION
}
fn kind() -> &'static str {
    KIND
}

/// Only the reader constructs a usable snapshot. Serializing it retains the
/// envelope consumed separately by the platform reader.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Target {
    #[serde(skip_deserializing, default = "version")]
    api_version: &'static str,
    #[serde(skip_deserializing, default = "kind")]
    kind: &'static str,
    build: String,
    installation_revision: Digest,
    project_versions: UniqueList<ProjectVersion>,
    capabilities: Capabilities,
    providers: BTreeMap<LocalId, Provider>,
    hooks: BTreeMap<LocalId, Hook>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    schedules: BTreeMap<LocalId, crate::schedule::State>,
    caller_roles: UniqueList<LocalId>,
    unresolved: UniqueList<Unresolved>,
}

impl Target {
    pub fn build(&self) -> &str {
        &self.build
    }
    pub fn installation_revision(&self) -> &str {
        self.installation_revision.as_str()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "lowercase")]
enum ProjectVersion {
    V1alpha1,
    V1alpha2,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Capabilities {
    capability_version: BoundedU32<1, 2>,
    controls: UniqueList<Control>,
    /// Omission grants no work budget.
    #[serde(skip_serializing_if = "Option::is_none")]
    work: Option<WorkLimits>,
    /// Omission grants no composed execution.
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: Option<ExecutionLimits>,
}

/// The interpreter's local controls. Installed remote operations are described
/// separately, using the provider's exact checked selections.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
enum Control {
    Decide,
    Split,
    Merge,
    OwnerExpiry,
    Prepare,
    EachLocal,
    #[cfg_attr(feature = "schema", schemars(skip))]
    LocalScript,
    Parallel,
    Items,
    Repeat,
    Call,
    Wait,
    #[cfg_attr(feature = "schema", schemars(skip))]
    Recheck,
}

impl Control {
    fn required(step: &crate::Step) -> Option<Self> {
        use crate::Kind;
        match step.kind {
            Kind::Decide => Some(Self::Decide),
            Kind::Split => Some(Self::Split),
            Kind::Merge => Some(Self::Merge),
            Kind::Timer => Some(Self::OwnerExpiry),
            Kind::Recheck => Some(Self::Recheck),
            Kind::Fork | Kind::Join => Some(Self::Parallel),
            Kind::Call => Some(match &step.control {
                Some(crate::Control::Items { .. }) => Self::Items,
                Some(crate::Control::Repeat { .. }) => Self::Repeat,
                None => Self::Call,
            }),
            Kind::Wait => Some(Self::Wait),
            Kind::Local => match step.local.as_ref()? {
                crate::local::Local::Prepare(_) => Some(Self::Prepare),
                crate::local::Local::Each { .. } => Some(Self::EachLocal),
                crate::local::Local::Script(_) => Some(Self::LocalScript),
            },
            Kind::Callable
            | Kind::Request
            | Kind::Event
            | Kind::End
            | Kind::Service
            | Kind::User => None,
        }
    }

    fn installed(extended: bool, allow_scripts: bool) -> Vec<Self> {
        let mut controls = vec![Self::Decide, Self::Split, Self::Merge, Self::OwnerExpiry];
        if extended {
            if allow_scripts {
                controls.push(Self::LocalScript);
            }
            controls.extend([
                Self::Prepare,
                Self::EachLocal,
                Self::Call,
                Self::Wait,
                Self::Items,
                Self::Repeat,
                Self::Parallel,
                Self::Recheck,
            ]);
        }
        controls
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct WorkLimits {
    maximum_rows: BoundedU32<1, 100000>,
    maximum_predicates: BoundedU32<1, 1000000>,
    maximum_tables: BoundedU32<1, 100000>,
    maximum_work_bytes: BoundedU32<1, 67108864>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct ExecutionLimits {
    maximum_depth: BoundedU32<1, 16>,
    maximum_steps: BoundedU32<1, 10000>,
    maximum_items: BoundedU32<1, 10000>,
    maximum_execution_bytes: BoundedU32<1, 67108864>,
    maximum_proof_bytes: BoundedU32<1, 67108864>,
    maximum_requests: BoundedU32<1, 4096>,
    maximum_attempts: BoundedU32<1, 10000>,
    maximum_waits: BoundedU32<1, 256>,
    maximum_running_time_seconds: BoundedU32<1, 315360000>,
    maximum_provider_recovery_seconds: BoundedU32<1, 31536000>,
}

/// Project the interpreter's actual per-run bounds and any smaller
/// installation work budget. The value must pass `read` before comparison.
pub fn capabilities(
    version: Option<BoundedU32<2, 2>>,
    work: Option<Work>,
    allow_local_scripts: bool,
) -> Value {
    let mut value = json!({"capabilityVersion":version.map_or(1, |v| v.get()),"controls": Control::installed(version.is_some(),allow_local_scripts)});
    if let Some(w) = work {
        value["work"] = json!({
            "maximumRows":w.rows, "maximumPredicates":w.predicates,
            "maximumTables":w.tables, "maximumWorkBytes":w.bytes
        });
    }
    if version.is_some() {
        let b = Bounds::LIMITS;
        value["execution"] = json!({
            "maximumDepth":b.depth,"maximumSteps":b.steps,"maximumItems":b.items,
            "maximumExecutionBytes":b.bytes,"maximumProofBytes":b.proof_bytes,
            "maximumRequests":b.requests,"maximumAttempts":b.attempts,"maximumWaits":b.waits,
            "maximumRunningTimeSeconds":b.duration_seconds,
            "maximumProviderRecoverySeconds":b.recovery_seconds
        });
    }
    value
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Provider {
    provider: String,
    expected_digest: Digest,
    operations: BTreeMap<LocalId, Grant>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Grant {
    role: LocalId,
    attempt_timeout_milliseconds: BoundedU32<1, 60000>,
    #[serde(skip_serializing_if = "Option::is_none")]
    maximum_concurrent: Option<BoundedU32<1, 256>>,
    variants: Vec<Variant>,
}

/// The discriminator describes a fixed host capability. No expressions,
/// policy, private inputs or arbitrary rules travel with a selection.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Handler {
    Independent,
    Reviewed,
    Notification,
    SimulationOnly,
    Unresolved,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Variant {
    activity: Activity,
    settings: Settings,
    handler: Handler,
    maximum_attempts: BoundedU32<1, 100>,
    maximum_recovery_seconds: BoundedU32<1, 31536000>,
    evidence_seconds: BoundedU32<1, 31536000>,
    owner_expiry: bool,
    /// Omission applies the owner's general expiry capability.
    #[serde(skip_serializing_if = "Option::is_none")]
    permitted_deadline_seconds: Option<UniqueList<BoundedU32<1, 31536000>>>,
}

/// Include only the selected tuple and the ceilings used to install it.
pub fn variant(operation: &crate::Operation, handler: Handler) -> Value {
    let mut v = json!({"activity":operation.activity,"settings":operation.settings,
        "handler":handler,"maximumAttempts":operation.recovery.maximum_attempts,
        "maximumRecoverySeconds":operation.recovery.window_seconds,
        "evidenceSeconds":operation.recovery.evidence_seconds,"ownerExpiry":operation.enforces_expiry});
    if let Some(times) = &operation.permitted_deadline_seconds {
        v["permittedDeadlineSeconds"] = json!(times);
    }
    v
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Hook {
    provider: LocalId,
    event_type: LocalId,
    version: String,
    fields: UniqueList<ExternalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Requirement {
    Plan,
    Target,
    Build,
    ProjectVersion,
    CapabilityVersion,
    Control,
    Provider,
    ProviderDigest,
    CallerRole,
    ServiceRole,
    Operation,
    Handler,
    Settings,
    Trigger,
    Projection,
    Sequence,
    Work,
    Execution,
    Recovery,
    Expiry,
    OwnerProfile,
}

/// An unavailable check has a fixed identifier and a service-local scope.
/// Omit the provider, operation or process when the entire service is affected.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Unresolved {
    requirement: Requirement,
    scope: Scope,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    operation: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process: Option<LocalId>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
enum Scope {
    Installation,
    Provider,
    Operation,
    Process,
}

/// Minimal generated example for a local request process with no products.
pub fn example() -> Value {
    json!({
        "apiVersion":API_VERSION, "kind":KIND,"build":env!("CARGO_PKG_VERSION"),
        "installationRevision":registry_platform_config::sha256_uri(b"example"),
        "projectVersions":["v1alpha1"], "capabilities":capabilities(None, None, false),
        "providers":{}, "hooks":{}, "callerRoles":["counter-intake"],"unresolved":[]
    })
}
