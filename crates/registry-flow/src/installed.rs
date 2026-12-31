// SPDX-License-Identifier: Apache-2.0
//! Bind the native checked plan to a separately approved installation.

use crate::*;
use registry_flow_core as core;
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::service_roles::ServiceRoles;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// The host obtains the capability digests from the installed providers, never
/// from the authoring examples. The policy revision covers the authenticated
/// clients, issuer, scopes, destinations, keys and event projections.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Deployment {
    pub institution: String,
    pub policy_revision: String,
    pub roles: ServiceRoles,
    pub bindings: BTreeMap<String, Binding>,
    pub providers: BTreeMap<String, String>,
    pub event_sources: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub schedules: BTreeMap<String, crate::schedule::State>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Artifact {
    #[serde(default)]
    limits: Option<Value>,
    #[serde(default, rename = "scheduleRulesRevision")]
    schedule_rules_revision: Option<String>,
    deployment: Deployment,
    sources: BTreeMap<String, String>,
}

/// An exclusive action belongs to its installed owner. Connection aliases,
/// start IDs and source schema versions cannot grant additional ownership.
#[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "camelCase")]
pub struct ExclusiveTarget {
    pub trigger: String,
    pub provider: String,
    pub action: String,
    #[serde(skip)]
    pub destination: String,
    pub business_key: String,
}

pub struct InstalledPlan {
    exclusive: BTreeSet<ExclusiveTarget>,
    package: Package,
    checked: core::Plan,
    event_sources: BTreeMap<String, String>,
    pub(crate) schedules: BTreeMap<String, crate::schedule::State>,
}

// Offline diagnostics can contain project paths and example witnesses.
fn incompatible_project(_private_diagnostics: Vec<core::Diagnostic>) -> Error {
    Error::Incompatible
}

pub(crate) fn incompatible_projection(private_diagnostic: core::Diagnostic) -> Error {
    drop(private_diagnostic);
    Error::Incompatible
}

pub(crate) fn invalid_projection(private_diagnostic: core::Diagnostic) -> Error {
    drop(private_diagnostic);
    Error::Invalid
}

fn check_binding(op: &core::Operation, b: &Binding, timed: bool) -> Result<()> {
    use core::Activity::*;
    let kind = match op.activity {
        ReadRecord | CheckEvidence | CheckCredentialStatus | AwaitProposal => Kind::Read,
        CallExternal | HttpRequest if op.recovery.method == core::Method::Read => Kind::Read,
        AskAnOffice => Kind::Answer,
        RequestDecision => Kind::Review,
        RunRegistryAction if op.exclusive_key.is_some() => Kind::Exclusive,
        NotifyASystem | SendMessage => Kind::Notification,
        _ => Kind::Other,
    };
    let recovery = &op.recovery;
    if b.kind != kind
        || timed && !b.owner_expiry && op.wait.is_none()
        || b.owner_expiry && !op.enforces_expiry
        || b.business_uniqueness != (recovery.protection == core::Protection::BusinessKey)
        || i64::from(recovery.maximum_attempts.get()) != i64::from(b.maximum_attempts)
        || i64::from(recovery.retry_delay_seconds.get()) != b.retry_delay_seconds
        || i64::from(recovery.window_seconds.get()) != b.recovery_seconds
        || i64::from(recovery.evidence_seconds.get()) != b.receipt_seconds
    {
        return Err(Error::Incompatible);
    }
    b.policy()?;
    Ok(())
}

impl InstalledPlan {
    /// Resolve service authority against the same immutable plan as the worker.
    pub fn checked(&self) -> &core::Plan {
        &self.checked
    }

    pub fn verify(
        directory: impl AsRef<Path>,
        approved_digest: &str,
        deployment: Deployment,
    ) -> Result<Self> {
        let project = core::verify(directory, approved_digest).map_err(incompatible_project)?;
        Self::assemble(project, approved_digest, deployment)
    }

    pub(crate) fn subscriptions(&self) -> Result<Vec<(&str, &str, &str)>> {
        let mut subscriptions = Vec::new();
        for (trigger, source) in &self.event_sources {
            let process = &self.checked.processes[trigger];
            let (_, event) = process.steps[&process.start]
                .reference
                .split_once('.')
                .ok_or(Error::Incompatible)?;
            subscriptions.push((trigger.as_str(), source.as_str(), event));
        }
        Ok(subscriptions)
    }

    pub fn exclusive_targets(&self) -> &BTreeSet<ExclusiveTarget> {
        &self.exclusive
    }

    /// Rebuild from the exact byte inventory before reserving responsibility.
    /// A freshly computed binding hash alone cannot attest to a changed plan.
    pub(crate) fn restore(package: &Package) -> Result<Self> {
        let archive: Artifact = serde_json::from_slice(&package.bytes)
            .map_err(|_may_quote_package_bytes| Error::Incompatible)?;
        let files = archive
            .sources
            .into_iter()
            .map(|(name, source)| (name, source.into_bytes()))
            .collect();
        let project = core::load_sources(files).map_err(incompatible_project)?;
        if archive.limits
            != project
                .plan
                .composition
                .as_ref()
                .map(|_| json!(core::Bounds::LIMITS))
        {
            return Err(Error::Incompatible);
        }
        let project = project
            .with_schedule_rules(archive.schedule_rules_revision)
            .and_then(|project| project.match_digest(&package.package_digest))
            .map_err(incompatible_project)?;
        if !project.test().diagnostics.is_empty() {
            return Err(Error::Incompatible);
        }
        let verified = Self::assemble(project, &package.package_digest, archive.deployment)?;
        if &verified.package != package {
            return Err(Error::Incompatible);
        }
        Ok(verified)
    }

    fn assemble(
        project: core::Project,
        approved_digest: &str,
        deployment: Deployment,
    ) -> Result<Self> {
        let plan = &project.plan;
        plan.check_installation(&deployment.roles, &deployment.providers)
            .map_err(|_private_installation_diagnostic| Error::Denied)?;
        if deployment.institution.is_empty()
            || deployment.policy_revision.is_empty()
            || deployment.providers.len() != plan.provider_digests.len()
        {
            return Err(Error::Incompatible);
        }
        if !core::schedule::incompatible(
            plan,
            deployment
                .schedules
                .iter()
                .map(|(id, state)| (id.as_str(), *state)),
        )
        .is_empty()
        {
            return Err(Error::Denied);
        }
        let mut exclusive = BTreeSet::new();
        let mut actions = BTreeMap::new();
        let mut destinations = BTreeMap::new();
        let mut operations = BTreeSet::new();
        let mut events = BTreeSet::new();
        if plan
            .processes
            .values()
            .all(|p| plan.callable(&p.id).is_some())
        {
            return Err(Error::Incompatible);
        }
        for root in plan
            .processes
            .values()
            .filter(|p| plan.callable(&p.id).is_none())
        {
            let reachable = plan
                .composition
                .as_ref()
                .map(|c| &c.requirements[&root.id].processes);
            for process in plan
                .processes
                .values()
                .filter(|p| reachable.map_or(p.id == root.id, |r| r.contains(&p.id)))
            {
                if process.steps[&process.start].kind == core::Kind::Event {
                    if deployment
                        .event_sources
                        .get(&process.id)
                        .is_none_or(String::is_empty)
                    {
                        return Err(Error::Incompatible);
                    }
                    events.insert(&process.id);
                }
                for step in process
                    .steps
                    .values()
                    .filter(|s| matches!(s.kind, core::Kind::User | core::Kind::Service))
                {
                    let op = plan.operation(step).ok_or(Error::Incompatible)?;
                    let binding = deployment
                        .bindings
                        .get(&step.reference)
                        .ok_or(Error::Incompatible)?;
                    let service = root.definition.as_service.as_ref().ok_or(Error::Denied)?;
                    if service.role.as_str() != binding.role {
                        return Err(Error::Denied);
                    }
                    check_binding(op, binding, process.timers.contains_key(&step.id))?;
                    if let Some(key) = &op.exclusive_key {
                        let (alias, _) =
                            step.reference.split_once('.').ok_or(Error::Incompatible)?;
                        let owner = &plan.contracts[alias].provider;
                        let action = op
                            .settings
                            .get("action")
                            .filter(|id| !id.is_empty())
                            .ok_or(Error::Incompatible)?;
                        // Two projections can select different checked origins of the
                        // same native action. Its ownership spans all projections.
                        let definition = op
                            .native
                            .as_ref()
                            .and_then(|pin| pin.action_revision.as_ref());
                        let occurrence = (&root.id, &step.reference, definition, key);
                        let previous = actions.insert((owner, action), occurrence);
                        let destination =
                            destinations.insert((&binding.destination, action), occurrence);
                        if binding.kind != Kind::Exclusive
                            || previous != destination
                            || previous.is_some_and(|prior| {
                                plan.capability_version.is_none() || prior != occurrence
                            })
                        {
                            return Err(Error::Incompatible);
                        }
                        exclusive.insert(ExclusiveTarget {
                            trigger: root.id.clone(),
                            provider: owner.clone(),
                            action: action.clone(),
                            destination: binding.destination.clone(),
                            business_key: key.clone(),
                        });
                    }
                    operations.insert(&step.reference);
                }
            }
        }
        if deployment.bindings.len() != operations.len()
            || deployment.event_sources.len() != events.len()
        {
            return Err(Error::Incompatible);
        }
        // Keep the exact verified UTF-8 bytes even if the package directory
        // changes after activation. All replays use the same core plan.
        let sources = project
            .sources()
            .iter()
            .map(|(k, v)| {
                Ok((
                    k,
                    std::str::from_utf8(v).map_err(|_source_not_utf8| Error::Invalid)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut archive = json!({"deployment":deployment,"sources":sources});
        if plan.composition.is_some() {
            archive["limits"] = json!(core::Bounds::LIMITS);
        }
        if let Some(rules) = plan.schedule_rules() {
            archive["scheduleRulesRevision"] = json!(rules);
        }
        let bytes = canonicalize_json(&archive).map_err(Error::invalid_canonical_input)?;
        Ok(Self {
            exclusive,
            package: Package {
                institution: deployment.institution,
                project: plan.project.id.to_string(),
                version: plan.project.version.clone(),
                package_digest: approved_digest.to_owned(),
                bytes,
                bindings: deployment.bindings,
            },
            checked: project.plan,
            event_sources: deployment.event_sources,
            schedules: deployment.schedules,
        })
    }
}

impl Plan for InstalledPlan {
    fn interpreter_version(&self) -> &'static str {
        if self.checked.composition.is_some() {
            INTERPRETER_VERSION_V2
        } else {
            INTERPRETER_VERSION
        }
    }
    fn execution(&self) -> Option<&core::Plan> {
        self.checked.composition.as_ref().map(|_| &self.checked)
    }
    fn subsequent_business_keys(
        &self,
        trigger: &str,
        step: &str,
        input: &Value,
    ) -> Result<Vec<(String, String)>> {
        let mut identities = Vec::new();
        if self.checked.capability_version.is_none() {
            return Ok(identities);
        }
        let process = self.checked.processes.get(trigger).ok_or(Error::Invalid)?;
        let mut current = process.steps.get(step).ok_or(Error::Invalid)?;
        let selected = self.checked.operation(current).ok_or(Error::Invalid)?;
        let Some(key) = &selected.exclusive_key else {
            return Ok(identities);
        };
        // Do not anticipate a conditional branch, a timeout or data that
        // belongs to a future reply. Verification binds the reference and
        // action to one destination, definition and key within this process.
        for _ in 0..process.steps.len() {
            let [edge] = current.outgoing.as_slice() else {
                break;
            };
            let route = &process.routes[edge];
            if route.condition.is_some() || process.events(&current.id).next().is_some() {
                break;
            }
            let next = &process.steps[&route.target];
            if next.reference != current.reference {
                break;
            }
            let operation = self.checked.operation(next).ok_or(Error::Invalid)?;
            if operation.settings.get("action") != selected.settings.get("action")
                || operation.exclusive_key.as_ref() != Some(key)
            {
                break;
            }
            let Some(core::Mapping::From(path)) = next.inputs.get(key) else {
                break;
            };
            let Some((origin, field)) = process
                .direct_source(path)
                .and_then(|path| path.split_once('.'))
            else {
                break;
            };
            let start = if process.steps[&process.start].kind == core::Kind::Callable {
                "start"
            } else {
                &process.start
            };
            if origin != start {
                break;
            }
            let Some(value) = input.get(field).filter(|v| !v.is_null()) else {
                break;
            };
            identities.push((next.id.clone(), crate::model::digest(value)?));
            current = next;
        }
        Ok(identities)
    }

    fn stores_document(&self, trigger: &str, step: &str) -> bool {
        self.checked
            .processes
            .get(trigger)
            .and_then(|process| process.steps.get(step))
            .and_then(|step| self.checked.operation(step))
            .is_some_and(|op| op.activity == core::Activity::StoreDocument)
    }

    fn package(&self) -> &Package {
        &self.package
    }

    fn needs_person(&self, trigger: &str) -> bool {
        self.checked.needs_person(trigger)
    }

    fn uses_legacy_document_start(&self) -> bool {
        self.checked.capability_version.is_none()
    }

    fn authorize(&self, trigger: &str, role: &str) -> Result<()> {
        let p = self.checked.processes.get(trigger).ok_or(Error::Denied)?;
        let granted = match p.steps[&p.start].kind {
            core::Kind::Request => self.checked.admits_machine_role(trigger, role),
            core::Kind::Event => self
                .event_sources
                .get(trigger)
                .is_some_and(|s| role.strip_prefix("source:") == Some(s.as_str())),
            _ => false,
        };
        if !granted {
            return Err(Error::Denied);
        }
        Ok(())
    }

    fn page(&self, trigger: &str) -> Option<&core::Page> {
        let process = self.checked.processes.get(trigger)?;
        process.definition.callers.as_ref()?.page.as_ref()
    }

    fn validate_admission(&self, trigger: &str, role: &str, input: &Value) -> Result<()> {
        self.authorize(trigger, role)?;
        self.validate_input(trigger, input)
    }

    fn validate_input(&self, trigger: &str, input: &Value) -> Result<()> {
        if let Some(plan) = self.execution() {
            return plan
                .begin("admission", trigger, input, 0)
                .map(|_| ())
                .map_err(invalid_projection);
        }
        self.checked
            .advance(trigger, input, &BTreeMap::new())
            .map_err(invalid_projection)?;
        Ok(())
    }

    fn refused_input_field(&self, trigger: &str, input: &Value) -> Option<String> {
        self.checked.refused_input_field(trigger, input)
    }

    fn advance(
        &self,
        trigger: &str,
        input: &Value,
        replies: &BTreeMap<String, Value>,
    ) -> Result<Advance> {
        let progress = self
            .checked
            .advance(trigger, input, replies)
            .map_err(invalid_projection)?;
        match (progress.next, progress.end) {
            (Some(c), None) => {
                let call = self
                    .checked
                    .invocation(trigger, &c)
                    .map_err(invalid_projection)?;
                let mut protected = json!({});
                if self.checked.capability_version.is_some() {
                    let step = &self.checked.processes[trigger].steps[&c.step];
                    let op = self.checked.operation(step).ok_or(Error::Invalid)?;
                    protected["roles"] = json!(step.roles);
                    protected["rules"] = json!(progress.rule);
                    if let Some(key) = &op.exclusive_key {
                        let (alias, _) = step.reference.split_once('.').ok_or(Error::Invalid)?;
                        let value = c
                            .values
                            .get(key)
                            .filter(|v| !v.is_null())
                            .ok_or(Error::Invalid)?;
                        protected["business"] = json!({"provider":self.checked.contracts[alias].provider,
                            "action":op.settings.get("action").ok_or(Error::Invalid)?,
                            "key":crate::model::digest(value)?});
                    }
                }
                if let Some(initiator) = c.initiator {
                    protected["initiator"] = json!(initiator);
                }
                // Replay gives the actual route, including the pending call.
                // Keep the first use of a policy on its original identity.
                let mut seen = BTreeSet::new();
                let mut repeated = Vec::new();
                for prior in &progress.calls {
                    if let Some(policy) = &prior.policy {
                        if !seen.insert((&prior.operation, policy)) {
                            repeated.push(&prior.step);
                        }
                    }
                }
                if !repeated.is_empty() {
                    protected["repeated"] = json!(repeated);
                }
                Ok(Advance::Call(Call {
                    step: c.step,
                    operation: c.operation,
                    call,
                    protected,
                    deadline_seconds: c
                        .deadline_seconds
                        .map(i64::try_from)
                        .transpose()
                        .map_err(|_deadline_overflow| Error::Invalid)?,
                }))
            }
            (None, Some(outcome)) => Ok(Advance::End {
                outcome,
                output: progress.output,
            }),
            _ => Err(Error::Invalid),
        }
    }
}

/// A standalone installation can only run processes with no product calls.
pub struct Standalone;
#[async_trait::async_trait]
impl Owner for Standalone {
    async fn permits(&self, _: &Invocation) -> bool {
        false
    }
    async fn observe(&self, _: &Invocation, _: Mode, _: Option<&Acceptance>) -> Observation {
        Observation::Denied
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{deployment, permit, permit_project};

    /// The check refuses two flows with one register action before a package
    /// exists. The installation must not depend on it.
    #[test]
    fn two_flows_with_one_register_action_are_refused_without_the_check() {
        let installed = |second_writes: bool| {
            let mut project =
                permit_project("1", "event_permits", "permit_issue", "register", false).unwrap();
            let mut second = project.plan.processes["permit_issue"].clone();
            second.id = "competing".into();
            if !second_writes {
                second.steps.remove("issue").unwrap();
            }
            let composition = project.plan.composition.as_mut().unwrap();
            let mut required = composition.requirements["permit_issue"].clone();
            required.processes = [second.id.clone()].into();
            composition.requirements.insert(second.id.clone(), required);
            project.plan.processes.insert(second.id.clone(), second);
            let approved = deployment(&project.plan);
            InstalledPlan::assemble(project, "digest", approved)
        };
        // A second flow without the action changes nothing for the first.
        let alone = permit("1", "event_permits", "permit_issue", "register").unwrap();
        assert!(installed(false).unwrap().exclusive == alone.exclusive);
        assert!(matches!(installed(true), Err(Error::Incompatible)));
    }
}
