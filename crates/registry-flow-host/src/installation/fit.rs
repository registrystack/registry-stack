// SPDX-License-Identifier: Apache-2.0
//! Whether an installation fits the package it serves. Startup and the
//! offline check word a refusal from the same finding. A finding names
//! settings, digests and provider identities, never a secret or its value.
use super::{Installation, ENVELOPE};
use registry_flow::{
    cli::Findings,
    runtime::{self, startup_diagnostic, RuntimeConfig},
};
use registry_flow_core::{FlowProvider, Kind, Plan, Work};
use registry_platform_config::{
    self as cfg,
    service_roles::{read_service_roles, ReadRolesError, ServiceRoles},
};
use registry_platform_posture::DeclaredPosture;
use registry_platform_yaml::{Diagnostic, Severity};
use std::path::Path;

fn misfit(
    code: &str,
    pointer: impl Into<String>,
    message: impl Into<String>,
    action: impl Into<String>,
) -> Diagnostic {
    let mut problem = Diagnostic::error(
        format!("flow.installation.{code}"),
        pointer,
        message,
        action,
    );
    problem.artifact = Some(ENVELOPE.kind.to_owned());
    problem
}

impl Installation {
    /// The first way in which this installation differs from `plan` in its
    /// capability version, work limits or set of providers.
    pub(super) fn plan_misfit(&self, plan: &Plan) -> Option<Diagnostic> {
        self.capability_misfit(plan.capability_version.is_some(), "The package")
            .or_else(|| self.work_misfit(plan))
            .or_else(|| self.provider_misfit(plan))
    }

    /// The same difference for one provider contract, which startup opens
    /// before it opens the package.
    pub(crate) fn contract_misfit(&self, contract: &FlowProvider) -> Option<Diagnostic> {
        self.capability_misfit(
            contract.capability_version.is_some(),
            &format!("The contract of {}", contract.provider),
        )
    }

    fn capability_misfit(&self, required: bool, owner: &str) -> Option<Diagnostic> {
        match (self.capability_version.is_some(), required) {
            (false, true) => Some(misfit(
                "capability-version",
                "",
                format!("{owner} needs capabilityVersion 2, which this installation does not declare."),
                "Write capabilityVersion: 2, and declare the approved variants under each operation.",
            )),
            (true, false) => Some(misfit(
                "capability-version",
                "/capabilityVersion",
                format!("{owner} was made without the capabilityVersion 2 that this installation declares."),
                "Install a package and provider contracts that declare capabilityVersion: 2, or use a v1alpha1 installation without capabilityVersion.",
            )),
            _ => None,
        }
    }

    fn work_misfit(&self, plan: &Plan) -> Option<Diagnostic> {
        let mut needed = Work::default();
        for cost in plan.processes.values().filter_map(|process| process.work) {
            needed = Work {
                rows: needed.rows.max(cost.rows),
                predicates: needed.predicates.max(cost.predicates),
                tables: needed.tables.max(cost.tables),
                bytes: needed.bytes.max(cost.bytes),
            };
        }
        if needed == Work::default() {
            return None;
        }
        let (pointer, message) = match &self.work_limits {
            None => (
                "",
                "The package has steps that need workLimits, which this installation does not declare."
                    .to_owned(),
            ),
            Some(limits) => {
                let limits = limits.budget();
                let low: Vec<&str> = [
                    ("rows", needed.rows > limits.rows),
                    ("predicates", needed.predicates > limits.predicates),
                    ("tables", needed.tables > limits.tables),
                    ("bytes", needed.bytes > limits.bytes),
                ]
                .into_iter()
                .filter_map(|(name, low)| low.then_some(name))
                .collect();
                if low.is_empty() {
                    return None;
                }
                (
                    "/workLimits",
                    format!(
                        "workLimits is lower than the package needs for {}.",
                        low.join(", ")
                    ),
                )
            }
        };
        // Each limit is at least 1, also where the package needs none.
        Some(misfit(
            "work-limits",
            pointer,
            message,
            format!(
                "Write workLimits: {{rows: {}, predicates: {}, tables: {}, bytes: {}}}, or higher limits.",
                needed.rows.max(1),
                needed.predicates.max(1),
                needed.tables.max(1),
                needed.bytes.max(1)
            ),
        ))
    }

    fn provider_misfit(&self, plan: &Plan) -> Option<Diagnostic> {
        let missing: Vec<String> = plan
            .contracts
            .iter()
            .filter(|(alias, _)| !self.providers.keys().any(|id| id.as_str() == *alias))
            .map(|(alias, contract)| format!("{alias} ({})", contract.provider))
            .collect();
        if !missing.is_empty() {
            return Some(misfit(
                "missing-provider",
                "/providers",
                format!(
                    "The package uses providers that this installation does not declare: {}.",
                    missing.join(", ")
                ),
                "Declare each one under providers by the name the package uses, with its approved contract and operations.",
            ));
        }
        self.providers.iter().find_map(|(alias, provider)| {
            match plan.contracts.get(alias.as_str()) {
                None => Some(misfit(
                    "unused-provider",
                    format!("/providers/{alias}"),
                    format!("The package has no provider named {alias}."),
                    format!("Remove {alias} from providers, or install the package that uses it."),
                )),
                Some(contract) if contract.provider != provider.provider.as_str() => Some(misfit(
                    "other-provider",
                    format!("/providers/{alias}/provider"),
                    format!("The package was built with another provider for {alias}."),
                    format!(
                        "Write provider: {}, or install a package built for this provider.",
                        contract.provider
                    ),
                )),
                Some(_) => None,
            }
        })
    }

    /// The first provider whose contract in the package is not the one
    /// approved here.
    pub(super) fn approval_misfit(&self, plan: &Plan) -> Option<Diagnostic> {
        let (alias, _) = self.providers.iter().find(|(alias, provider)| {
            plan.provider_digests
                .get(alias.as_str())
                .is_none_or(|digest| digest != provider.expected_digest.as_str())
        })?;
        Some(misfit(
            "other-contract",
            format!("/providers/{alias}/expectedDigest"),
            format!("The package was built with another contract of {alias} than the one approved here."),
            "Build the package again with the approved contract, or get the contract in the package approved and write its digest.",
        ))
    }

    /// The first difference between the hooks and the processes that start
    /// on an event.
    pub(super) fn hook_misfit(&self, plan: &Plan) -> Option<Diagnostic> {
        for (id, hook) in &self.hooks {
            let at = format!("/hooks/{id}");
            let started = plan.processes.get(id.as_str()).and_then(|process| {
                let start = &process.steps[&process.start];
                let (alias, event) = start.reference.split_once('.')?;
                (start.kind == Kind::Event).then_some((process, alias, event))
            });
            let Some((process, alias, event)) = started else {
                return Some(misfit(
                    "unused-hook",
                    at,
                    format!("The package has no process {id} that starts on an event."),
                    "Name the hook after the process that its event starts, or remove the hook.",
                ));
            };
            if alias != hook.provider.as_str() {
                return Some(misfit(
                    "hook-provider",
                    format!("{at}/provider"),
                    format!("Process {id} starts on an event of another provider."),
                    format!("Write provider: {alias}."),
                ));
            }
            let Ok(declared) = hook.event() else {
                return Some(misfit(
                    "hook-event",
                    format!("{at}/eventType"),
                    "objectType, eventType and actionId do not fit together.",
                    "For a proposal write objectType: proposal, an actionId and an eventType that starts with `proposal.`. For any other object omit actionId.",
                ));
            };
            if declared != event {
                let prefix = if hook.action_id.is_some() {
                    "proposal."
                } else {
                    ""
                };
                return Some(misfit(
                    "hook-event",
                    format!("{at}/eventType"),
                    format!("Process {id} starts on another event."),
                    format!("Write eventType: {prefix}{event}."),
                ));
            }
            if !hook
                .projection
                .keys()
                .map(|field| field.as_str())
                .eq(process.input.keys().map(String::as_str))
            {
                let inputs: Vec<&str> = process.input.keys().map(String::as_str).collect();
                return Some(misfit(
                    "hook-projection",
                    format!("{at}/projection"),
                    format!("The projection does not give exactly the inputs of process {id}."),
                    format!(
                        "Give a source for each of these fields and no other: {}.",
                        inputs.join(", ")
                    ),
                ));
            }
        }
        // A process that another one calls is not started by its own event.
        plan.processes
            .values()
            .filter(|process| plan.callable(&process.id).is_none())
            .find_map(|process| {
                let start = &process.steps[&process.start];
                let (alias, event) = start.reference.split_once('.')?;
                (start.kind == Kind::Event
                    && !self.hooks.keys().any(|id| id.as_str() == process.id))
                .then(|| {
                    misfit(
                        "missing-hook",
                        "/hooks",
                        format!(
                            "Process {} starts on the event {event} of {alias}, and no hook receives it.",
                            process.id
                        ),
                        format!("Add a hook named {} for this event.", process.id),
                    )
                })
            })
    }
}

impl Installation {
    /// Why the package that `runtime` names does not fit this installation,
    /// as startup prints it. Loading the runtime refuses some differences
    /// before it can compare the installation itself.
    pub(crate) fn startup_misfit(
        &self,
        path: &Path,
        runtime: &Path,
        posture: DeclaredPosture,
    ) -> Option<Diagnostic> {
        let file = runtime::inspect(runtime, posture, true);
        let (plan, roles) = match open_package(&file, &file.loaded.as_ref()?.config) {
            Ok(opened) => opened,
            Err(problem) => return Some(startup_diagnostic(runtime, *problem)),
        };
        let mut found = None;
        self.validate_deployment(&plan, &roles, false, &mut found)
            .err()?;
        found.map(|problem| startup_diagnostic(path, problem))
    }
}

/// Check the installation file. With `runtime`, also check that file and
/// compare the installation with the package it names. Neither needs a secret.
pub fn check_files(
    installation: &Path,
    runtime: Option<&Path>,
    posture: DeclaredPosture,
    environment: bool,
) -> Findings {
    let site = Installation::check_offline(installation, posture, environment);
    let Some(runtime) = runtime else {
        return Findings {
            report: site.report_with(ENVELOPE.kind, []),
            unavailable: site.unavailable,
            note: Some("The package was not compared with this installation. To compare it, add --runtime FILE before check."),
            package_compared: Some(false),
        };
    };
    let file = runtime::inspect(runtime, posture, environment);
    let mut in_installation = Vec::new();
    let mut in_runtime = runtime::check(&file);
    let refused = site
        .diagnostics
        .iter()
        .any(|found| found.severity == Severity::Error)
        || in_runtime
            .iter()
            .any(|found| found.path.starts_with("/package") || found.path == "/service");
    let mut compared = false;
    let note = match (&site.loaded, &file.loaded) {
        (Some(installed), Some(configured)) if !refused => {
            if site.defers_within("")
                || file.defers_within("/package")
                || file.defers("/service")
            {
                let mut skipped = site.error_at(
                    ENVELOPE.kind,
                    "flow.installation.not-compared",
                    "",
                    "The package was not compared with this installation, because one of the two files takes a value from the environment.",
                    "Check again with --environment, where those variables are set.",
                );
                skipped.severity = Severity::Warning;
                in_installation.push(skipped);
            } else {
                match open_package(&file, &configured.config) {
                    Ok((plan, roles)) => {
                        compared = true;
                        in_installation.extend(refusal(&site, &installed.config, &plan, &roles));
                    }
                    Err(problem) => in_runtime.push(*problem),
                }
            }
            None
        }
        _ => Some("The package was not compared with this installation. Correct the problems above and check again."),
    };
    let mut report = site.report_with(ENVELOPE.kind, in_installation);
    report.extend(file.report_with(runtime::ENVELOPE.kind, in_runtime));
    Findings {
        report,
        unavailable: site.unavailable || file.unavailable,
        note,
        package_compared: Some(compared),
    }
}

fn open_package(
    file: &cfg::RuntimeFileCheck<RuntimeConfig>,
    config: &RuntimeConfig,
) -> Result<(Plan, ServiceRoles), Box<Diagnostic>> {
    let package = config.package();
    let digest = package.expected_digest.as_deref().unwrap_or_default();
    let project = registry_flow_core::verify(&package.root, digest).map_err(|_unnamed_mismatch| {
        file.error_at(
            runtime::ENVELOPE.kind,
            "flow.runtime.package-mismatch",
            "/package/root",
            "package.root does not hold an unchanged package with the digest in package.expectedDigest",
            "Name the directory that flow build wrote, and write the approved digest of that package.",
        )
    })?;
    let roles = read_service_roles(config.service()).map_err(|error| {
        let message = match error {
            ReadRolesError::Io(_) => "service names a file that cannot be read",
            ReadRolesError::Invalid(_) => "service names a file whose roles are not valid",
        };
        file.error_at(
            runtime::ENVELOPE.kind,
            "flow.runtime.service-invalid",
            "/service",
            message,
            "Name the service definition, and check it with rstack service check.",
        )
    })?;
    Ok((project.plan, roles))
}

fn refusal(
    site: &cfg::RuntimeFileCheck<Installation>,
    installation: &Installation,
    plan: &Plan,
    roles: &ServiceRoles,
) -> Option<Diagnostic> {
    let mut found = None;
    let error = installation
        .validate_deployment(plan, roles, false, &mut found)
        .err()?;
    Some(match found {
        Some(found) => site.error_at(
            ENVELOPE.kind,
            &found.code,
            &found.path,
            found.message,
            found.suggested_action,
        ),
        None => site.error_at(
            ENVELOPE.kind,
            "flow.installation.refused",
            "",
            format!("Startup refuses this installation for the package with {error}."),
            "Write a snapshot with flow-host catalogue --for-check, and compare the project with it: flow check PROJECT --target FILE.",
        ),
    })
}
