// SPDX-License-Identifier: Apache-2.0
use super::*;
use crate::{Kind, Plan, Process, Step};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Status {
    NotChecked,
    Match,
    Mismatch,
    Unresolved,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Finding {
    pub requirement: Requirement,
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<String>,
    pub field: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub limit: Option<BoundedU32<0, 315360000>>,
    #[serde(rename = "required", skip_serializing_if = "Option::is_none")]
    pub required_limit: Option<BoundedU32<0, 315360000>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revision: Option<Digest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_revision: Option<Digest>,
    pub remedy: &'static str,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "TargetComparison"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Comparison {
    pub status: Status,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub build: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub installation_revision: Option<Digest>,
    pub findings: Vec<Finding>,
    pub live_checks: Vec<&'static str>,
}

const ASK: &str =
    "Not offered to this service. Ask the operator to check the grant and installed support.";
const REFRESH: &str = "Ask the operator for a current target and compare again.";
const LIMIT: &str =
    "Reduce the required work or ask the operator to review the installation ceiling.";
const SEQUENCE: &str = "Check the order of the owner calls on every route, including expiry paths.";

/// No I/O. The inputs are a checked plan and a value returned by `read`.
/// Live checks always remain the operator's responsibility, even on a match.
pub fn compare(plan: Option<&Plan>, target: Option<&Target>, requested: bool) -> Comparison {
    let mut result = Comparison {
        status: Status::NotChecked,
        build: None,
        installation_revision: None,
        findings: Vec::new(),
        live_checks: Vec::new(),
    };
    if !requested {
        return result;
    }
    result.status = Status::Match;
    result.live_checks = vec![
        "installation-revision",
        "credentials-and-grants",
        "owner-availability",
        "signed-events",
        "owner-evidence",
        "deployment-and-retention",
    ];
    if plan.is_none() {
        result.unknown(
            Requirement::Plan,
            None,
            None,
            "project",
            "Fix the project diagnostics and compare the checked plan.",
        );
    }
    let Some(target) = target else {
        result.unknown(Requirement::Target, None, None, "target", REFRESH);
        return result;
    };
    result.build = Some(target.build.clone());
    result.installation_revision = Some(target.installation_revision.clone());
    if target.build != env!("CARGO_PKG_VERSION") {
        result.unknown(
            Requirement::Build,
            None,
            None,
            "build",
            "Compare with the checker from the same build as the host.",
        );
    }
    for gap in &target.unresolved {
        let field = match (&gap.provider, &gap.operation) {
            (Some(alias), Some(name)) => format!("providers.{alias}.operations.{name}"),
            (Some(alias), None) => format!("providers.{alias}"),
            _ => "installation".into(),
        };
        result.unknown(
            gap.requirement,
            gap.process.as_deref(),
            None,
            &field,
            REFRESH,
        );
    }
    if let Some(plan) = plan {
        result.check(plan, target);
    }
    result.findings.sort_by(|a, b| {
        (&a.process, &a.step, &a.field, a.requirement).cmp(&(
            &b.process,
            &b.step,
            &b.field,
            b.requirement,
        ))
    });
    result
}

impl Comparison {
    fn unknown(
        &mut self,
        requirement: Requirement,
        process: Option<&str>,
        step: Option<&str>,
        field: &str,
        remedy: &'static str,
    ) {
        if self.status != Status::Mismatch {
            self.status = Status::Unresolved;
        }
        self.findings.push(Finding {
            requirement,
            status: Status::Unresolved,
            process: process.map(str::to_owned),
            step: step.map(str::to_owned),
            field: field.to_owned(),
            limit: None,
            required_limit: None,
            revision: None,
            required_revision: None,
            remedy,
        });
    }

    fn mismatch(
        &mut self,
        requirement: Requirement,
        process: Option<&str>,
        step: Option<&str>,
        field: &str,
        remedy: &'static str,
    ) -> &mut Finding {
        self.status = Status::Mismatch;
        self.findings.push(Finding {
            requirement,
            status: Status::Mismatch,
            process: process.map(str::to_owned),
            step: step.map(str::to_owned),
            field: field.to_owned(),
            limit: None,
            required_limit: None,
            revision: None,
            required_revision: None,
            remedy,
        });
        self.findings.last_mut().expect("finding just inserted")
    }

    fn check(&mut self, plan: &Plan, target: &Target) {
        let version = if plan.composition.is_some() {
            ProjectVersion::V1alpha2
        } else {
            ProjectVersion::V1alpha1
        };
        if !target.project_versions.contains(&version) {
            self.mismatch(
                Requirement::ProjectVersion,
                None,
                None,
                "projectVersions",
                ASK,
            );
        }
        if plan.capability_version.map_or(1, |v| v.get())
            != target.capabilities.capability_version.get()
        {
            self.mismatch(
                Requirement::CapabilityVersion,
                None,
                None,
                "capabilities.capabilityVersion",
                ASK,
            );
        }
        let providers = target
            .providers
            .iter()
            .map(|(k, p)| (k.as_str(), p))
            .collect::<BTreeMap<_, _>>();
        for (alias, contract) in &plan.contracts {
            let Some(provider) = providers.get(alias.as_str()) else {
                self.mismatch(
                    Requirement::Provider,
                    None,
                    None,
                    &format!("providers.{alias}"),
                    ASK,
                );
                continue;
            };
            if contract.provider != provider.provider {
                self.mismatch(
                    Requirement::Provider,
                    None,
                    None,
                    &format!("providers.{alias}.provider"),
                    ASK,
                );
            }
            if plan.provider_digests.get(alias).map(String::as_str)
                != Some(provider.expected_digest.as_str())
            {
                let finding = self.mismatch(
                    Requirement::ProviderDigest,
                    None,
                    None,
                    &format!("providers.{alias}.expectedDigest"),
                    "Review the current export and pin its exact bytes before comparing again.",
                );
                finding.revision = Some(provider.expected_digest.clone());
                finding.required_revision = plan
                    .provider_digests
                    .get(alias)
                    .and_then(|d| Digest::new(d).ok());
            }
        }
        let mut selected = BTreeSet::new();
        let mut events = BTreeSet::new();
        let mut actions = BTreeMap::new();
        let mut roots = 0;
        for process in plan.processes.values() {
            self.limits(plan, process, &target.capabilities);
            if plan.callable(&process.id).is_some() {
                continue;
            }
            roots += 1;
            // Each root owns one run. Compare its checked peak only once,
            // including uses in different children that can wait together.
            if let Some(peaks) = plan.operation_peaks(&process.id) {
                for (reference, &required) in peaks {
                    let Some((alias, name)) = reference.split_once('.') else {
                        continue;
                    };
                    let ceiling = providers
                        .get(alias)
                        .and_then(|p| p.operations.get(&LocalId::new(name).ok()?))
                        .and_then(|g| g.maximum_concurrent);
                    if let Some(max) = ceiling.filter(|m| required > u64::from(m.get())) {
                        let f = self.mismatch(Requirement::Execution, Some(&process.id), None,
                            &format!("providers.{alias}.operations.{name}.maximumConcurrent"),
                            "Reduce simultaneous calls to this operation or ask the operator to review the limit.");
                        f.limit = BoundedU32::new(max.get()).ok();
                        f.required_limit = u32::try_from(required)
                            .ok()
                            .and_then(|v| BoundedU32::new(v).ok());
                    }
                }
            }
            if let Some(callers) = &process.definition.callers {
                if callers.page.is_some() {
                    self.unknown(
                        Requirement::CallerRole,
                        Some(&process.id),
                        Some(&process.start),
                        "callers.page",
                        "The snapshot names roles of systems only. Ask the operator whether people can start flows here.",
                    );
                }
                for role in callers.machine.iter().flat_map(|m| m.roles.iter()) {
                    if !target.caller_roles.contains(role) {
                        self.mismatch(
                            Requirement::CallerRole,
                            Some(&process.id),
                            Some(&process.start),
                            &format!("callers.machine.roles.{role}"),
                            ASK,
                        );
                    }
                }
            }
            if let Some(start) = process
                .steps
                .get(&process.start)
                .filter(|s| s.kind == Kind::Event)
            {
                events.insert(process.id.as_str());
                self.trigger(process, start, target);
            }
            let reachable = plan
                .composition
                .as_ref()
                .and_then(|c| c.requirements.get(&process.id));
            if plan.composition.is_some() && reachable.is_none() {
                self.unknown(
                    Requirement::Plan,
                    Some(&process.id),
                    None,
                    "requirements",
                    REFRESH,
                );
            }
            for child in plan.processes.values().filter(|p| {
                p.id == process.id || reachable.is_some_and(|r| r.processes.contains(&p.id))
            }) {
                for step in child.steps.values() {
                    if let Some(control) = Control::required(step)
                        .filter(|control| !target.capabilities.controls.contains(control))
                    {
                        let name = json!(control);
                        self.mismatch(
                            Requirement::Control,
                            Some(&child.id),
                            Some(&step.id),
                            &format!(
                                "capabilities.controls.{}",
                                name.as_str().expect("control name")
                            ),
                            ASK,
                        );
                    }
                }
                let mut reviewed = BTreeMap::new();
                for step in child
                    .steps
                    .values()
                    .filter(|s| matches!(s.kind, Kind::Service | Kind::User))
                {
                    let Some((alias, name)) = step.reference.split_once('.') else {
                        self.unknown(
                            Requirement::Plan,
                            Some(&child.id),
                            Some(&step.id),
                            "operation",
                            REFRESH,
                        );
                        continue;
                    };
                    selected.insert((step.reference.as_str(), &step.settings));
                    let grant = providers
                        .get(alias)
                        .and_then(|p| p.operations.get(&LocalId::new(name).ok()?));
                    let Some(grant) = grant else {
                        self.mismatch(
                            Requirement::Operation,
                            Some(&child.id),
                            Some(&step.id),
                            &step.reference,
                            ASK,
                        );
                        continue;
                    };
                    let proc = Some(child.id.as_str());
                    let at = Some(step.id.as_str());
                    if process.definition.as_service.as_ref().is_none_or(|s| {
                        s.role != grant.role || !s.products.iter().any(|p| p.as_str() == alias)
                    }) {
                        self.mismatch(Requirement::ServiceRole, proc, at, "asService.role", ASK);
                    }
                    let Some(op) = plan.operation(step) else {
                        self.unknown(Requirement::Plan, proc, at, "operation", REFRESH);
                        continue;
                    };
                    let Some(v) = grant.variants.iter().find(|v| v.settings == step.settings)
                    else {
                        self.mismatch(Requirement::Settings, proc, at, "settings", ASK);
                        continue;
                    };
                    if v.activity != op.activity || v.handler == Handler::SimulationOnly {
                        self.mismatch(Requirement::Handler, proc, at, "handler", ASK);
                    }
                    match v.handler {
                        Handler::Unresolved => {
                            self.unknown(Requirement::OwnerProfile, proc, at, "handler", REFRESH)
                        }
                        Handler::Reviewed => {
                            reviewed.insert(step.id.as_str(), op.activity);
                        }
                        Handler::Notification
                            if child
                                .steps
                                .get(&child.start)
                                .is_none_or(|s| s.kind != Kind::Event) =>
                        {
                            self.mismatch(Requirement::Sequence, proc, at, "start", SEQUENCE);
                        }
                        _ => {}
                    }
                    self.operation_limits(child, step, op, grant, v);
                    if let Some(key) = &op.exclusive_key {
                        let occurrence = (
                            &process.id,
                            &step.reference,
                            op.native.as_ref().and_then(|n| n.action_revision.as_ref()),
                            key,
                        );
                        let action = op.settings.get("action");
                        if action.is_none()
                            || actions
                                .insert((alias, action), occurrence)
                                .is_some_and(|prior| {
                                    plan.capability_version.is_none() || prior != occurrence
                                })
                        {
                            self.mismatch(Requirement::Sequence, proc, at, "action", SEQUENCE);
                        }
                    }
                }
                if !reviewed.is_empty() {
                    self.reviewed_sequence(child, &reviewed);
                }
            }
        }
        if roots == 0 {
            self.mismatch(
                Requirement::Trigger,
                None,
                None,
                "processes",
                "Add an independently admitted process.",
            );
        }
        for id in crate::schedule::incompatible(
            plan,
            target
                .schedules
                .iter()
                .map(|(id, state)| (id.as_str(), *state)),
        ) {
            self.mismatch(
                Requirement::Trigger,
                None,
                None,
                &format!("schedules.{id}"),
                ASK,
            );
        }
        for (process, _) in target
            .hooks
            .iter()
            .filter(|(p, _)| !events.contains(p.as_str()))
        {
            self.mismatch(Requirement::Trigger, Some(process), None, "hooks", ASK);
        }
        for (alias, provider) in &target.providers {
            if !plan.contracts.contains_key(alias.as_str()) {
                self.mismatch(
                    Requirement::Provider,
                    None,
                    None,
                    &format!("providers.{alias}"),
                    ASK,
                );
            }
            for (name, grant) in &provider.operations {
                let reference = format!("{alias}.{name}");
                let used = grant
                    .variants
                    .iter()
                    .filter(|v| selected.contains(&(reference.as_str(), &v.settings)))
                    .count();
                if used == 0 || plan.capability_version.is_some() && used != grant.variants.len() {
                    self.mismatch(Requirement::Operation, None, None, &reference,
                        "Ask the operator to scope grants to exactly the operations and selections used by this service.");
                }
            }
        }
    }

    fn trigger(&mut self, process: &Process, start: &Step, target: &Target) {
        let at = Some(start.id.as_str());
        let id = Some(process.id.as_str());
        let Some(hook) = LocalId::new(&process.id)
            .ok()
            .and_then(|id| target.hooks.get(&id))
        else {
            self.mismatch(Requirement::Trigger, id, at, "hooks", ASK);
            return;
        };
        if start.reference.split_once('.')
            != Some((hook.provider.as_str(), hook.event_type.as_str()))
            || start.settings.get("version") != Some(&hook.version)
        {
            self.mismatch(Requirement::Trigger, id, at, "hooks.eventType", ASK);
        }
        if hook.fields.len() != process.input.len()
            || hook
                .fields
                .iter()
                .any(|f| !process.input.contains_key(f.as_str()))
        {
            self.mismatch(Requirement::Projection, id, at, "hooks.fields", ASK);
        }
    }

    fn limits(&mut self, plan: &Plan, p: &Process, c: &Capabilities) {
        let mut ceiling = |requirement, field: &str, value: u64, max: u32| {
            if value > u64::from(max) {
                let finding = self.mismatch(requirement, Some(&p.id), None, field, LIMIT);
                finding.limit = BoundedU32::new(max).ok();
                finding.required_limit = u32::try_from(value)
                    .ok()
                    .and_then(|v| BoundedU32::new(v).ok());
            }
        };
        if let Some(cost) = p.work {
            if let Some(w) = &c.work {
                ceiling(
                    Requirement::Work,
                    "maximumRows",
                    cost.rows,
                    w.maximum_rows.get(),
                );
                ceiling(
                    Requirement::Work,
                    "maximumPredicates",
                    cost.predicates,
                    w.maximum_predicates.get(),
                );
                ceiling(
                    Requirement::Work,
                    "maximumTables",
                    cost.tables,
                    w.maximum_tables.get(),
                );
                ceiling(
                    Requirement::Work,
                    "maximumWorkBytes",
                    cost.bytes,
                    w.maximum_work_bytes.get(),
                );
            } else {
                ceiling(Requirement::Work, "work", 1, 0);
            }
        }
        if let Some(composition) = &plan.composition {
            match (composition.bounds.get(&p.id), &c.execution) {
                (Some(b), Some(e)) => {
                    for (key, value, bound) in [
                        ("maximumDepth", b.depth, e.maximum_depth.get()),
                        ("maximumSteps", b.steps, e.maximum_steps.get()),
                        ("maximumItems", b.items, e.maximum_items.get()),
                        (
                            "maximumExecutionBytes",
                            b.bytes,
                            e.maximum_execution_bytes.get(),
                        ),
                        (
                            "maximumProofBytes",
                            b.proof_bytes,
                            e.maximum_proof_bytes.get(),
                        ),
                        ("maximumRequests", b.requests, e.maximum_requests.get()),
                        ("maximumAttempts", b.attempts, e.maximum_attempts.get()),
                        ("maximumWaits", b.waits, e.maximum_waits.get()),
                        (
                            "maximumProviderRecoverySeconds",
                            b.recovery_seconds,
                            e.maximum_provider_recovery_seconds.get(),
                        ),
                    ] {
                        ceiling(Requirement::Execution, key, value, bound);
                    }
                    // A callable shares the admitting root's deadline. The
                    // root bound already includes every reachable call.
                    if plan.callable(&p.id).is_none() {
                        ceiling(
                            Requirement::Execution,
                            "maximumRunningTimeSeconds",
                            b.duration_seconds,
                            e.maximum_running_time_seconds.get(),
                        );
                    }
                }
                (_, None) => ceiling(Requirement::Execution, "execution", 1, 0),
                (None, _) => self.unknown(Requirement::Plan, Some(&p.id), None, "bounds", REFRESH),
            }
        }
    }

    fn operation_limits(
        &mut self,
        p: &Process,
        s: &Step,
        op: &crate::Operation,
        grant: &Grant,
        v: &Variant,
    ) {
        let r = &op.recovery;
        let attempts = u64::from(r.maximum_attempts.get());
        let required = attempts * u64::from(grant.attempt_timeout_milliseconds.get())
            + (attempts - 1) * 1000 * u64::from(r.retry_delay_seconds.get());
        let required_window = required.div_ceil(1000);
        for (field, need, offered) in [
            ("maximumAttempts", attempts, v.maximum_attempts.get()),
            (
                "maximumRecoverySeconds",
                u64::from(r.window_seconds.get()),
                v.maximum_recovery_seconds.get(),
            ),
            (
                "evidenceSeconds",
                u64::from(r.evidence_seconds.get()),
                v.evidence_seconds.get(),
            ),
            (
                "attemptWindowSeconds",
                required_window,
                r.window_seconds.get(),
            ),
        ] {
            if need > u64::from(offered) {
                let finding = self.mismatch(
                    Requirement::Recovery,
                    Some(&p.id),
                    Some(&s.id),
                    field,
                    LIMIT,
                );
                finding.limit = BoundedU32::new(offered).ok();
                finding.required_limit = u32::try_from(need)
                    .ok()
                    .and_then(|v| BoundedU32::new(v).ok());
            }
        }
        if op.wait.is_none()
            && p.timers.get(&s.id).is_some_and(|t| {
                !v.owner_expiry
                    || v.permitted_deadline_seconds
                        .as_ref()
                        .is_some_and(|d| !d.iter().any(|n| u64::from(n.get()) == t.seconds))
            })
        {
            self.mismatch(
                Requirement::Expiry,
                Some(&p.id),
                Some(&s.id),
                "permittedDeadlineSeconds",
                ASK,
            );
        }
    }

    // The fixed reviewed handler requires one read before a question or
    // decision and one decision before a write on *each* structural path.
    // Saturated counts bound the work to nine states per step, including
    // the expiry edges. A merge never combines facts from different paths.
    fn reviewed_sequence(&mut self, process: &Process, selected: &BTreeMap<&str, Activity>) {
        let mut pending = vec![(&process.start, 0u8, 0u8)];
        let mut seen = BTreeSet::new();
        let mut failed = BTreeSet::new();
        while let Some((id, mut reads, mut decisions)) = pending.pop() {
            if !seen.insert((id, reads, decisions)) {
                continue;
            }
            let Some(step) = process.steps.get(id) else {
                continue;
            };
            if let Some(activity) = selected.get(id.as_str()) {
                let bad = match activity {
                    Activity::AskAnOffice | Activity::RequestDecision => reads != 1,
                    Activity::RunRegistryAction => reads != 1 || decisions != 1,
                    _ => false,
                };
                if bad && failed.insert(id) {
                    self.mismatch(
                        Requirement::Sequence,
                        Some(&process.id),
                        Some(id),
                        "sequence",
                        SEQUENCE,
                    );
                }
                match activity {
                    Activity::ReadRecord => reads = (reads + 1).min(2),
                    Activity::RequestDecision => decisions = (decisions + 1).min(2),
                    _ => {}
                }
            }
            for edge in &step.outgoing {
                if let Some(route) = process.routes.get(edge) {
                    pending.push((&route.target, reads, decisions));
                }
            }
            for event in process.events(id) {
                pending.push((event, reads, decisions));
            }
        }
    }
}
