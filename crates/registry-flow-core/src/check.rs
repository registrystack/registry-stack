// SPDX-License-Identifier: Apache-2.0
//! Static checking over the acyclic procedure. Exclusive merges retain
//! common fields. Matched parallel joins collect all guaranteed arm fields.
use crate::{
    fields::{field_name, local, qualified, selection},
    problem, words, Activity, Basis, Checked, Diagnostic, Field, Fields, FlowProvider, Index, Kind,
    Mapping, Method, Operation, Origin, Plan, Process, Protection, Step, Type,
};
use registry_platform_config::{
    identity_facts::{ActorKind, IdentityFacts},
    service_roles::{assign_roles, derive_roles, RoleAuthority, ServiceRoles},
};
use registry_platform_yaml::{LocalId, UniqueList};
use std::collections::{BTreeSet, VecDeque};

fn invalid(at: &str, message: &str, fix: &str) -> Diagnostic {
    problem("mapping.invalid", at, message, fix)
}
fn graph(at: &str, message: &str, fix: &str) -> Diagnostic {
    problem("route.invalid", at, message, fix)
}
fn origin_error(at: &str, message: &str, fix: &str) -> Diagnostic {
    problem("mapping.origin", at, message, fix)
}
fn missing(at: &str, message: &str, fix: &str) -> Diagnostic {
    problem("operation.unavailable", at, message, fix)
}
/// An owner writes a contract. The author of a flow can only replace it.
fn contract(operation: &str) -> Diagnostic {
    let what = if operation.is_empty() {
        "This contract".to_owned()
    } else {
        format!("The contract of the operation \"{operation}\"")
    };
    missing(
        operation,
        &format!("{what} is incomplete or contradicts itself."),
        "Export the contract again from the product that owns it, and do not change it by hand.",
    )
}
/// The installation decides about service roles and accounts, not the flow.
fn unassigned(process: &str) -> Diagnostic {
    missing(
        process,
        "The installation gives this process no service role that covers its products.",
        "Ask the operator to assign the roles that flow.yaml names under callers and asService.",
    )
}

fn valid_fields(fields: &Fields, v2: bool, source: bool) -> bool {
    fields.len() <= 128
        && fields.iter().all(|(k, f)| {
            field_name(k)
                && f.contract_field(v2, source)
                && f.on
                    .iter()
                    .all(|c| fields.get("status").is_some_and(|s| s.codes.contains(c)))
        })
}

fn valid_settings(settings: &crate::Settings) -> bool {
    settings
        .iter()
        .all(|(name, v)| crate::model::CALL_SETTINGS.contains(&name.as_str()) && selection(v))
}

fn valid_origin(o: &Origin, depth: usize) -> bool {
    if depth > 16
        || o.basis
            .is_some_and(|b| b != Basis::Proposed || o.provider.is_none() || o.code.is_some())
        || !field_name(&o.field)
        || o.code.is_some() && o.provider.is_none()
        || !valid_settings(&o.settings)
        || o.alternative_settings.as_ref().is_some_and(|choices| {
            o.provider.is_none()
                || choices.is_empty()
                || choices.len() >= 128
                || choices.iter().any(|choice| {
                    !valid_settings(choice)
                        || choice == &o.settings
                        || !choice.keys().eq(o.settings.keys())
                })
        })
        || o.inputs.len() > 128
        || !o
            .inputs
            .iter()
            .all(|(k, v)| field_name(k) && valid_origin(v, depth + 1))
    {
        return false;
    }
    match (o.start, &o.trigger, &o.provider, &o.operation, &o.decision) {
        (true, source, None, None, None) => {
            o.settings.is_empty()
                && o.inputs.is_empty()
                && source.as_ref().is_none_or(|t| {
                    qualified(&t.provider)
                        && selection(&t.version)
                        && t.event.is_some() != t.request.is_some()
                })
        }
        (false, None, Some(provider), Some(_), None) => qualified(provider),
        (false, None, None, None, Some(_)) => o.settings.is_empty(),
        _ => false,
    }
}

fn valid_answer(op: &Operation, versioned: bool) -> bool {
    if versioned {
        // The owner projection binds the exact result codes and disclosure.
        return op.correlates.iter().any(|(out, input)| {
            op.origins.contains_key(input)
                && op
                    .inputs
                    .get(input)
                    .is_some_and(|f| f.kind == Type::Reference && f.basis == Basis::Confirmed)
                && op
                    .outputs
                    .get(out)
                    .is_some_and(|f| f.kind == Type::Reference && !f.optional)
        }) && op.outputs.values().all(|f| f.basis == Basis::Confirmed);
    }
    let reference =
        |field: &Field| field.kind == Type::Reference && !field.optional && field.on.is_empty();
    op.inputs.get("subject").is_some_and(reference)
        && op.origins.contains_key("subject")
        && op.outputs.get("subject").is_some_and(reference)
        && op.correlates.get("subject").is_some_and(|k| k == "subject")
        && op.outputs.iter().all(|(name, f)| {
            f.basis == Basis::Confirmed
                && match name.as_str() {
                    "subject" | "status" => true,
                    "completedAt" => f.kind == Type::Instant,
                    _ => f.on.len() == 1 && f.on[0].as_str() == "answered",
                }
        })
        && op.outputs.get("status").is_some_and(|status| {
            status.codes.iter().any(|v| v.as_str() == "answered")
                && status.codes.iter().all(|v| {
                    matches!(
                        v.as_str(),
                        "answered" | "unable" | "superseded" | "withdrawn"
                    )
                })
        })
}

fn extended(f: &Field) -> bool {
    f.kind == Type::Collection || f.resource.is_some()
}
fn extended_origin(o: &Origin) -> bool {
    o.basis.is_some() || o.inputs.values().any(extended_origin)
}
pub(crate) fn check_provider(provider: &FlowProvider, v2: bool) -> Checked<()> {
    if !selection(&provider.version)
        || provider.events.len() + provider.requests.len() + provider.operations.len() > 512
    {
        return Err(contract(""));
    }
    for (name, t) in provider.events.iter().chain(provider.requests.iter()) {
        if !local(name)
            || !selection(&t.version)
            || !valid_fields(&t.fields, v2, true)
            || t.fields.values().any(|f| {
                f.kind == Type::Collection && f.identity.is_none()
                    || extended(f) && provider.capability_version.is_none()
            })
            || t.fields
                .values()
                .any(|f| !f.on.is_empty() || f.basis == Basis::Unclassified)
        {
            return Err(contract(""));
        }
    }
    for (name, ops) in &provider.operations {
        if !local(name) || ops.is_empty() || ops.len() > 128 {
            return Err(contract(""));
        }
        let mut selections = BTreeSet::new();
        for op in ops {
            let r = &op.recovery;
            let external = matches!(op.activity, Activity::CallExternal | Activity::HttpRequest);
            let adapter = op.settings.contains_key("operationName");
            crate::evidence::check(op, provider.capability_version.is_some())?;
            if matches!(
                op.activity,
                Activity::ProposalOperation | Activity::AwaitProposal
            ) || op.proposal.is_some()
                || op.wait.is_some()
            {
                if provider.capability_version.is_none() {
                    return Err(contract(name));
                }
                crate::proposal::validate(op, &provider.provider)?;
            }
            let read = matches!(
                op.activity,
                Activity::ReadRecord
                    | Activity::AwaitProposal
                    | Activity::CheckEvidence
                    | Activity::CheckCredentialStatus
            ) || external && r.method == Method::Read;
            if op.per_item
                && (!v2
                    || op.activity != Activity::RunRegistryAction
                    || r.method != Method::Lookup
                    || r.protection != Protection::BusinessKey
                    || r.settlement != Some(crate::Settlement::ByKey)
                    || !op.native.as_ref().is_some_and(|pin| {
                        pin.action_revision.is_some()
                            && !pin.effects.is_empty()
                            && op
                                .exclusive_key
                                .as_ref()
                                .is_some_and(|k| pin.inputs.contains_key(k))
                    }))
            {
                return Err(problem(
                    "operation.per-item",
                    name,
                    "The per-item grant lacks a pinned, independently keyed action.",
                    "Check the approved register action, mapped key, lookup and by-key settlement.",
                ));
            }
            if let Some(function) = &op.function {
                if !v2
                    || !function.accepts(op)
                    || function.handler.as_str() != name
                    || provider.provider != format!("functions.{}", function.service)
                {
                    return Err(problem("function.contract",name,
                    "The Function binding does not match the reviewed service, handler or calculation.",
                    "Use the exact service, handler and bundle digest. Declare a named read over bounded integers without owner claims."));
                }
            }
            let modes = [op.http.is_some(), op.function.is_some(), adapter]
                .into_iter()
                .filter(|v| *v)
                .count();
            let generic = op.activity == Activity::HttpRequest;
            let signature = generic && op.http.is_none();
            if modes != usize::from(external && !signature)
                || op.settings.contains_key("request") != generic
                || external
                    && (!v2
                        || provider.capability_version.is_none()
                        || op.native.is_some()
                        || op.settings.len() != 1 + usize::from(adapter || generic)
                        || !op.settings.contains_key("version")
                        || generic
                            && (op.fixed_read().is_some() || !local(&op.settings["request"]))
                        || adapter
                            && (read
                                || r.method != Method::Lookup
                                || r.protection != Protection::BusinessKey))
            {
                return Err(problem("external.contract", name,
                    "The external operation does not match the selected binding.",
                    "Use a version and exactly one approved HTTP mapping, Function or named Adapter operation."));
            }
            if let Some(http) = op.fixed_read() {
                if r.method != Method::Read || r.protection != Protection::None {
                    return Err(problem(
                        "external.contract",
                        name,
                        "A fixed GET must be a read.",
                        "Select read recovery without write protection.",
                    ));
                }
                http.validate_settings(&op.settings)?;
                http.validate(&op.inputs, &op.outputs)?;
            }
            if generic && op.outputs.values().any(|f| f.basis != Basis::Proposed) {
                return Err(problem(
                    "external.authority",
                    name,
                    "A generic HTTP result carries no owner authority.",
                    "Declare all HTTP results as proposed.",
                ));
            }
            if let Some(http) = op.direct_http() {
                http.validate(&op.inputs, &op.outputs, r)?;
            }
            if provider.capability_version.is_some()
                && ((op.activity == Activity::RunRegistryAction) != op.exclusive_key.is_some()
                    || op.exclusive_key.as_ref().is_some_and(|k| {
                        op.inputs.get(k).is_none_or(|f| {
                            f.optional
                                || f.constant
                                || matches!(f.basis, Basis::Proposed | Basis::Derived)
                                || matches!(f.kind, Type::Collection | Type::Boolean)
                        }) || op
                            .origins
                            .get(k)
                            .is_none_or(|o| o.decision.is_some() || o.basis.is_some())
                    }))
            {
                return Err(origin_error(
                    name,
                    &format!("The contract of the operation \"{name}\" names no confirmed key for the record that it changes."),
                    "Export the contract again from the product that owns it, and do not change it by hand.",
                ));
            }
            if (read != (r.method == Method::Read))
                || (!read && r.protection == Protection::None && r.maximum_attempts.get() > 1)
                || r.window_seconds > r.evidence_seconds
                || (r.maximum_attempts.get() - 1) * r.retry_delay_seconds.get()
                    >= r.window_seconds.get()
                || op
                    .exclusive_key
                    .as_ref()
                    .is_some_and(|k| !op.inputs.contains_key(k) || r.protection == Protection::None)
            {
                return Err(problem("operation.recovery",name,"The retry policy lacks a sufficient recovery guarantee.","Keep the attempt budget within the evidence window and require owner-side late arrival protection before replay."));
            }
            if let Some((field, _)) = op
                .outputs
                .iter()
                .find(|(k, f)| field_name(k) && !f.contract_field(v2, true))
            {
                return Err(problem(
                    "provider.field",
                    &format!("{name}.{field}"),
                    "The exported output type and its constraints disagree.",
                    "Refresh the provider export and check the consuming mappings.",
                ));
            }
            if provider.capability_version.is_none()
                && (op.native.is_some()
                    || op.inputs.values().chain(op.outputs.values()).any(extended)
                    || op
                        .origins
                        .values()
                        .chain(&op.requires)
                        .chain(&op.initiator)
                        .any(extended_origin))
                || op
                    .requires
                    .iter()
                    .chain(&op.initiator)
                    .any(|o| o.basis.is_some())
                || op
                    .outputs
                    .values()
                    .any(|f| f.kind == Type::Collection && f.identity.is_none())
                || !valid_settings(&op.settings)
                || !op
                    .origins
                    .values()
                    .chain(&op.requires)
                    .chain(&op.initiator)
                    .all(|o| valid_origin(o, 0))
                || !valid_fields(&op.inputs, v2, false)
                || !valid_fields(&op.outputs, v2, true)
                || op.outputs.values().any(|f| f.basis == Basis::Unclassified)
                || op.correlates.iter().any(|(out, input)| {
                    op.outputs
                        .get(out)
                        .zip(op.inputs.get(input))
                        .is_none_or(|(a, b)| {
                            a.kind != b.kind || a.resource != b.resource || a.optional || b.optional
                        })
                })
                || op.requires.len() > 16
                || !selections.insert(&op.settings)
                || op.activity == Activity::SendMessage
                    && !op.outputs.get("status").is_some_and(|s| {
                        let evidence = op
                            .settings
                            .get("evidence")
                            .map(String::as_str)
                            .unwrap_or("accepted");
                        matches!(evidence, "accepted" | "delivered")
                            && s.codes.iter().any(|c| c.as_str() == evidence)
                            && !(evidence == "delivered"
                                && s.codes.iter().any(|c| {
                                    matches!(c.as_str(), "accepted" | "queued" | "submitted")
                                }))
                    })
                || op.enforces_expiry && !op.activity.human()
                || op.deadline_required && !op.enforces_expiry
                || op.permitted_deadline_seconds.as_ref().is_some_and(|times| {
                    !op.enforces_expiry || times.is_empty() || times.len() > 128
                })
                || op.initiator.is_some() && !op.activity.human()
                || op.activity == Activity::AskAnOffice
                    && !valid_answer(op, provider.capability_version.is_some())
                || op.inputs.values().any(|f| !f.on.is_empty())
                || op.origins.keys().any(|key| !op.inputs.contains_key(key))
                || op.outputs.get("status").is_none_or(|f| {
                    f.kind != Type::Code
                        || f.optional
                        || !f.on.is_empty()
                        || f.codes.iter().any(|v| v.as_str() == "expired")
                })
                || op.outputs.get("receipt").is_some_and(|f| {
                    op.activity.human()
                        && (op.activity != Activity::RequestDecision
                            || f.basis != Basis::Confirmed
                            || if provider.capability_version.is_some() {
                                // The installed Casework projection checks the exact
                                // codes against the policy's approved settlements.
                                f.kind != Type::Reference || f.optional || f.on.is_empty()
                            } else {
                                f.on.len() != 1 || f.on[0].as_str() != "approved"
                            })
                })
            {
                return Err(contract(name));
            }
        }
    }
    Ok(())
}

pub(crate) struct CheckedCall<'a> {
    fields: &'a Fields,
    initiator: Option<String>,
    evidence: Vec<String>,
    roles: Index<String>,
}

impl Plan {
    /// Compare each imported export to a provider digest from the installation,
    /// keyed by provider identity, not by the draft's mutable alias. The caller
    /// must obtain these independently of project bytes.
    pub fn check_installation(&self, roles: &ServiceRoles, trusted: &Index<String>) -> Checked<()> {
        self.check_roles(roles)?;
        for (alias, contract) in &self.contracts {
            if trusted
                .get(&contract.provider)
                .is_none_or(|trusted| Some(trusted) != self.provider_digests.get(alias))
            {
                return Err(problem(
                    "provider.untrusted",
                    alias,
                    "An installed provider is missing or its approved contract differs.",
                    "Match the original provider identity and digest or review a new package.",
                ));
            }
        }
        Ok(())
    }

    /// The caller must first verify the authenticated machine's issuer,
    /// audience, role assignment and scope. No event start accepts a role.
    pub fn admits_machine_role(&self, process: &str, role: &str) -> bool {
        self.processes
            .get(process)
            .and_then(|p| p.definition.callers.as_ref())
            .is_some_and(|c| c.machine.roles.iter().any(|id| id.as_str() == role))
    }

    /// Resolve an exact installed selection. Neither aliases nor settings
    /// are looked up against a mutable global catalogue during replay.
    pub fn operation(&self, step: &Step) -> Option<&Operation> {
        let (alias, name) = step.reference.split_once('.')?;
        self.contracts
            .get(alias)?
            .operations
            .get(name)?
            .iter()
            .find(|op| op.settings == step.settings)
    }

    /// Resolve service claims, clients and profiles with the platform's
    /// identity facts for every approved target. Keys in facts are installed
    /// provider identities, never author-selected aliases. The host checks
    /// the authenticated issuer and audience against these same facts.
    pub fn service_authority(
        &self,
        process: &str,
        roles: &ServiceRoles,
        client: &str,
        claims: &Index<serde_json::Value>,
        facts: &Index<IdentityFacts>,
    ) -> Checked<RoleAuthority> {
        let p = self.processes.get(process).ok_or_else(|| unassigned(""))?;
        let absent = || unassigned(&p.id);
        let service = p.definition.as_service.as_ref().ok_or_else(absent)?;
        let mut targets = Index::new();
        for alias in &service.products {
            let provider = &self.contracts[alias.as_str()].provider;
            let info = facts.get(provider).ok_or_else(absent)?;
            if targets.insert(info.product.clone(), info).is_some() {
                return Err(absent());
            }
        }
        let authority = derive_roles(
            roles,
            &[service.role.to_string()],
            client,
            claims,
            |product| targets.get(product).copied(),
        )
        .map_err(|_private_role_resolution| absent())?;
        if authority.actor_kind != ActorKind::Service
            || !authority.products.keys().eq(targets.keys())
        {
            return Err(absent());
        }
        Ok(authority)
    }

    /// Check the roles from the installation using the same platform resolver
    /// as machine functions. This is separate from checking a standalone draft.
    pub fn check_roles(&self, roles: &ServiceRoles) -> Checked<()> {
        for p in self.processes.values() {
            let role = |id: &LocalId| {
                let assignment = assign_roles(roles, &[id.to_string()])
                    .map_err(|_private_role_assignment| unassigned(&p.id))?;
                if assignment.actor_kind != ActorKind::Service {
                    return Err(unassigned(&p.id));
                }
                Ok(assignment)
            };
            if let Some(callers) = &p.definition.callers {
                for id in &callers.machine.roles {
                    role(id)?;
                }
            }
            if let Some(s) = &p.definition.as_service {
                let assigned = role(&s.role)?;
                for product in &s.products {
                    let provider = &self.contracts[product.as_str()].provider;
                    let kind =
                        crate::provider_role_product(provider).ok_or_else(|| unassigned(&p.id))?;
                    if !assigned.profiles.contains_key(product.as_str())
                        && !assigned.profiles.contains_key(kind)
                    {
                        return Err(unassigned(&p.id));
                    }
                }
            }
        }
        Ok(())
    }

    fn trigger(&self, p: &Process) -> Checked<Fields> {
        let start = &p.steps[&p.start];
        let scheduled = start.kind == Kind::Request && start.reference == "scheduled";
        if scheduled != self.schedule(&p.id).is_some() {
            return Err(problem(
                "schedule.pair",
                &p.start,
                "The schedule declaration and the BPMN start do not match.",
                "Pair the service's schedule in flow.yaml with a single empty flow:scheduled extension on its start event.",
            ));
        }
        if scheduled {
            return Ok(crate::schedule::input_fields());
        }
        let (alias, key) = start
            .reference
            .split_once('.')
            .ok_or_else(|| self.no_connection(&p.start, &start.reference))?;
        let roles = p.definition.callers.as_ref().map(|c| &c.machine.roles);
        let event = start.kind == Kind::Event;
        if event && roles.is_some() {
            return Err(missing(
                &p.start,
                "An event starts this flow, so no system may call it.",
                &format!("Remove callers from {} in flow.yaml.", p.id),
            ));
        }
        if !event && roles.is_none_or(|r| r.is_empty()) {
            return Err(missing(
                &p.start,
                "A request starts this flow, and flow.yaml does not say who may send it.",
                &format!(
                    "Name at least one role in callers.machine.roles of {} in flow.yaml.",
                    p.id
                ),
            ));
        }
        if !event && alias == "local" {
            return self.local.get(key).cloned().ok_or_else(|| {
                missing(
                    &p.start,
                    &format!("The project has no request \"{key}\"."),
                    &format!("Add contracts/requests/{key}.schema.json or name another request."),
                )
            });
        }
        let contract = self
            .contracts
            .get(alias)
            .ok_or_else(|| self.no_connection(&p.start, alias))?;
        let (kind, triggers) = if event {
            ("event", &contract.events)
        } else {
            ("request", &contract.requests)
        };
        let trigger = triggers.get(key).ok_or_else(|| {
            missing(
                &p.start,
                &format!("The connection \"{alias}\" has no {kind} \"{key}\"."),
                &if triggers.is_empty() {
                    "Start the flow through a connection that offers one.".to_owned()
                } else {
                    format!("Use one of: {}.", words::listed(triggers.keys()))
                },
            )
        })?;
        if event && start.settings.get("version") != Some(&trigger.version) {
            return Err(missing(
                &p.start,
                &format!("The event {alias}.{key} does not have the version that is named here."),
                &format!("Use version=\"{}\".", trigger.version),
            ));
        }
        Ok(trigger.fields.clone())
    }

    fn no_connection(&self, at: &str, alias: &str) -> Diagnostic {
        missing(
            at,
            &format!("There is no connection \"{alias}\"."),
            &if self.contracts.is_empty() {
                "Add the connection and its contract to flow.yaml.".to_owned()
            } else {
                format!(
                    "Use one of the connections in flow.yaml: {}. Or add this one with its contract.",
                    words::listed(self.contracts.keys())
                )
            },
        )
    }

    /// Say which part of the call the installed contracts do not have.
    fn no_operation(&self, step: &Step) -> Diagnostic {
        let (alias, name) = step
            .reference
            .split_once('.')
            .unwrap_or((step.reference.as_str(), ""));
        let Some(contract) = self.contracts.get(alias) else {
            return self.no_connection(&step.id, alias);
        };
        let Some(variants) = contract.operations.get(name) else {
            return missing(
                &step.id,
                &format!("The connection \"{alias}\" has no operation \"{name}\"."),
                &if contract.operations.is_empty() {
                    "Use a connection that offers operations.".to_owned()
                } else {
                    format!("Use one of: {}.", words::listed(contract.operations.keys()))
                },
            );
        };
        missing(
            &step.id,
            &format!(
                "The operation {} is not offered with {}.",
                step.reference,
                words::settings(&step.settings)
            ),
            &format!(
                "Use one of: {}.",
                words::choices(variants.iter().map(|op| &op.settings))
            ),
        )
    }

    pub(crate) fn origin(
        &self,
        p: &Process,
        fields: &Fields,
        bindings: &mut Index<String>,
        required: &Origin,
        actual: &str,
        at: &str,
    ) -> Checked<()> {
        let error = || {
            let name = at.split_once('.').map_or(at, |(_, name)| name);
            origin_error(
                at,
                &format!(
                    "The value of \"{name}\" has to be {}.",
                    words::required(self, p, required)
                ),
                "Take it from there, and leave the inputs of that step as they were reviewed.",
            )
        };
        let actual = p.direct_source(actual).ok_or_else(error)?;
        let (id, field) = actual.split_once('.').ok_or_else(error)?;
        let producer = p.source_step(id).ok_or_else(error)?;
        // A callable has no authority of its own. Defer a verified producer
        // requirement to every caller, retaining its exact field and group.
        // Neither a literal nor an argument with a similar type can satisfy it.
        if producer.kind == Kind::Callable && id == "start" && required.operation.is_some() {
            if required.provider.is_none()
                || required.field != field
                || available(fields, actual)
                    .is_none_or(|f| f.basis != Basis::Confirmed || f.optional)
                || required.basis == Some(Basis::Proposed)
                || bindings
                    .insert(required.group.to_string(), id.to_owned())
                    .is_some_and(|other| other != id)
            {
                return Err(error());
            }
            return Ok(());
        }
        let matches = match (
            &required.provider,
            &required.operation,
            &required.decision,
            required.start,
        ) {
            (None, None, None, true) => {
                // A verified-start constraint on a child argument must
                // also be satisfied by every caller, back to admission.
                if producer.kind == Kind::Callable {
                    id == "start"
                } else {
                    p.start == id
                        && required.trigger.as_ref().is_none_or(|pin| {
                            let Some((alias, key)) = producer.reference.split_once('.') else {
                                return false;
                            };
                            let Some(contract) = self.contracts.get(alias) else {
                                return false;
                            };
                            let (name, triggers) = match producer.kind {
                                Kind::Event => (&pin.event, &contract.events),
                                Kind::Request => (&pin.request, &contract.requests),
                                _ => return false,
                            };
                            contract.provider == pin.provider
                                && name.as_deref() == Some(key)
                                && triggers.get(key).is_some_and(|t| t.version == pin.version)
                        })
                }
            }
            (None, None, Some(d), false) => {
                producer.kind == Kind::Decide && producer.reference == d.as_str()
            }
            (Some(provider), Some(op), None, false)
                if matches!(producer.kind, Kind::Service | Kind::User) =>
            {
                producer
                    .reference
                    .split_once('.')
                    .is_some_and(|(alias, key)| {
                        key == op.as_str()
                            && self
                                .contracts
                                .get(alias)
                                .is_some_and(|c| &c.provider == provider)
                            && self.operation(producer).is_some_and(|o| {
                                o.outputs.get(field).is_some_and(|f| {
                                    (f.basis == Basis::Proposed)
                                        == (required.basis == Some(Basis::Proposed))
                                })
                            })
                    })
            }
            _ => false,
        };
        if !matches
            || required.field != field
            || required.code.as_ref().is_some_and(|code| {
                available(fields, actual).is_none_or(|f| {
                    f.kind != Type::Code
                        || f.optional
                        || f.basis != Basis::Confirmed
                        || f.codes.len() != 1
                        || &f.codes[0] != code
                })
            })
            || !required.start
                && required.settings != producer.settings
                && !required
                    .alternative_settings
                    .as_ref()
                    .is_some_and(|choices| choices.contains(&producer.settings))
            || bindings
                .insert(required.group.to_string(), id.to_owned())
                .is_some_and(|other| other != id)
        {
            return Err(error());
        }
        for (name, upstream) in &required.inputs {
            let at = format!("{id}.{name}");
            let source = producer
                .inputs
                .get(name)
                .and_then(Mapping::source)
                .ok_or_else(|| {
                    origin_error(
                        &at,
                        &format!(
                            "The value of \"{name}\" has to be {}.",
                            words::required(self, p, upstream)
                        ),
                        "Take it from there.",
                    )
                })?;
            self.origin(p, fields, bindings, upstream, source, &at)?;
        }
        Ok(())
    }

    /// Follow the checked return declarations, never a caller-supplied receipt.
    /// Each selected end must resolve to the office policy and producing task
    /// that the decision owner pinned. The owner checks the actual answer again.
    /// Follow the declared private return through each named call. Both
    /// checking and dispatch use the same path, never a search by policy.
    pub fn finding_path<'a>(
        &'a self,
        mut call: &'a Step,
        name: &str,
        code: &LocalId,
    ) -> Option<(Vec<crate::Frame>, &'a Process, &'a Step)> {
        let mut path = Vec::new();
        let mut source = LocalId::new(name).ok()?;
        let definitions = &self.composition.as_ref()?.definitions;
        for _ in 0..self.processes.len() {
            if call.kind != Kind::Call {
                return None;
            }
            let target = &call.reference;
            let child = self.processes.get(target)?;
            let link = self
                .callable(target)?
                .returns
                .get(code)?
                .sources
                .get(&source)?;
            path.push(crate::Frame::Call {
                site: call.id.clone(),
                target: target.clone(),
                digest: definitions.get(target)?.clone(),
            });
            let producer = child.steps.get(link.step.as_str())?;
            if let Some(inner) = &link.source {
                call = producer;
                source = inner.clone();
            } else {
                return Some((path, child, producer));
            }
        }
        None
    }

    fn findings(
        &self,
        process: &Process,
        step: &Step,
        state: &Fields,
        roles: &Index<crate::export::AnswerRole>,
    ) -> Checked<()> {
        let mut producers = BTreeSet::new();
        for (role, rule) in roles {
            let fail = || {
                problem("decision.findings", &step.id,
                &format!("Decision {} requires a verified {role} finding from {}/{} under policy {}.",step.id,rule.procedure,rule.step,rule.policy.id),
                &format!("Bind flow:source role=\"{role}\" to the completed call and its private source. Route only permitted final outcomes to this decision."))
            };
            let producer = step.sources.get(role).ok_or_else(fail)?;
            let name = step.source_names.get(role).ok_or_else(fail)?;
            let call = process.steps.get(producer).ok_or_else(fail)?;
            if !producers.insert((producer, name)) || call.kind != Kind::Call {
                return Err(fail());
            }
            use crate::{export::Cardinality, Control};
            let outcomes = match (&call.control, rule.cardinality) {
                (Some(Control::Items { source, output, .. }), Cardinality::Each) => {
                    let collection = available(state, source).ok_or_else(fail)?;
                    let (reader, port) = process
                        .direct_source(source)
                        .and_then(|s| s.split_once('.'))
                        .ok_or_else(fail)?;
                    let owner = process
                        .steps
                        .get(reader)
                        .and_then(|s| self.operation(s))
                        .ok_or_else(fail)?;
                    let rows =
                        available(state, &format!("{producer}.{output}")).ok_or_else(fail)?;
                    if owner.activity != Activity::ReadRecord
                        || !owner.outputs.contains_key(port)
                        || collection.basis != Basis::Confirmed
                        || collection.identity.is_none()
                        || rows.optional
                        || rows.maximum_items.ok_or_else(fail)?.get()
                            > rule.maximum_items.ok_or_else(fail)?.get()
                    {
                        return Err(fail());
                    }
                    rows.items
                        .as_ref()
                        .and_then(|fields| fields.get("outcome"))
                        .ok_or_else(fail)?
                }
                (None | Some(Control::Repeat { .. }), Cardinality::One) => {
                    available(state, &format!("{producer}.outcome")).ok_or_else(fail)?
                }
                _ => return Err(fail()),
            };
            // A table after a join can narrow the valid outcomes at runtime.
            // Every allowed outcome must resolve to an exact pinned question.
            // The actual role is checked again for every member before dispatch.
            if outcomes.optional
                || !rule
                    .outcomes
                    .iter()
                    .any(|code| outcomes.codes.contains(code))
            {
                return Err(fail());
            }
            for code in &rule.outcomes {
                let (_, child, producer) = self.finding_path(call, name, code).ok_or_else(fail)?;
                let op = self.operation(producer).ok_or_else(fail)?;
                if op.activity != Activity::AskAnOffice
                    || rule.procedure.as_str() != child.id
                    || rule.step.as_str() != producer.id
                    || op.settings.get("policy").map(String::as_str)
                        != Some(rule.policy.id.as_str())
                    || op.settings.get("version").map(String::as_str)
                        != Some(rule.policy.version.as_str())
                    || op.native.as_ref().map(|n| &n.revision) != Some(&rule.policy.digest)
                    || step.reference.split_once('.').map(|(alias, _)| alias)
                        != producer.reference.split_once('.').map(|(alias, _)| alias)
                {
                    return Err(fail());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn check_call<'a>(
        &'a self,
        p: &Process,
        step: &Step,
        fields: &Fields,
    ) -> Checked<CheckedCall<'a>> {
        let id = &step.id;
        let op = self
            .operation(step)
            .ok_or_else(|| self.no_operation(step))?;
        let alias = step.reference.split_once('.').unwrap().0;
        if op.activity.human() != (step.kind == Kind::User) {
            return Err(if op.activity.human() {
                missing(
                    id,
                    &format!(
                        "People answer {}, and this step is a service task.",
                        step.reference
                    ),
                    "Make it a user task.",
                )
            } else {
                missing(
                    id,
                    &format!(
                        "{} runs by itself, and this step is a user task.",
                        step.reference
                    ),
                    "Make it a service task.",
                )
            });
        }
        if self.callable(&p.id).is_none() {
            let Some(service) = &p.definition.as_service else {
                return Err(missing(
                    id,
                    &format!(
                        "The process has no service role to use the connection \"{alias}\" with."
                    ),
                    &format!(
                        "Add asService with a role and the products [{alias}] to {} in flow.yaml.",
                        p.id
                    ),
                ));
            };
            if !service.products.iter().any(|v| v.as_str() == alias) {
                return Err(missing(
                    id,
                    &format!("The service role of the process does not cover the connection \"{alias}\"."),
                    &format!("Add {alias} to asService.products of {} in flow.yaml.", p.id),
                ));
            }
        }
        if let Some(timer) = p.timers.get(id) {
            if !op.enforces_expiry {
                return Err(problem(
                    "timer.capability",
                    &timer.id,
                    "The installed policy cannot enforce expiry.",
                    "Use an untimed task or install a provider that confirms terminal expiry.",
                ));
            }
            if op
                .permitted_deadline_seconds
                .as_ref()
                .is_some_and(|times| !times.iter().any(|t| u64::from(t.get()) == timer.seconds))
            {
                return Err(problem(
                    "timer.selection",
                    &timer.id,
                    "The selected deadline is outside the permitted durations.",
                    "Choose a duration listed by this operation.",
                ));
            }
        } else if op.deadline_required {
            return Err(problem(
                "timer.required",
                id,
                "This operation requires an owner-enforced deadline.",
                "Attach an interrupting timer and route the confirmed expiry to its own exit.",
            ));
        }
        let mut groups = Index::new();
        let findings = op.native.as_ref().and_then(|n| n.answer_roles.as_ref());
        if let Some(roles) = findings {
            self.findings(p, step, fields, roles)?;
        }
        if !step.sources.is_empty()
            && (self.capability_version.is_none()
                || self.contracts[alias].capability_version.is_none()
                || step.sources.keys().any(|r| {
                    if findings.is_some_and(|roles| roles.contains_key(r)) {
                        op.requires.iter().any(|o| o.group.as_str() == r)
                            || op.origins.values().any(|o| o.group.as_str() == r)
                    } else {
                        step.source_names.contains_key(r)
                            || !op.requires.iter().any(|o| o.group.as_str() == r)
                    }
                }))
        {
            let known: BTreeSet<_> = op.requires.iter().map(|o| o.group.as_str()).collect();
            return Err(origin_error(
                id,
                &format!(
                    "{} does not take the evidence that this step names with flow:source.",
                    step.reference
                ),
                &if known.is_empty() {
                    "Remove flow:source.".to_owned()
                } else {
                    format!("Use flow:source only for: {}.", words::listed(known))
                },
            ));
        }
        for (k, f) in &op.inputs {
            let at = format!("{id}.{k}");
            let constraint = op.origins.get(k);
            match step.inputs.get(k) {
                None if f.optional => continue,
                Some(Mapping::From(source)) => {
                    if let Some(required) = constraint {
                        self.origin(p, fields, &mut groups, required, source, &at)?
                    }
                    let unfit = || {
                        let given = Some(Mapping::From(source.clone()));
                        match words::input(p, fields, k, f, given.as_ref(), constraint.is_none()) {
                            Some(fault) => invalid(&at, &fault.message, &fault.fix),
                            None => invalid(
                                &at,
                                &format!("The input \"{k}\" cannot be filled."),
                                "Choose another value.",
                            ),
                        }
                    };
                    let from = available(fields, source).ok_or_else(unfit)?;
                    if self.capability_version.is_some()
                        && op.exclusive_key.as_ref() == Some(k)
                        && (from.basis != Basis::Confirmed || from.optional)
                    {
                        return Err(origin_error(
                            &at,
                            &format!(
                                "The input \"{k}\" says which record changes, and {} is not confirmed or not always there.",
                                words::value(p, source)
                            ),
                            "Take it from the start or from a step that reads the record.",
                        ));
                    }
                    if from.basis == Basis::Proposed
                        && self.contracts[alias].capability_version.is_some()
                        && (f.basis != Basis::Proposed
                            || !constraint.is_some_and(|o| {
                                o.basis == Some(Basis::Proposed)
                                    && op.requires.iter().any(|proof| {
                                        proof.group == o.group
                                            && proof.provider == o.provider
                                            && proof.operation == o.operation
                                    })
                            }))
                    {
                        return Err(origin_error(
                            &at,
                            &format!(
                                "The input \"{k}\" takes confirmed values only, and {} is an answer that nobody has confirmed.",
                                words::value(p, source)
                            ),
                            "Let an office or a register confirm the value first.",
                        ));
                    }
                    if self.composition.is_some() && from.is_nested() {
                        crate::nested::projection_shape(from, f, &at)?;
                    } else if !f.accepts_type(from) {
                        return Err(unfit());
                    }
                }
                given => {
                    if let Some(fault) = words::input(p, fields, k, f, given, constraint.is_none())
                    {
                        return Err(invalid(&at, &fault.message, &fault.fix));
                    }
                }
            }
        }
        if let Some(extra) = step.inputs.keys().find(|k| !op.inputs.contains_key(*k)) {
            return Err(invalid(
                &format!("{id}.{extra}"),
                &format!("{} has no input \"{extra}\".", step.reference),
                &if op.inputs.is_empty() {
                    "Remove it. This operation takes no inputs.".to_owned()
                } else {
                    format!(
                        "Remove it, or use one of: {}.",
                        words::listed(op.inputs.keys())
                    )
                },
            ));
        }
        // Prerequisites constrain order and provenance without adding a field
        // to the recipient disclosure (for example an active document grant).
        let mut answer_roles = Index::new();
        for required in &op.requires {
            let at = format!("{id}.{}", required.group);
            let mut candidates = fields.keys().filter_map(|source| {
                let (producer, field) = source.split_once('.')?;
                if step
                    .sources
                    .get(required.group.as_str())
                    .is_some_and(|id| id != producer)
                    || p.source_step(producer)?.kind == Kind::Local
                    || field != required.field
                {
                    return None;
                }
                let field = available(fields, source)?;
                if field.optional || field.basis != Basis::Confirmed {
                    return None;
                }
                let mut candidate = groups.clone();
                self.origin(p, fields, &mut candidate, required, source, &at)
                    .ok()?;
                Some(candidate)
            });
            let needed = words::required(self, p, required);
            let chosen = candidates.next().ok_or_else(|| {
                origin_error(
                    &at,
                    &format!("{} needs {needed}, and that is not known here.", step.reference),
                    "Lead every path to this step through the step that gives it, with the same inputs.",
                )
            })?;
            if candidates.next().is_some() {
                return Err(origin_error(
                    &at,
                    &format!(
                        "{} needs {needed}, and several steps give it.",
                        step.reference
                    ),
                    &format!(
                        "Name the step with <flow:source role=\"{}\" step=\"...\"/>.",
                        required.group
                    ),
                ));
            }
            // Several fields of a finding can share a role. A separate
            // required finding needs its own completed question, regardless
            // of identical policy names, returned fields or status codes.
            let producer = &chosen[required.group.as_str()];
            if p.source_step(producer)
                .and_then(|producer| self.operation(producer))
                .is_some_and(|source| source.activity == Activity::AskAnOffice)
                && answer_roles
                    .insert(producer.clone(), &required.group)
                    .is_some_and(|role| role != &required.group)
            {
                return Err(origin_error(
                    &at,
                    &format!(
                        "{} needs a separate answer for \"{}\", and {} already gives another one.",
                        step.reference,
                        required.group,
                        words::step(p, producer)
                    ),
                    "Ask the office in a step of its own for each answer.",
                ));
            }
            groups = chosen;
        }
        let initiator = if let Some(source) = &op.initiator {
            let at = format!("{id}.initiator");
            let unknown = || {
                format!(
                    "{} needs the person who started the case: {}.",
                    step.reference,
                    words::required(self, p, source)
                )
            };
            let producer = groups.get(source.group.as_str()).ok_or_else(|| {
                origin_error(
                    &at,
                    &unknown(),
                    "Take the other inputs of this step from the same record.",
                )
            })?;
            let key = format!("{producer}.{}", source.field);
            self.origin(p, fields, &mut groups, source, &key, &at)?;
            if available(fields, &key).is_none_or(|f| {
                f.kind != Type::Reference || f.basis != Basis::Confirmed || f.optional
            }) {
                return Err(invalid(
                    &at,
                    &unknown(),
                    "Use a record that always holds a confirmed reference to that person.",
                ));
            }
            Some(key)
        } else {
            None
        };
        let evidence = op
            .requires
            .iter()
            .map(|o| format!("{}.{}", groups[o.group.as_str()], o.field))
            .collect();
        let mut roles = Index::new();
        for o in op
            .requires
            .iter()
            .chain(op.origins.values())
            .chain(&op.initiator)
        {
            if let Some(step) = groups.get(o.group.as_str()) {
                roles
                    .entry(o.group.to_string())
                    .or_insert_with(|| format!("{step}.{}", o.field));
            }
        }
        Ok(CheckedCall {
            roles,
            fields: &op.outputs,
            initiator,
            evidence,
        })
    }

    fn check_decision(
        &self,
        p: &Process,
        step: &Step,
        fields: &Fields,
        inputs: &mut Fields,
    ) -> Checked<Fields> {
        let d = self.decisions.get(&step.reference).ok_or_else(|| {
            problem(
                "decision.unknown",
                &step.id,
                &format!("No declared decision named {}.", step.reference),
                "Check the decision ID in the process and the decisions list in flow.yaml.",
            )
        })?;
        for (name, ty) in &d.inputs {
            let fail = || {
                // A table takes every value of the type. Its rules are checked later.
                let port = Field {
                    kind: *ty,
                    optional: true,
                    ..Field::default()
                };
                let fault = |why: &str, fix: &str| {
                    invalid(
                        &format!("{}.{name}", step.id),
                        &format!("The input \"{name}\" of the table cannot be filled: {why}."),
                        fix,
                    )
                };
                match step.inputs.get(name) {
                    None => fault("it has no value", "Take it from an earlier step."),
                    Some(Mapping::Value(_)) => {
                        fault("it takes no fixed value", "Take it from an earlier step.")
                    }
                    Some(Mapping::From(path)) => match available(fields, path) {
                        None => fault(
                            &words::absent(p, fields, path),
                            "Choose a value that is known on every path to this step.",
                        ),
                        Some(from) => fault(
                            &words::mismatch(&port, from, &words::value(p, path)),
                            "Choose a value that fits.",
                        ),
                    },
                }
            };
            let source = step
                .inputs
                .get(name)
                .and_then(Mapping::source)
                .and_then(|k| available(fields, k))
                .ok_or_else(fail)?;
            if source.kind != *ty || (self.composition.is_none() && source.basis == Basis::Proposed)
            {
                return Err(fail());
            }
            inputs.insert(name.clone(), source.clone());
        }
        if let Some(extra) = step.inputs.keys().find(|k| !d.inputs.contains_key(*k)) {
            return Err(invalid(
                &step.id,
                &format!("The table {} has no input \"{extra}\".", step.reference),
                &if d.inputs.is_empty() {
                    "Remove it. This table takes no inputs.".to_owned()
                } else {
                    format!(
                        "Remove it, or use one of: {}.",
                        words::listed(d.inputs.keys())
                    )
                },
            ));
        }
        if self.composition.is_some() {
            return d.prove_outputs(inputs);
        }
        let output = d.prove(inputs)?;
        Ok(Index::from([(d.output.clone(), output)]))
    }

    // Check candidate substitutions with the actual origin groups from the
    // other mappings. A second equally typed read does not by itself qualify.
    pub(crate) fn check_process(
        &self,
        p: &mut Process,
        query: &mut crate::authoring::Query,
    ) -> Checked<()> {
        self.check_routes(p, query, BTreeSet::new())
    }

    pub(crate) fn check_routes(
        &self,
        p: &mut Process,
        query: &mut crate::authoring::Query,
        repeat_ends: BTreeSet<&str>,
    ) -> Checked<()> {
        p.input = match self.callable(&p.id) {
            Some(c) => c.inputs.clone(),
            None => self.trigger(p)?,
        };
        if let Some(s) = &p.definition.as_service {
            if s.products.is_empty() {
                return Err(missing(
                    &p.id,
                    "asService.products of this process is empty in flow.yaml.",
                    "List the connections that its steps use, or remove asService.",
                ));
            }
            let calls = || {
                p.steps
                    .values()
                    .filter(|step| matches!(step.kind, Kind::Service | Kind::User))
                    .filter_map(|step| Some((step, step.reference.split_once('.')?.0)))
            };
            for product in s.products.iter().map(|a| a.as_str()) {
                if !self.contracts.contains_key(product) {
                    return Err(missing(
                        &p.id,
                        &format!("asService.products names \"{product}\", and flow.yaml has no such connection."),
                        &format!("Use a connection from flow.yaml: {}.", words::listed(self.contracts.keys())),
                    ));
                }
                if self.composition.is_none() && !calls().any(|(_, alias)| alias == product) {
                    // A wrong name in a step leaves its connection unused.
                    if let Some((step, alias)) =
                        calls().find(|(_, alias)| !self.contracts.contains_key(*alias))
                    {
                        return Err(self.no_connection(&step.id, alias));
                    }
                    return Err(missing(
                        &p.id,
                        &format!("asService.products names \"{product}\", and no step of this process uses it."),
                        &format!("Remove {product} from asService.products of {} in flow.yaml.", p.id),
                    ));
                }
            }
        }
        for (id, timer) in &p.timers {
            match p.steps.get(id) {
                Some(step) if step.kind == Kind::User => {}
                Some(_) => return Err(graph(
                    id,
                    "This step cannot have a deadline.",
                    "Attach the timer to a step that a person or an office answers, or remove it.",
                )),
                None => {
                    return Err(graph(
                        &timer.id,
                        &format!(
                            "This deadline is attached to \"{id}\", and there is no such step."
                        ),
                        "Attach it to a step that a person or an office answers, or remove it.",
                    ))
                }
            }
        }
        // Only a direct office question carries a private answer into the
        // next pass. repeat_authority checks exclusivity and owner permission.
        let question = if repeat_ends.is_empty() {
            None
        } else {
            p.steps
                .values()
                .find(|step| {
                    self.operation(step)
                        .is_some_and(|op| op.activity == Activity::AskAnOffice)
                })
                .map(|step| (step.id.clone(), format!("{}.status", step.id)))
        };
        let mut unanswered = Index::new();
        // Each token carries its open AND regions. Alternatives may merge
        // inside an arm but cannot jump into a sibling or escape a region.
        let mut regions = Index::<Vec<(String, String)>>::new();
        let mut arrivals = Index::<(String, BTreeSet<String>)>::new();
        let mut queue = VecDeque::from([(p.start.clone(), Fields::new())]);
        let mut partial: Index<(usize, Fields)> = Index::new();
        let mut seen = BTreeSet::new();
        let mut scopes = crate::authoring::Scopes::default();
        let mut costs = Index::<crate::Work>::new();
        while let Some((id, mut state)) = queue.pop_front() {
            let step = &p.steps[&id];
            let path = regions.get(&id).cloned().unwrap_or_default();
            if !seen.insert(id.clone()) {
                return Err(returns(&id));
            }
            scopes.node(self, query, p, step, &state);
            let incoming = step.incoming.len();
            let outgoing = step.outgoing.len();
            let valid = match step.kind {
                Kind::Callable | Kind::Event | Kind::Request | Kind::Timer => {
                    incoming == 0 && outgoing == 1
                }
                Kind::Fork | Kind::Split => incoming == 1 && outgoing >= 2,
                Kind::Join | Kind::Merge => incoming >= 2 && outgoing == 1,
                Kind::End => incoming == 1 && outgoing == 0 && path.is_empty(),
                _ => incoming == 1 && outgoing == 1,
            };
            if !valid {
                return Err(misconnected(p, step, &state));
            }
            let mut hidden = None;
            let mut evidence = Vec::new();
            let mut roles = Index::new();
            let mut decision_inputs = Fields::new();
            let outputs = match step.kind {
                Kind::Callable | Kind::Event | Kind::Request => p.input.clone(),
                Kind::Call => self.call_outputs(p, step, &state)?,
                Kind::Wait => {
                    self.check_wait(p, step, &state)?;
                    Fields::new()
                }
                Kind::Local if self.capability_version.is_none() => {
                    return Err(missing(
                        &id,
                        "This project does not support a step that prepares values.",
                        "Add capabilityVersion: 2 to flow.yaml.",
                    ))
                }
                Kind::Local => crate::local::check(self, p, step, &state, &mut decision_inputs)?,
                Kind::Decide => self.check_decision(p, step, &state, &mut decision_inputs)?,
                Kind::Service | Kind::User => {
                    let checked = self
                        .check_call(p, step, &state)
                        .map_err(|d| query.failed(self, p, step, &state, d))?;
                    hidden = checked.initiator;
                    evidence = checked.evidence;
                    roles = checked.roles;
                    let fields = checked.fields;
                    if let Some(timer) = p.timers.get(&id) {
                        regions.insert(timer.id.clone(), path.clone());
                        queue.push_back((timer.id.clone(), state.clone()));
                    }
                    if fields["status"].codes.len() > 1 {
                        let next = &p.steps[&p.routes[&step.outgoing[0]].target];
                        if next.kind != Kind::Split
                            || !next.outgoing.iter().any(|edge| {
                                p.routes[edge]
                                    .condition
                                    .as_ref()
                                    .is_some_and(|c| c.field == format!("{id}.status"))
                            })
                        {
                            let codes = fields["status"].codes.iter().map(|code| code.as_str());
                            return Err(graph(
                                &id,
                                &format!(
                                    "This step can end in several ways ({}), and no gateway after it asks how it ended.",
                                    words::listed(codes)
                                ),
                                &format!("Put a gateway directly after it, with one path for each code of {id}.status."),
                            ));
                        }
                    }
                    fields.clone()
                }
                Kind::End => {
                    if let Some((ask, status)) = &question {
                        if repeat_ends.contains(id.as_str()) && available(&state, status).is_none()
                        {
                            let incoming = &p.routes[&step.incoming[0]];
                            let edge = unanswered.get(&incoming.source).unwrap_or(&incoming.id);
                            return Err(problem(
                                "repeat.answer",
                                edge,
                                &format!("The {id} outcome in {} requires an answer from {ask} on every path.", p.id),
                                &format!("Route {edge} to a non-repeating exit. Remove the merge if it has only one input left."),
                            ));
                        }
                    }
                    for (name, map) in &step.inputs {
                        let refused = |why: &str, fix: &str| {
                            invalid(
                                &format!("{id}.{name}"),
                                &format!("The output \"{name}\" cannot be given: {why}."),
                                fix,
                            )
                        };
                        let Some(path) = map.source() else {
                            return Err(refused(
                                "it takes no fixed value",
                                "Take it from an earlier step.",
                            ));
                        };
                        let value = words::value(p, path);
                        match available(&state, path) {
                            None => {
                                return Err(refused(
                                    &words::absent(p, &state, path),
                                    "Choose a value that is known on every path to this end.",
                                ))
                            }
                            Some(f) if !f.publish => return Err(refused(
                                &format!("{value} is not released for the outside"),
                                "Choose a value that its owner publishes, or remove this output.",
                            )),
                            Some(f) if f.optional => {
                                return Err(refused(
                                    &format!("{value} is not always there"),
                                    "Choose a value that is always there, or remove this output.",
                                ))
                            }
                            Some(_) => {}
                        }
                    }
                    self.check_end(p, step, &state)?
                }
                Kind::Fork | Kind::Join | Kind::Split | Kind::Merge | Kind::Timer => Fields::new(),
            };
            if self.capability_version.is_some() {
                costs
                    .entry(id.clone())
                    .or_default()
                    .charge(step, &state, &outputs)?;
            }
            query.checked_point(self, p, step, &state);
            let item_identity = match &step.control {
                Some(crate::Control::Items { source, .. }) => {
                    available(&state, source).and_then(|f| f.identity.clone())
                }
                _ => None,
            };
            let local_outputs =
                if step.control.is_some() || matches!(step.kind, Kind::Local | Kind::End) {
                    outputs.clone()
                } else {
                    Fields::new()
                };
            for (name, f) in outputs {
                let prefix = if step.kind == Kind::Callable {
                    "start"
                } else {
                    &id
                };
                state.insert(format!("{prefix}.{name}"), f);
            }
            if state.len() > 1024 {
                return Err(graph(
                    &id,
                    "The steps up to here give more than 1024 values.",
                    "Move a part of the flow into a procedure of its own.",
                ));
            }
            let exits = branches(p, step, &state)?;
            for edge in &step.outgoing {
                let route = &p.routes[edge];
                let mut next = state.clone();
                if let Some((field, codes)) = exits.get(edge) {
                    next.get_mut(field).unwrap().codes = codes.clone();
                }
                scopes.edge(query, p, route, &next);
                let target = &p.steps[&route.target];
                let mut next_path = path.clone();
                if step.kind == Kind::Fork {
                    next_path.push((id.clone(), edge.clone()));
                }
                if target.kind == Kind::Join {
                    let fail = || {
                        problem("parallel.join",&target.id,
                        "Every branch must reach the same matching parallel join exactly once.",
                        "Merge alternatives inside each arm, remove crossings and keep a single unconditional exit per branch.")
                    };
                    let (fork, branch) = next_path.pop().ok_or_else(fail)?;
                    let (site, edges) = arrivals
                        .entry(target.id.clone())
                        .or_insert_with(|| (fork.clone(), BTreeSet::new()));
                    if *site != fork
                        || step.kind == Kind::Fork
                        || step.kind == Kind::Split
                        || target.incoming.len() != p.steps[&fork].outgoing.len()
                        || !edges.insert(branch)
                    {
                        return Err(fail());
                    }
                }
                if regions
                    .insert(target.id.clone(), next_path.clone())
                    .is_some_and(|prior| prior != next_path)
                {
                    return Err(graph(
                        &target.id,
                        "Paths from different parallel branches meet here.",
                        "Lead each branch to the gateway that joins them, and merge paths only inside one branch.",
                    ));
                }
                if target.incoming.len() > 1 {
                    let entry = partial
                        .entry(route.target.clone())
                        .or_insert_with(|| (0, next.clone()));
                    entry.0 += 1;
                    if target.kind == Kind::Join {
                        // Only the fields guaranteed on every exclusive path
                        // through an arm have survived that arm's merges.
                        for (name, shape) in &next {
                            if !entry.1.contains_key(name) {
                                entry.1.insert(name.clone(), shape.clone());
                            }
                        }
                    } else {
                        // Keep one route for the diagnostic before intersection
                        // removes the status from the whole merge.
                        if question
                            .as_ref()
                            .is_some_and(|(_, status)| available(&next, status).is_none())
                        {
                            unanswered
                                .entry(target.id.clone())
                                .or_insert_with(|| edge.clone());
                        }
                        intersect(&mut entry.1, &next);
                    }
                    if entry.0 < target.incoming.len() {
                        continue;
                    }
                    next = partial.remove(&route.target).unwrap().1;
                }
                queue.push_back((route.target.clone(), next));
            }
            let step = p.steps.get_mut(&id).unwrap();
            step.roles = roles;
            step.item_identity = item_identity;
            step.local_outputs = local_outputs;
            if self.composition.is_some() {
                step.decision_inputs = decision_inputs;
            }
            step.initiator = hidden;
            step.evidence_sources = evidence;
            step.exit_codes = exits
                .into_iter()
                .map(|(edge, (_, codes))| (edge, codes))
                .collect();
        }
        for (join, (fork, branches)) in arrivals {
            if !p.steps[&fork].reference.is_empty()
                || branches.len() != p.steps[&fork].outgoing.len()
            {
                return Err(unjoined(&fork));
            }
            p.steps.get_mut(&fork).unwrap().reference.clone_from(&join);
            p.steps.get_mut(&join).unwrap().reference = fork;
        }
        if let Some(open) = p
            .steps
            .values()
            .find(|s| matches!(s.kind, Kind::Fork | Kind::Join) && s.reference.is_empty())
        {
            return Err(if seen.contains(&open.id) {
                unjoined(&open.id)
            } else {
                unreached(p, &seen, &open.id)
            });
        }
        if let Some(id) = p.steps.keys().find(|s| !seen.contains(*s)) {
            return Err(unreached(p, &seen, id));
        }
        // Paths can be costed once every fork has its matching join.
        if self.capability_version.is_some() {
            let peak = self.work_for(p, &costs)?;
            p.work = (peak != crate::Work::default()).then_some(peak);
        }
        scopes.finish(query, self, p);
        Ok(())
    }
}

pub(crate) fn available<'f>(state: &'f Fields, key: &str) -> Option<&'f Field> {
    let field = state.get(key)?;
    if !field.on.is_empty() {
        let producer = key.split_once('.')?.0;
        let discriminator = if field.on_outcome {
            "outcome"
        } else {
            "status"
        };
        let status = state.get(&format!("{producer}.{discriminator}"))?;
        if !status.codes.iter().all(|code| field.on.contains(code)) {
            return None;
        }
    }
    Some(field)
}
fn intersect(left: &mut Fields, right: &Fields) {
    left.retain(|k, f| {
        let Some(other) = right.get(k) else {
            return false;
        };
        if f.kind == Type::Code {
            let codes: BTreeSet<_> = f.codes.iter().chain(other.codes.iter()).cloned().collect();
            f.codes = UniqueList::new(codes.into_iter().collect()).unwrap();
        }
        true
    })
}
fn returns(at: &str) -> Diagnostic {
    graph(
        at,
        "A path from a later step leads back here, and a flow only runs forward.",
        "Remove the path that leads back. To repeat a part, make it a procedure and call it repeatedly.",
    )
}
fn unjoined(at: &str) -> Diagnostic {
    graph(
        at,
        "Not every parallel branch reaches the same joining gateway.",
        "Lead every branch from this split to one gateway that joins them.",
    )
}

/// The steps that lead directly to a step.
fn earlier<'a>(p: &'a Process, id: &str) -> impl Iterator<Item = &'a str> + 'a {
    let incoming = &p.steps[id].incoming;
    incoming.iter().map(move |e| p.routes[e].source.as_str())
}

/// Every step that a run can come to, without looking at values.
fn reachable(p: &Process) -> BTreeSet<String> {
    let mut reached = BTreeSet::new();
    let mut open = vec![p.start.as_str()];
    while let Some(id) = open.pop() {
        if reached.insert(id.to_owned()) {
            open.extend(
                p.steps[id]
                    .outgoing
                    .iter()
                    .map(|e| p.routes[e].target.as_str()),
            );
            open.extend(p.timers.get(id).map(|timer| timer.id.as_str()));
        }
    }
    reached
}

/// Name the first step of the part that no path reaches, not one behind it.
fn unreached(p: &Process, seen: &BTreeSet<String>, any: &str) -> Diagnostic {
    let mut at = any;
    let mut visited = BTreeSet::new();
    while visited.insert(at) {
        match earlier(p, at).find(|source| !seen.contains(*source)) {
            Some(source) => at = source,
            // A deadline has no path of its own. It is reached with its step.
            None => match p.timers.iter().find(|(_, timer)| timer.id == at) {
                Some((host, _)) => at = host,
                None => {
                    return graph(
                        at,
                        "No path leads to this step.",
                        "Draw a path from an earlier step to it, or remove it.",
                    )
                }
            },
        }
    }
    // Every way back ends in a circle. Its entrance also has a path from outside.
    for _ in 0..visited.len() {
        if earlier(p, at).any(|source| seen.contains(source)) {
            break;
        }
        match earlier(p, at).next() {
            Some(source) => at = source,
            None => break,
        }
    }
    returns(at)
}

/// Why a step has the wrong number of paths for its kind.
fn misconnected(p: &Process, step: &Step, state: &Fields) -> Diagnostic {
    let fail = |message: &str, fix: &str| graph(&step.id, message, fix);
    // A path from a step that never runs is not the fault of its target.
    let reached = reachable(p);
    if let Some(lost) = earlier(p, &step.id).find(|id| !reached.contains(*id)) {
        return unreached(p, &reached, lost);
    }
    let begins = matches!(
        step.kind,
        Kind::Callable | Kind::Event | Kind::Request | Kind::Timer
    );
    let splits = matches!(step.kind, Kind::Fork | Kind::Split);
    let merges = matches!(step.kind, Kind::Join | Kind::Merge);
    match (step.incoming.len(), step.outgoing.len()) {
        (1.., _) if begins => fail(
            "A path leads into this event, and a flow only starts here.",
            "Lead the path to a later step.",
        ),
        (_, 1..) if step.kind == Kind::End => fail(
            "A path leaves this end.",
            "Remove the path, or replace the end by a step.",
        ),
        (_, 0) if step.kind != Kind::End => fail(
            "No path leaves this step.",
            "Draw a path from it to the next step or to an end.",
        ),
        (2.., _) if splits => fail(
            "Several paths lead into this gateway, and it also splits.",
            "Put a gateway before it that brings the paths together.",
        ),
        (_, 2..) if merges => fail(
            "Several paths leave this gateway, and it also brings paths together.",
            "Put a gateway after it that splits the paths.",
        ),
        (_, 1) if splits => match branches(p, step, state) {
            Err(uncovered) => uncovered,
            Ok(_) => fail(
                "Only one path leaves this gateway, so there is nothing to choose.",
                "Remove the gateway, or draw the other paths.",
            ),
        },
        (0 | 1, _) if merges => fail(
            "Only one path leads into this gateway, so there is nothing to bring together.",
            "Remove the gateway, or lead the other paths into it.",
        ),
        (2.., _) => fail(
            "Several paths lead directly into this step.",
            "Bring them together in a gateway before it, or give each path an end of its own.",
        ),
        (_, 2..) => fail(
            "Several paths leave this step, and nothing chooses between them.",
            "Put a gateway after it, and draw the paths from the gateway.",
        ),
        _ => fail(
            "The flow ends here while other parallel branches are still open.",
            "Lead every branch to the gateway that joins them, and put the end after it.",
        ),
    }
}

type Branches = Index<(String, UniqueList<LocalId>)>;
fn branches(p: &Process, step: &Step, state: &Fields) -> Checked<Branches> {
    let mut exits = Index::new();
    let fail = |message: String, fix: &str| graph(&step.id, &message, fix);
    let mut tested: Option<&String> = None;
    let mut remaining = BTreeSet::new();
    for edge in &step.outgoing {
        let condition = &p.routes[edge].condition;
        let default = step.default.as_ref() == Some(edge);
        let conditional = step.kind == Kind::Split && !default;
        let target = words::step(p, &p.routes[edge].target);
        if conditional != condition.is_some() {
            return Err(if conditional {
                fail(
                    format!("The path to {target} does not say when it is taken."),
                    "Give it a condition, or make it the default path of this gateway.",
                )
            } else if default {
                fail(
                    format!("The path to {target} is the default path and has a condition."),
                    "Remove the condition. The default path is taken when no other path fits.",
                )
            } else {
                fail(
                    format!("The path to {target} has a condition, and only a gateway can choose."),
                    "Remove the condition, or put a gateway before the path.",
                )
            });
        }
        if let Some(c) = condition {
            let asked = words::value(p, &c.field);
            let f = available(state, &c.field).ok_or_else(|| {
                fail(
                    format!(
                        "The path to {target} cannot be chosen: {}.",
                        words::absent(p, state, &c.field)
                    ),
                    "Ask for a value that is known on every path to this gateway.",
                )
            })?;
            if f.kind != Type::Code || f.optional {
                return Err(fail(
                    format!("The path to {target} asks for {asked}, and that is not always one code of a list."),
                    "Ask for the status of a step, or let a decision table give a code first.",
                ));
            }
            if tested.is_none() {
                tested = Some(&c.field);
                remaining.extend(f.codes.iter().cloned());
            }
            if let Some(first) = tested.filter(|first| **first != c.field) {
                return Err(fail(
                    format!(
                        "The paths ask for two different values: {} and {asked}.",
                        words::value(p, first)
                    ),
                    "Ask for one value here, and for the other one in a second gateway.",
                ));
            }
            let unknown = || {
                fail(
                    format!(
                        "The path to {target} waits for \"{}\", and {asked} is never that.",
                        c.code
                    ),
                    &format!(
                        "Use one of its codes: {}.",
                        words::listed(f.codes.iter().map(|code| code.as_str()))
                    ),
                )
            };
            let code = LocalId::new(&c.code).map_err(|_invalid_case_code| unknown())?;
            if !remaining.remove(&code) {
                return Err(if f.codes.contains(&code) {
                    fail(
                        format!("Two paths are taken for the same result \"{code}\" of {asked}."),
                        "Keep one path for each result.",
                    )
                } else {
                    unknown()
                });
            }
            exits.insert(
                edge.clone(),
                (c.field.clone(), UniqueList::new(vec![code]).unwrap()),
            );
        }
    }
    if let Some(edge) = &step.default {
        if !step.outgoing.contains(edge) {
            return Err(fail(
                format!("The default path \"{edge}\" does not leave this gateway."),
                "Name one of its own paths as the default path, or remove the default.",
            ));
        }
        let Some(tested) = tested.filter(|_| !remaining.is_empty()) else {
            return Err(fail(
                "The default path is never taken, because the other paths cover every result."
                    .into(),
                "Remove the default path, or one of the others.",
            ));
        };
        exits.insert(
            edge.clone(),
            (
                tested.clone(),
                UniqueList::new(remaining.into_iter().collect()).unwrap(),
            ),
        );
    } else if let Some(tested) = tested.filter(|_| !remaining.is_empty()) {
        return Err(fail(
            format!(
                "No path is taken for the result {} of {}.",
                words::listed(remaining.iter().map(|code| code.as_str())),
                words::value(p, tested)
            ),
            "Draw a path for each of these results, or make one path the default path.",
        ));
    }
    Ok(exits)
}
