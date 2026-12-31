// SPDX-License-Identifier: Apache-2.0
//! Static checking over the forward paths of a procedure. Exclusive merges retain
//! common fields. Matched parallel joins collect all guaranteed arm fields.
use crate::{
    fields::{field_name, local, qualified, selection},
    problem, Activity, Basis, Checked, Diagnostic, Field, Fields, FlowProvider, Index, Kind,
    Mapping, Method, Operation, Origin, Plan, Process, Protection, Step, Type,
};
use registry_platform_config::{
    identity_facts::{ActorKind, IdentityFacts},
    service_roles::{derive_roles, RoleAuthority, ServiceRoles},
};
use registry_platform_yaml::{LocalId, UniqueList};
use std::collections::{BTreeSet, VecDeque};

fn invalid(at: &str) -> Diagnostic {
    problem(
        "mapping.invalid",
        at,
        "This source is absent, unavailable on a route, or incompatible with the required type.",
        "Choose a permitted field of the declared type available on every incoming route.",
    )
}
fn graph(at: &str) -> Diagnostic {
    problem("route.invalid",at,"This route is incomplete, ambiguous, cyclic or unreachable.","Connect one start to named ends. Use exclusive splits and explicit merges, and cover every result once.")
}
mod rounds;

/// Visit each step once, after its forward predecessors. Refusals are
/// guaranteed on the named return edge, not just possible outcomes.
#[derive(Default)]
pub(crate) struct Forward {
    pub order: Vec<String>,
    pub refusals: Index<BTreeSet<String>>,
}

fn origin_error(at: &str) -> Diagnostic {
    problem(
        "mapping.origin",
        at,
        "The field does not originate from the required operation, submission or decision.",
        "Select the exact checked producer and retain its reviewed inputs.",
    )
}
/// The checker keeps this advice when no other input fits the call.
pub(crate) const OUTSIDE_FIX: &str =
    "Map a confirmed value, or accept the answer from outside as described.";

/// An answer from outside reaches an input that takes confirmed values only.
/// Name the source and every file that has to accept it.
fn outside_error(step: &Step, op: &Operation, input: &str, source: &str, file: &str) -> Diagnostic {
    let accept = if op.native.is_some() {
        format!("To accept it, ask the owner of {file} to export \"{input}\" with basis: proposed.")
    } else if let Some(request) = op
        .settings
        .get("request")
        .filter(|_| op.activity == Activity::HttpRequest)
    {
        format!("To accept it, write basis: proposed for \"{input}\" of the request \"{request}\" in flow.yaml and in {file}.")
    } else {
        format!("To accept it, write basis: proposed for \"{input}\" in {file}.")
    };
    problem(
        "mapping.origin",
        &format!("{}.{input}", step.id),
        &format!(
            "\"{input}\" of \"{}\" takes confirmed values only, and \"{source}\" is an answer from outside. {accept}",
            step.id
        ),
        OUTSIDE_FIX,
    )
}
fn missing(at: &str) -> Diagnostic {
    problem(
        "operation.unavailable",
        at,
        "This operation, selection or admission rule is unavailable.",
        "Install a matching version and select its allowed settings and roles.",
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
        // Without a filed record the case is the run, and the office checks
        // the answer against that case. There is no reference to compare.
        let unfiled = op.initiator.is_none() && op.correlates.is_empty();
        return (unfiled
            || op.correlates.iter().any(|(out, input)| {
                op.origins.contains_key(input)
                    && op
                        .inputs
                        .get(input)
                        .is_some_and(|f| f.kind == Type::Reference && f.basis == Basis::Confirmed)
                    && op
                        .outputs
                        .get(out)
                        .is_some_and(|f| f.kind == Type::Reference && !f.optional)
            }))
            && op.outputs.values().all(|f| f.basis == Basis::Confirmed);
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
        return Err(missing(""));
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
            return Err(missing(""));
        }
    }
    for (name, ops) in &provider.operations {
        if !local(name) || ops.is_empty() || ops.len() > 128 {
            return Err(missing(""));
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
                    return Err(missing(name));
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
            if let Some(issue) = op
                .native
                .as_ref()
                .filter(|n| {
                    op.activity == Activity::RunRegistryAction && n.action_revision.is_some()
                })
                .and_then(|_| op.immediate_result_issue())
            {
                let member = issue.at.split('/').nth(2).unwrap_or_default();
                return Err(problem(
                    "operation.result",
                    &format!("{name}.{member}"),
                    issue.message,
                    &format!("{} Then export the contract again.", issue.fix),
                ));
            }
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
                return Err(origin_error(name));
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
                return Err(missing(name));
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
            .and_then(|c| c.machine.as_ref())
            .is_some_and(|m| m.roles.iter().any(|id| id.as_str() == role))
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
        let p = self.processes.get(process).ok_or_else(|| missing(""))?;
        let absent = || missing(&p.id);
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

    fn trigger(&self, p: &Process) -> Checked<Fields> {
        let start = &p.steps[&p.start];
        // The loader has already matched the callers with this start.
        if start.reference == "scheduled" {
            return Ok(crate::schedule::input_fields());
        }
        let (alias, key) = start
            .reference
            .split_once('.')
            .ok_or_else(|| missing(&p.start))?;
        let event = start.kind == Kind::Event;
        if !event && alias == "local" {
            return self
                .local
                .get(key)
                .cloned()
                .ok_or_else(|| missing(&p.start));
        }
        let contract = self.contracts.get(alias).ok_or_else(|| missing(&p.start))?;
        let trigger = if event {
            contract.events.get(key)
        } else {
            contract.requests.get(key)
        }
        .ok_or_else(|| missing(&p.start))?;
        if event && start.settings.get("version") != Some(&trigger.version) {
            return Err(missing(&p.start));
        }
        Ok(trigger.fields.clone())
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
        let error = || origin_error(at);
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
                .ok_or_else(|| origin_error(&at))?;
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
                    || op.initiator.is_none()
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
        let op = self.operation(step).ok_or_else(|| missing(id))?;
        let alias = step.reference.split_once('.').unwrap().0;
        if op.activity.human() != (step.kind == Kind::User)
            || self.callable(&p.id).is_none()
                && !p
                    .definition
                    .as_service
                    .as_ref()
                    .is_some_and(|s| s.products.iter().any(|v| v.as_str() == alias))
        {
            return Err(missing(id));
        }
        if let Some(timer) = p.timers.get(id) {
            if let Some(wait) = &op.wait {
                let longest = u64::from(wait.maximum_wait_seconds.get());
                if timer.seconds > longest {
                    return Err(problem(
                        "timer.selection",
                        &timer.id,
                        &format!("The deadline is longer than this step may wait, which is {longest} seconds."),
                        &format!("Shorten the timer to at most {longest} seconds, or raise maximumProposalWaitSeconds in the register's contract."),
                    ));
                }
            } else if !op.enforces_expiry {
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
            return Err(origin_error(id));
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
                    let from = available(fields, source).ok_or_else(|| invalid(&at))?;
                    if self.capability_version.is_some()
                        && op.exclusive_key.as_ref() == Some(k)
                        && (from.basis != Basis::Confirmed || from.optional)
                    {
                        return Err(origin_error(&at));
                    }
                    // An input that declares basis: proposed takes any answer
                    // from outside. An origin it names must still match.
                    let contract = &self.contracts[alias];
                    if from.basis == Basis::Proposed && contract.capability_version.is_some() {
                        if constraint.is_some_and(|o| {
                            f.basis != Basis::Proposed
                                || o.basis != Some(Basis::Proposed)
                                || !op.requires.iter().any(|proof| {
                                    proof.group == o.group
                                        && proof.provider == o.provider
                                        && proof.operation == o.operation
                                })
                        }) {
                            return Err(origin_error(&at));
                        }
                        if f.basis != Basis::Proposed {
                            let file = format!("contracts/providers/{}.json", contract.provider);
                            return Err(outside_error(step, op, k, source, &file));
                        }
                    }
                    if self.composition.is_some() && from.is_nested() {
                        crate::nested::projection_shape(from, f, &at)?;
                    } else if !f.accepts_type(from) {
                        return Err(invalid(&at));
                    }
                }
                Some(Mapping::Value(v)) if constraint.is_none() && f.literal(v).is_some() => {}
                _ => return Err(invalid(&at)),
            }
        }
        if let Some(extra) = step.inputs.keys().find(|k| !op.inputs.contains_key(*k)) {
            return Err(invalid(&format!("{id}.{extra}")));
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
            let chosen = candidates.next().ok_or_else(|| origin_error(&at))?;
            if candidates.next().is_some() {
                return Err(origin_error(&at));
            }
            // Several fields of a finding can share a role. A separate
            // required finding needs its own completed question, regardless
            // of identical policy names, returned fields or status codes.
            let producer = &chosen[required.group.as_str()];
            if self
                .operation(p.source_step(producer).ok_or_else(|| origin_error(&at))?)
                .is_some_and(|source| source.activity == Activity::AskAnOffice)
                && answer_roles
                    .insert(producer.clone(), &required.group)
                    .is_some_and(|role| role != &required.group)
            {
                return Err(origin_error(&at));
            }
            groups = chosen;
        }
        let initiator = if let Some(source) = &op.initiator {
            let at = format!("{id}.initiator");
            let producer = groups
                .get(source.group.as_str())
                .ok_or_else(|| origin_error(&at))?;
            let key = format!("{producer}.{}", source.field);
            self.origin(p, fields, &mut groups, source, &key, &at)?;
            if available(fields, &key).is_none_or(|f| {
                f.kind != Type::Reference || f.basis != Basis::Confirmed || f.optional
            }) {
                return Err(invalid(&at));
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

    fn check_decision(&self, step: &Step, fields: &Fields, inputs: &mut Fields) -> Checked<Fields> {
        let d = self.decisions.get(&step.reference).ok_or_else(|| {
            problem(
                "decision.unknown",
                &step.id,
                &format!("No declared decision named {}.", step.reference),
                "Check the decision ID in the process and the decisions list in flow.yaml.",
            )
        })?;
        for (name, ty) in &d.inputs {
            let fail = || invalid(&format!("{}.{name}", step.id));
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
        if inputs.len() != step.inputs.len() {
            return Err(invalid(&step.id));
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
        self.check_routes(p, query, BTreeSet::new()).map(|_| ())
    }

    pub(crate) fn check_routes(
        &self,
        p: &mut Process,
        query: &mut crate::authoring::Query,
        repeat_ends: BTreeSet<&str>,
    ) -> Checked<Forward> {
        // An invalid number does not prevent checking independent mappings
        // and conditions. Never cost a process with an invalid multiplier.
        let mut errors: Vec<_> = p
            .rounds
            .iter()
            .filter(|(_, rule)| !(2..=10_000).contains(&rule.maximum_rounds))
            .map(|(site, _)| rounds::limit(site))
            .collect();
        let checked = self.check_forward(p, query, repeat_ends, &mut errors);
        if errors.is_empty() {
            return checked;
        }
        let first = errors.remove(0);
        query.additional.extend(errors);
        query.additional.extend(checked.err());
        Err(first)
    }

    fn check_forward(
        &self,
        p: &mut Process,
        query: &mut crate::authoring::Query,
        repeat_ends: BTreeSet<&str>,
        errors: &mut Vec<Diagnostic>,
    ) -> Checked<Forward> {
        p.input = match self.callable(&p.id) {
            Some(c) => c.inputs.clone(),
            None => self.trigger(p)?,
        };
        if let Some(s) = &p.definition.as_service {
            if s.products.is_empty()
                || s.products.iter().any(|a| {
                    !self.contracts.contains_key(a.as_str())
                        || self.composition.is_none()
                            && !p.steps.values().any(|step| {
                                matches!(step.kind, Kind::Service | Kind::User)
                                    && step
                                        .reference
                                        .split_once('.')
                                        .is_some_and(|(alias, _)| alias == a.as_str())
                            })
                })
            {
                return Err(missing(&p.id));
            }
        }
        p.check_rounds(errors)?;
        for id in p.timers.keys() {
            let Some(step) = p.steps.get(id) else {
                return Err(graph(id));
            };
            if step.kind != Kind::User && self.operation(step).is_none_or(|op| op.wait.is_none()) {
                return Err(problem(
                    "timer.step",
                    id,
                    "This step cannot have a deadline.",
                    "Attach the timer to a step that asks an office or waits for a reviewed change.",
                ));
            }
        }
        let mut open = Index::new();
        for (id, recheck) in &p.rechecks {
            open.insert(id.clone(), self.check_recheck(p, id, recheck)?);
        }
        for (id, codes) in open {
            if let Some(recheck) = p.rechecks.get_mut(&id) {
                recheck.open = codes;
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
        let mut automatic = Index::from([(p.start.clone(), BTreeSet::from([p.start.clone()]))]);
        let mut forward = Forward::default();
        let mut partial: Index<(usize, Fields)> = Index::new();
        let mut seen = BTreeSet::new();
        let mut scopes = crate::authoring::Scopes::default();
        let mut costs = Index::<crate::Work>::new();
        while let Some((id, mut state)) = queue.pop_front() {
            forward.order.push(id.clone());
            let step = &p.steps[&id];
            let path = regions.get(&id).cloned().unwrap_or_default();
            if !seen.insert(id.clone()) {
                return Err(graph(&id));
            }
            let round = p.rounds.get(&id);
            let mut origins = automatic.remove(&id).unwrap_or_default();
            if round.is_some() {
                if !path.is_empty() {
                    return Err(rounds::parallel(&id));
                }
                origins.insert(id.clone());
            }
            if !rounds::automatic(self, step) {
                origins.clear();
            }
            if step.kind == Kind::End && origins.contains(&p.start) {
                p.automatic = true;
            }
            rounds::information(self, p, step)?;
            scopes.node(self, query, p, step, &state);
            let incoming = step.incoming.len();
            let outgoing = step.outgoing.len();
            let valid = match step.kind {
                Kind::Callable | Kind::Event | Kind::Request | Kind::Timer | Kind::Recheck => {
                    incoming == 0 && outgoing == 1
                }
                Kind::Fork | Kind::Split => incoming == 1 && outgoing >= 2,
                Kind::Merge if round.is_some() => incoming >= 2 && (1..=2).contains(&outgoing),
                Kind::Join | Kind::Merge => incoming >= 2 && outgoing == 1,
                Kind::End => incoming == 1 && outgoing == 0 && path.is_empty(),
                _ => incoming == 1 && outgoing == 1,
            };
            if !valid {
                return Err(graph(&id));
            }
            let mut hidden = None;
            let mut evidence = Vec::new();
            let mut roles = Index::new();
            let mut decision_inputs = Fields::new();
            let outputs = match step.kind {
                Kind::Callable | Kind::Event | Kind::Request => p.input.clone(),
                Kind::Call => self.call_outputs(p, step, &state)?,
                Kind::Wait => {
                    self.check_wait(step, &state)?;
                    Fields::new()
                }
                Kind::Local if self.capability_version.is_none() => return Err(missing(&id)),
                Kind::Local => crate::local::check(self, p, step, &state, &mut decision_inputs)?,
                Kind::Decide => self.check_decision(step, &state, &mut decision_inputs)?,
                Kind::Service | Kind::User => {
                    let checked = self
                        .check_call(p, step, &state)
                        .map_err(|d| query.failed(self, p, step, &state, d))?;
                    hidden = checked.initiator;
                    evidence = checked.evidence;
                    roles = checked.roles;
                    let fields = checked.fields;
                    if let Some(recheck) = p.rechecks.get(&id) {
                        if !state.contains_key(recheck.field()) {
                            return Err(recheck_read(&id, recheck));
                        }
                    }
                    for event in p.events(&id) {
                        regions.insert(event.clone(), path.clone());
                        queue.push_back((event.clone(), state.clone()));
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
                            return Err(graph(&id));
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
                        if map
                            .source()
                            .and_then(|k| available(&state, k))
                            .is_none_or(|f| !f.publish)
                        {
                            return Err(invalid(&format!("{id}.{name}")));
                        }
                    }
                    self.check_end(p, step, &state)?
                }
                Kind::Merge if round.is_some() => rounds::information_field(),
                Kind::Fork
                | Kind::Join
                | Kind::Split
                | Kind::Merge
                | Kind::Timer
                | Kind::Recheck => Fields::new(),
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
                return Err(graph(&id));
            }
            let exits = branches(p, step, &state)?;
            for edge in &step.outgoing {
                let route = &p.routes[edge];
                let mut next = state.clone();
                if let Some((field, codes)) = exits.get(edge) {
                    next.get_mut(field).unwrap().codes = codes.clone();
                }
                // Ordinary exits carry this visit's fields. Exhaustion starts
                // at the merge itself, before any body fields were introduced.
                scopes.edge(query, p, route, &next);
                let target = &p.steps[&route.target];
                let mut next_path = path.clone();
                if step.kind == Kind::Fork {
                    next_path.push((id.clone(), edge.clone()));
                }
                if p.returning(edge) {
                    if !next_path.is_empty() {
                        return Err(rounds::parallel(&target.id));
                    }
                    if origins.contains(&target.id) && round.is_none_or(|r| r.exhausted != *edge) {
                        return Err(rounds::automatic_return(&target.id));
                    }
                    let refused = next
                        .iter()
                        .filter_map(|(name, f)| {
                            let id = name.strip_suffix(".status")?;
                            (f.basis == Basis::Confirmed
                                && f.codes.len() == 1
                                && f.codes[0].as_str() == "refused")
                                .then(|| id.to_owned())
                        })
                        .collect();
                    forward.refusals.insert(edge.clone(), refused);
                    continue;
                }
                // A join needs every arm. One automatic alternative suffices
                // at an exclusive merge. Exhaustion follows a complete round.
                if round.is_none_or(|r| r.exhausted != *edge) {
                    automatic
                        .entry(target.id.clone())
                        .and_modify(|prior| {
                            if target.kind == Kind::Join {
                                prior.retain(|start| origins.contains(start));
                            } else {
                                prior.extend(origins.iter().cloned());
                            }
                        })
                        .or_insert_with(|| origins.clone());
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
                    return Err(graph(&target.id));
                }
                let entries =
                    target.incoming.len() - p.rounds.get(&target.id).map_or(0, |r| r.back.len());
                if entries > 1 {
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
                    if entry.0 < entries {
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
            if self.composition.is_some() || decision_inputs.values().any(|f| f.step.is_some()) {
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
                return Err(graph(&fork));
            }
            p.steps.get_mut(&fork).unwrap().reference.clone_from(&join);
            p.steps.get_mut(&join).unwrap().reference = fork;
        }
        if let Some(open) = p
            .steps
            .values()
            .find(|s| matches!(s.kind, Kind::Fork | Kind::Join) && s.reference.is_empty())
        {
            return Err(graph(&open.id));
        }
        if let Some(id) = p.steps.keys().find(|s| !seen.contains(*s)) {
            return Err(graph(id));
        }
        // Paths can be costed once every fork has its matching join.
        if errors.is_empty() && self.capability_version.is_some() {
            let peak = self.work_for(p, &costs)?;
            p.work = (peak != crate::Work::default()).then_some(peak);
        }
        scopes.finish(query, self, p);
        Ok(forward)
    }

    /// Returns the codes that no event names. They are no error.
    fn check_recheck(
        &self,
        p: &Process,
        id: &str,
        recheck: &crate::Recheck,
    ) -> Checked<Vec<String>> {
        let step = p.steps.get(id).ok_or_else(|| graph(id))?;
        if step.kind != Kind::User && self.operation(step).is_none_or(|op| op.wait.is_none()) {
            return Err(problem(
                "recheck.step",
                id,
                "This step cannot be left by a condition.",
                "Attach the condition event to a step that asks an office or a person, or waits for a reviewed change.",
            ));
        }
        let read = p
            .steps
            .get(recheck.step())
            .and_then(|read| self.operation(read))
            .filter(|op| op.plain_read())
            .ok_or_else(|| recheck_read(id, recheck))?;
        let (name, field) = recheck
            .field()
            .split_once('.')
            .and_then(|(_, name)| Some((name, read.outputs.get(name)?)))
            .filter(|(_, field)| field.kind == Type::Code)
            .ok_or_else(|| recheck_read(id, recheck))?;
        for (event, crate::Condition { code, .. }) in &recheck.exits {
            if !field.codes.iter().any(|c| c.as_str() == code) {
                return Err(problem(
                    "recheck.code",
                    event,
                    &format!("{} never answers {code}.", recheck.field()),
                    &format!(
                        "Use one of its codes: {}.",
                        field
                            .codes
                            .iter()
                            .map(|c| c.as_str())
                            .collect::<Vec<_>>()
                            .join(", ")
                    ),
                ));
            }
            if name == "status" && read.http.as_ref().is_some_and(|http| !http.states(code)) {
                return Err(problem(
                    "recheck.unclear",
                    event,
                    &format!("{code} is no clear answer of the other system. A 404 can also mean that a right is missing, and no answer says nothing."),
                    "Use the status of an answer 200 to 299 or 410, or compare a code from the answer itself.",
                ));
            }
        }
        Ok(field
            .codes
            .iter()
            .map(|code| code.to_string())
            .filter(|code| recheck.exits.values().all(|c| c.code != *code))
            .collect())
    }
}

fn recheck_read(id: &str, recheck: &crate::Recheck) -> Diagnostic {
    problem(
        "recheck.read",
        id,
        &format!("{} is not a code that an earlier read of this process returned on every path to {id}.", recheck.field()),
        "Compare a code of a step before this one that reads a record or asks another system without changing anything. The flow repeats that read while this step waits.",
    )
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
type Branches = Index<(String, UniqueList<LocalId>)>;
fn branches(p: &Process, step: &Step, state: &Fields) -> Checked<Branches> {
    let mut exits = Index::new();
    let fail = || graph(&step.id);
    let mut tested = None;
    let mut remaining = BTreeSet::new();
    for edge in &step.outgoing {
        let condition = &p.routes[edge].condition;
        let default = step.default.as_ref() == Some(edge);
        let conditional = step.kind == Kind::Split && !default;
        if conditional != condition.is_some() {
            return Err(fail());
        }
        if let Some(c) = condition {
            let f = available(state, &c.field).ok_or_else(fail)?;
            if c.missing() {
                // A missing value is never a new code or a verified finding.
                // Neither arm narrows the source into a mandatory field.
                if f.optional
                    && step.outgoing.len() == 2
                    && step.default.as_ref().is_some_and(|e| {
                        step.outgoing.contains(e) && p.routes[e].condition.is_none()
                    })
                {
                    return Ok(exits);
                }
                return Err(fail());
            }
            if f.kind != Type::Code || f.optional {
                return Err(fail());
            }
            if tested.is_none() {
                tested = Some(&c.field);
                remaining.extend(f.codes.iter().cloned());
            }
            let code = LocalId::new(&c.code).map_err(|_invalid_case_code| fail())?;
            if tested != Some(&c.field) || !remaining.remove(&code) {
                return Err(fail());
            }
            exits.insert(
                edge.clone(),
                (c.field.clone(), UniqueList::new(vec![code]).unwrap()),
            );
        }
    }
    if let Some(edge) = &step.default {
        if !step.outgoing.contains(edge) || remaining.is_empty() {
            return Err(fail());
        }
        exits.insert(
            edge.clone(),
            (
                tested.ok_or_else(fail)?.clone(),
                UniqueList::new(remaining.into_iter().collect()).unwrap(),
            ),
        );
    } else if !remaining.is_empty() {
        return Err(fail());
    }
    Ok(exits)
}
