// SPDX-License-Identifier: Apache-2.0
//! Owner review of a checked model. Only declared names and limits enter this
//! view. Input values, examples, result values and proof handles stay out.
use crate::limits::PathMerge;
use crate::{Activity, Index, Kind, Plan, Process, Step, Wait};
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct OwnerSummary {
    pub services: Index<ProcessSummary>,
    pub procedures: Index<ProcessSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub changes: Option<Vec<String>>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct ProcessSummary {
    pub roles: Vec<String>,
    pub maximum_requests: u64,
    pub maximum_attempts: u64,
    /// Independent maxima for a run with rounds, including called procedures.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_questions: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_writes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub maximum_messages: Option<u64>,
    // Conservative bounds on logical requests per run. Each recipient can
    // have a different worst route. These maxima need not be attainable
    // together or add up to maximum_requests.
    pub recipients: Index<u64>,
    pub statements: Vec<String>,
}

impl ProcessSummary {
    pub(crate) fn round_work(&self) -> Option<String> {
        let count = |n, noun| format!("{n} {noun}{}", if n == 1 { "" } else { "s" });
        Some(format!(
            "The maximum requests per run are {} (including decisions), {} and {}.",
            count(self.maximum_questions?, "office question"),
            count(self.maximum_writes?, "registry write"),
            count(self.maximum_messages?, "message")
        ))
    }
}

impl Process {
    pub(crate) fn round_statement(&self, step: &Step) -> Option<String> {
        let rule = self.rounds.get(&step.id)?;
        let body = step.outgoing.iter().find(|e| **e != rule.exhausted)?;
        Some(format!(
            "The merge {}.{} allows up to {} rounds, each starting at {}. A return in the last round goes to {}.",
            self.id,
            step.id,
            rule.maximum_rounds,
            self.routes[body].target,
            self.routes[&rule.exhausted].target
        ))
    }
}

impl crate::Condition {
    pub(crate) fn description(&self) -> String {
        let value = if self.missing() {
            "missing (no value was returned)"
        } else {
            &self.code
        };
        format!("{} is {value}", self.field)
    }
}

impl crate::schedule::Schedule {
    pub(crate) fn when(&self) -> String {
        let days = self
            .weekdays
            .iter()
            .map(|day| format!("{day:?}"))
            .collect::<Vec<_>>()
            .join(", ");
        format!("{days} at {} in {}", self.at, self.timezone)
    }

    pub(crate) fn description(&self) -> String {
        format!(
            "Schedule {} can start this service on {}. The last allowed minute is {} after the scheduled time, before the next slot. Flow skips a start if the previous run is still open. A missing local time moves to the first valid instant and a repeated time runs once at the earlier instant. Timezone rules {}",
            self.id, self.when(), self.late_start_minutes.get(), crate::schedule::RULES_REVISION
        )
    }
}

// Each recipient can see a different worst case. Count successive invocations
// independently but take maxima over alternative routes, including expiry.
#[derive(Clone, Default)]
struct Exposure {
    legacy_requests: u64,
    legacy_attempts: u64,
    questions: u64,
    writes: u64,
    messages: u64,
    recipients: Index<u64>,
}

impl Exposure {
    fn include(&mut self, other: &Self, path: PathMerge) -> Option<()> {
        let combine = |a: u64, b: u64| match path {
            PathMerge::Alternative => Some(a.max(b)),
            PathMerge::Parallel => a.checked_add(b),
            PathMerge::Sequence(count) => a.checked_add(b.checked_mul(count)?),
        };
        self.legacy_requests = combine(self.legacy_requests, other.legacy_requests)?;
        self.legacy_attempts = combine(self.legacy_attempts, other.legacy_attempts)?;
        self.questions = combine(self.questions, other.questions)?;
        self.writes = combine(self.writes, other.writes)?;
        self.messages = combine(self.messages, other.messages)?;
        for (recipient, count) in &other.recipients {
            let at = self.recipients.entry(recipient.clone()).or_default();
            *at = combine(*at, *count)?;
        }
        Some(())
    }
}

fn exposure(plan: &Plan, p: &Process, cache: &mut Index<Exposure>) -> Exposure {
    if let Some(known) = cache.get(&p.id) {
        return known.clone();
    }
    let visit = |s: &Step, _, current: &mut Exposure| {
        if s.kind == Kind::Call {
            let child = exposure(plan, &plan.processes[&s.reference], cache);
            current.include(&child, PathMerge::Sequence(s.call_count()?))?;
        } else if matches!(s.kind, Kind::User | Kind::Service) {
            let op = plan.operation(s)?;
            current.questions += u64::from(op.activity.human());
            current.writes += u64::from(op.activity == Activity::RunRegistryAction);
            current.messages += u64::from(op.activity == Activity::SendMessage);
            // Only legacy plans lack scalar bounds. They contain no
            // call activities, so only these direct operations count.
            if plan.composition.is_none() {
                current.legacy_requests += 1;
                current.legacy_attempts += u64::from(op.recovery.maximum_attempts.get());
            }
            *current
                .recipients
                .entry(op.recipient.to_string())
                .or_default() += 1;
        }
        Some(())
    };
    let peak = p
        .path_bound(visit, Exposure::include)
        .expect("checked request bounds");
    cache.insert(p.id.clone(), peak.clone());
    peak
}

fn fields<T>(fields: &Index<T>) -> String {
    if fields.is_empty() {
        "no fields".into()
    } else {
        fields.keys().cloned().collect::<Vec<_>>().join(", ")
    }
}

impl Step {
    /// Safe for both owner review and an example trace. Mapping literals and
    /// the actual values supplied by the caller never enter this view.
    pub(crate) fn mapped_fields(&self) -> String {
        if self.inputs.is_empty() {
            return "no fields".into();
        }
        self.inputs
            .iter()
            .map(|(field, mapping)| {
                let port = if field.is_empty() { "items" } else { field };
                match mapping.source() {
                    Some(source) => format!("{port} from {source}"),
                    None => format!("{port} from a constant"),
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    }
}

fn elapsed(seconds: u64) -> String {
    for (size, unit) in [
        (86400, "day"),
        (3600, "hour"),
        (60, "minute"),
        (1, "second"),
    ] {
        if seconds.is_multiple_of(size) {
            let n = seconds / size;
            return format!("{n} {unit}{}", if n == 1 { "" } else { "s" });
        }
    }
    unreachable!()
}

fn activity(kind: Activity) -> &'static str {
    match kind {
        Activity::ReadRecord => "reads a record",
        Activity::CallExternal => "calls a named external operation",
        Activity::CheckEvidence => "checks an Evidence answer",
        Activity::RequestPresentation => "requests a wallet presentation",
        Activity::OfferCredential => "offers a credential",
        Activity::CheckCredentialStatus => "checks credential status",
        Activity::ProposalOperation => "sends a Proposal command",
        Activity::AwaitProposal => "observes a Proposal",
        Activity::HttpRequest => "sends an HTTP request",
        Activity::AskAnOffice => "handles an office task",
        Activity::RequestDecision => "decides the request",
        Activity::RunRegistryAction => "performs the registry action",
        Activity::NotifyASystem => "receives a notification",
        Activity::RenderDocument => "renders a document",
        Activity::StoreDocument => "stores a document",
        Activity::GrantDocumentAccess => "grants document access",
        Activity::SendMessage => "sends a message",
    }
}

/// Where a message gets its address, so that an operator can see who may
/// receive it. The address itself is never printed.
fn destination(
    op: &crate::Operation,
    process: &crate::Process,
    step: &crate::Step,
) -> Option<String> {
    if op.activity != Activity::SendMessage {
        return None;
    }
    Some(match step.inputs.get("to")? {
        crate::Mapping::From(path) => {
            let (id, field) = path.split_once('.')?;
            let from = process.source_step(id).map_or(id, crate::recovery::called);
            format!("The message goes to \"{field}\" of \"{from}\". ")
        }
        crate::Mapping::Value(to) if crate::recovery::names_an_office(to) => {
            format!("The message goes to the office \"{to}\" of the operator's list. ")
        }
        crate::Mapping::Value(_) => "The message goes to one fixed address. ".into(),
    })
}

/// How a delivery step recovers, and every value that the author of an office
/// task or a register action left out.
fn delivery(op: &crate::Operation, process: &crate::Process, step: &crate::Step) -> Option<String> {
    let kept = match op.activity {
        Activity::RenderDocument => {
            "Flow holds the first PDF it receives until the last step that stores it has finished, or until the run ends. Without such a step it deletes the PDF at once. Document Generation keeps no copy.".into()
        }
        Activity::StoreDocument => {
            "Document Store keeps the document. After a cancel, no further upload is sent.".into()
        }
        Activity::GrantDocumentAccess => format!(
            "The person can open the document for {} from the moment access is given. A cancel does not take access back.",
            elapsed(u64::from(crate::recovery::access_hours(op.settings.get("expiryHours")?)?) * 3_600)
        ),
        Activity::SendMessage => format!(
            "The step ends when the message is {} (evidence).",
            op.settings.get("evidence")?
        ),
        Activity::AskAnOffice | Activity::RequestDecision if op.recovery.left_out => format!(
            "Flow asks for the answer every {}.",
            elapsed(u64::from(
                op.recovery.reconciliation_interval_seconds?.get()
            ))
        ),
        Activity::RunRegistryAction if op.recovery.left_out => {
            "The register keeps the key of the request, so the action takes effect once.".into()
        }
        _ => return None,
    };
    let sent = destination(op, process, step).unwrap_or_default();
    let recovery = &op.recovery;
    let tries = recovery.maximum_attempts.get();
    Some(format!(
        "{sent}Flow tries up to {tries} {}, {} apart, for at most {}. A receipt counts for {}. {kept}",
        if tries == 1 { "time" } else { "times" },
        elapsed(u64::from(recovery.retry_delay_seconds.get())),
        elapsed(u64::from(recovery.window_seconds.get())),
        elapsed(u64::from(recovery.evidence_seconds.get())),
    ))
}

fn table(step: &Step) -> bool {
    step.kind == Kind::Decide
        || matches!(step.local, Some(crate::local::Local::Each { .. }))
            && !step.reference.is_empty()
}

impl Plan {
    /// Summarize the current plan in isolation unless a previous plan was
    /// explicitly provided. No package lookup or automatic version selection.
    pub fn owner_summary(&self, previous: Option<&Plan>) -> OwnerSummary {
        let mut result = OwnerSummary {
            services: Index::new(),
            procedures: Index::new(),
            changes: None,
        };
        let mut cache = Index::new();
        for (id, p) in &self.processes {
            let report = self.describe(p, exposure(self, p, &mut cache));
            if self.callable(id).is_some() {
                result.procedures.insert(id.clone(), report);
            } else {
                result.services.insert(id.clone(), report);
            }
        }
        if let Some(prior) = previous {
            result.changes = Some(result.changes_since(self, prior));
        }
        result
    }

    fn describe(&self, p: &Process, exposures: Exposure) -> ProcessSummary {
        let roles: Vec<_> = p
            .definition
            .callers
            .iter()
            .flat_map(crate::Callers::roles)
            .map(|(_, _, role, _)| role.to_string())
            .collect();
        let start = &p.steps[&p.start];
        let mut lines = vec![self.start_sentence(&p.id)];
        if let Some(schedule) = self.schedule(&p.id) {
            lines.push(format!(
                "{}. The clock supplies {}.",
                schedule.description(),
                fields(&p.input)
            ));
        } else if start.kind == Kind::Callable {
            lines.push(format!(
                "The calling flow supplies {} and provides the authority for the work.",
                fields(&p.input)
            ));
        } else {
            let origin = start
                .reference
                .split_once('.')
                .and_then(|(key, _)| self.contracts.get(key))
                .map(|c| format!(" from {}", c.provider))
                .unwrap_or_default();
            lines.push(if start.kind == Kind::Event {
                format!(
                    "The event {}{origin} supplies {}.",
                    start.reference,
                    fields(&p.input)
                )
            } else {
                format!(
                    "The request {}{origin} supplies {}.",
                    start.reference,
                    fields(&p.input)
                )
            });
        }
        if let Some(service) = &p.definition.as_service {
            let providers = service
                .products
                .iter()
                .map(|alias| self.contracts[alias.as_str()].provider.as_str())
                .collect::<Vec<_>>();
            lines.push(format!("The service acts as {} and needs permission at {} for its own work and the procedures it calls.", service.role, providers.join(", ")));
        }
        if let Some(days) = self
            .composition
            .as_ref()
            .and_then(|c| c.deadlines_days.get(&p.id))
        {
            lines.push(format!(
                "The run deadline is {} after admission.",
                elapsed(u64::from(*days) * 86400)
            ));
        }
        // List each reachable definition once. Edges retain all caller paths
        // without expanding a shared child into exponentially many copies.
        let mut has_rounds = false;
        for id in self.reachable(&p.id) {
            let body = &self.processes[id];
            has_rounds |= !body.rounds.is_empty();
            for s in body.steps.values() {
                let at = format!("{id}.{}", s.id);
                if let Some(line) = body.round_statement(s) {
                    lines.push(line);
                } else if table(s) {
                    lines.push(format!(
                        "At {at}, the {} decision table evaluates {}.",
                        s.reference,
                        s.mapped_fields()
                    ));
                    if let Some(explanation) = self.decisions[&s.reference].explanation() {
                        lines.push(explanation);
                    }
                } else if let Some(wait) = &s.wait {
                    let when = match wait {
                        Wait::Delay(seconds) => format!("for {}", elapsed(*seconds)),
                        Wait::Instant(t) => format!("until {t}"),
                        Wait::Field(f) => format!("until the time in {f}"),
                    };
                    let target = &body.routes[&s.outgoing[0]].target;
                    lines.push(format!(
                        "At {at}, the process waits {when} before continuing to {id}.{target}."
                    ));
                } else if s.kind == Kind::End {
                    if self.callable(id).is_some() {
                        lines.push(format!(
                            "The procedure {id} can return {} with {}.",
                            s.id,
                            fields(&s.local_outputs)
                        ));
                    } else {
                        lines.push(format!(
                            "The service {id} can end as {} and return {}.",
                            s.id,
                            fields(&s.inputs)
                        ));
                    }
                } else if s.kind == Kind::Split {
                    for edge in &s.outgoing {
                        let route = &body.routes[edge];
                        let when = match &route.condition {
                            Some(c) => format!("when {}", c.description()),
                            None => "for all other outcomes".to_owned(),
                        };
                        lines.push(format!(
                            "At {at}, the process goes to {id}.{} {when}.",
                            route.target
                        ));
                    }
                } else if s.kind == Kind::Call {
                    lines.push(format!(
                        "{at} calls {} with {}.",
                        s.reference,
                        s.mapped_fields()
                    ));
                } else if matches!(s.kind, Kind::User | Kind::Service) {
                    let op = self.operation(s).expect("checked operation");
                    let (alias, operation) =
                        s.reference.split_once('.').expect("checked reference");
                    let provider = &self.contracts[alias].provider;
                    lines.push(format!(
                        "At {at}, the recipient {} sees {} for {} and {} through {provider}.{operation}.",
                        op.recipient,
                        s.mapped_fields(),
                        op.purpose,
                        activity(op.activity)
                    ));
                    if self.composition.is_some() {
                        lines.extend(delivery(op, body, s).map(|line| format!("At {at}, {line}")));
                    }
                    if let Some(note) = op.unproven_note() {
                        lines.push(format!("At {at}, {note}"));
                    }
                    if let Some(timer) = body.timers.get(&s.id) {
                        lines.push(format!(
                            "The deadline at {at} is {}.",
                            elapsed(timer.seconds)
                        ));
                    }
                    if let Some(recheck) = body.rechecks.get(&s.id) {
                        lines.push(format!(
                            "While {at} waits, the process repeats {id}.{} about every {}. It leaves {at} if {} is {}. {at} stays open on any other answer{}.",
                            recheck.step(),
                            elapsed(recheck.seconds),
                            recheck.field(),
                            recheck.exits.values().map(|c| c.code.as_str()).collect::<Vec<_>>().join(" or "),
                            if recheck.open.is_empty() { String::new() } else { format!(" ({})", recheck.open.join(", ")) },
                        ));
                    }
                }
            }
        }
        let (maximum_requests, maximum_attempts) = self
            .composition
            .as_ref()
            .and_then(|c| c.bounds.get(&p.id))
            .map(|b| (b.requests, b.attempts))
            .unwrap_or((exposures.legacy_requests, exposures.legacy_attempts));
        if maximum_requests > 0 {
            lines.push(format!("A run can make up to {maximum_requests} external {} and up to {maximum_attempts} delivery {}.",
                if maximum_requests==1 {"request"} else {"requests"},
                if maximum_attempts==1 {"attempt"} else {"attempts"}));
        }
        for (who, count) in &exposures.recipients {
            lines.push(format!(
                "{who} can receive up to {count} {} per run.",
                if *count == 1 { "request" } else { "requests" }
            ));
        }
        if maximum_requests == 0 {
            lines.push("This process makes no external requests. Cancellation leaves no external work to settle.".into());
        } else {
            lines.push("If you cancel, recipients keep information already shared. Completed work remains in effect and requests already sent can still take effect.".into());
        }
        let mut summary = ProcessSummary {
            roles,
            maximum_requests,
            maximum_attempts,
            maximum_questions: has_rounds.then_some(exposures.questions),
            maximum_writes: has_rounds.then_some(exposures.writes),
            maximum_messages: has_rounds.then_some(exposures.messages),
            recipients: exposures.recipients,
            statements: lines,
        };
        summary.statements.extend(summary.round_work());
        summary
    }

    pub(crate) fn reachable<'a>(&'a self, root: &'a str) -> BTreeSet<&'a str> {
        let mut ids = BTreeSet::new();
        let mut stack = vec![root];
        while let Some(id) = stack.pop() {
            if ids.insert(id) {
                stack.extend(
                    self.processes[id]
                        .steps
                        .values()
                        .filter(|s| s.kind == Kind::Call)
                        .map(|s| s.reference.as_str()),
                );
            }
        }
        ids
    }

    pub(crate) fn affected_procedures(
        &self,
        prior: &Self,
        include_definitions: bool,
    ) -> Vec<String> {
        let mut lines = Vec::new();
        let changed: BTreeSet<_> = self
            .processes
            .keys()
            .filter(|id| self.definition_changed(id, prior))
            .map(String::as_str)
            .collect();
        for id in self
            .processes
            .keys()
            .filter(|id| prior.processes.contains_key(*id))
        {
            for affected in self.reachable(id).intersection(&changed) {
                if id == affected && !include_definitions {
                    continue;
                }
                if id == affected {
                    lines.push(format!(
                        "The reviewed definition, rules or provider contracts for {id} changed."
                    ));
                } else {
                    lines.push(format!("{id} uses the changed procedure {affected}."));
                }
            }
        }
        lines
    }

    // Compare the reviewed definitions, table contents and provider pins
    // privately. Include changes even if the public field names stayed equal.
    fn definition_changed(&self, id: &str, prior: &Self) -> bool {
        let p = &self.processes[id];
        let Some(old) = prior.processes.get(id) else {
            return true;
        };
        let metadata = |plan: &Self| {
            plan.composition.as_ref().map(|c| {
                json!([
                    c.definitions.get(id),
                    c.imports.get(id),
                    c.interfaces.get(id),
                    c.schedules.get(id),
                    c.deadlines_days.get(id)
                ])
            })
        };
        json!(p) != json!(old)
            || metadata(self) != metadata(prior)
            || p.steps.values().any(|s| {
                if table(s) {
                    json!(self.decisions.get(&s.reference))
                        != json!(prior.decisions.get(&s.reference))
                } else if let Some((alias, _)) = s.reference.split_once('.') {
                    self.provider_digests.get(alias) != prior.provider_digests.get(alias)
                } else {
                    false
                }
            })
    }
}

impl OwnerSummary {
    fn sections(&self) -> impl Iterator<Item = (&String, &ProcessSummary)> {
        self.services.iter().chain(&self.procedures)
    }
    fn changes_since(&self, plan: &Plan, prior: &Plan) -> Vec<String> {
        let old = prior.owner_summary(None);
        let mut lines = plan.affected_procedures(prior, true);
        for (id, newer) in self.sections() {
            let Some(earlier) = old.services.get(id).or_else(|| old.procedures.get(id)) else {
                lines.push(format!("Added {id}."));
                continue;
            };
            let before: BTreeSet<_> = earlier.statements.iter().collect();
            let after: BTreeSet<_> = newer.statements.iter().collect();
            lines.extend(
                before
                    .difference(&after)
                    .map(|text| format!("Previous behavior of {id} — {text}")),
            );
            lines.extend(
                after
                    .difference(&before)
                    .map(|text| format!("Current behavior of {id} — {text}")),
            );
        }
        for id in prior
            .processes
            .keys()
            .filter(|id| !plan.processes.contains_key(*id))
        {
            lines.push(format!("Removed {id}."));
        }
        lines
    }
}
