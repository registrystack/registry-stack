// SPDX-License-Identifier: Apache-2.0
//! Bind a named unit of work to the executable BPMN graph. The group can
//! explain existing edges, but cannot redirect one or hide another operation.
//! Report checks require a final pending observation before expiry and a
//! pinned report also enforces source identity against the saved command.
use super::procedure::packs::{self, PackPin};
use crate::{
    definition::{
        CallAs, CompletionKind, Mapping, Member, ObservationCheck, Reference, Step, Workflow,
    },
    functions::Transforms,
    protocol::Operation,
    CoordinatorError, Result,
};
use registry_platform_yaml::{DisplayText, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

/// How a question for information can end. A review that approves or rejects
/// ends with other statuses, whatever its answers are called.
pub(super) const ANSWER_STATUSES: [&str; 3] = ["answered", "cancelled", "superseded"];
/// How the review service ends a request that nobody answered or decided.
pub(super) const CLOSED_STATUSES: [&str; 2] = ["cancelled", "superseded"];
/// Source text of a Transform, by the name its project gives the file.
type Source<'a> = &'a dyn Fn(&str) -> Option<String>;

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum Kind {
    Action,
    CheckReport,
    AskForDecision,
    // Information from an office. It never records an approval.
    AskForAnswer,
    PrepareProposal,
    Finish,
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Subject {
    /// Read or wait step that observed the subject of this report.
    step: LocalId,
    /// Named output from that observation whose fields identify the subject.
    output: LocalId,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Output {
    /// Exit that makes this output available to later activities, or a list of
    /// exits that all do.
    on_exit: Exits,
}

/// The exits that make an output available: one name, or a list of names.
#[derive(Debug, Serialize)]
#[serde(untagged)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum Exits {
    One(LocalId),
    Any(#[cfg_attr(feature = "schema", schemars(length(min = 1)))] UniqueList<LocalId>),
}
registry_platform_yaml::shape_union!(Exits { scalar => One, list => Any });

impl Exits {
    fn names(&self) -> &[LocalId] {
        match self {
            Self::One(exit) => std::slice::from_ref(exit),
            Self::Any(exits) => exits,
        }
    }

    fn contains(&self, exit: &str) -> bool {
        self.names().iter().any(|name| name.as_str() == exit)
    }

    fn listed(&self) -> String {
        let names = self.names().iter().map(LocalId::as_str);
        names.collect::<Vec<_>>().join(" or ")
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct Requirement {
    /// Earlier activity that must have supplied this evidence.
    activity: LocalId,
    /// Output that must be available on every route into this activity.
    output: LocalId,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Activity {
    /// Type of work. The checker verifies the steps and exits against this choice.
    kind: Kind,
    /// Executable steps in order, starting with the single entry.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 4)))]
    elements: UniqueList<LocalId>,
    /// Short name for the work as it appears in the procedure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<DisplayText>,
    /// Name of the phase that groups related work in the procedure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stage: Option<DisplayText>,
    /// Immutable source used to check this placement offline.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack: Option<PackPin>,
    /// The observation that supplies the selector for this read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    subject: Option<Subject>,
    /// Evidence available only on the named exit.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    outputs: BTreeMap<LocalId, Output>,
    /// Evidence that must reach this activity on every incoming route.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    requires: Vec<Requirement>,
}

fn invalid(id: &LocalId, message: impl Into<String>) -> CoordinatorError {
    CoordinatorError::new("procedure.activity", message)
        .at("workflow.yaml", format!("/workflow/activities/{id}"))
        .suggest("Check the bound steps, incoming routes and required evidence in this activity.")
}

impl Activity {
    pub(super) fn uses_pack(&self) -> bool {
        self.pack.is_some()
    }

    fn entry(&self) -> &str {
        self.elements[0].as_str()
    }
    fn last(&self) -> &str {
        self.elements.last().expect("checked group").as_str()
    }

    fn validate(
        &self,
        id: &LocalId,
        flow: &Workflow,
        used: &mut BTreeSet<String>,
        source: Source,
    ) -> Result<()> {
        if self.elements.is_empty() || self.elements.len() > 4 {
            return Err(invalid(id, "Name the executable steps of one activity."));
        }
        for name in [self.label.as_ref(), self.stage.as_ref()]
            .into_iter()
            .flatten()
        {
            if name.as_str().trim().is_empty() || name.as_str().len() > 4096 {
                return Err(invalid(
                    id,
                    "Supply a short, visible activity and stage name.",
                ));
            }
        }
        for element in &self.elements {
            if !flow.steps.contains_key(element.as_str())
                || !used.insert(element.as_str().to_owned())
            {
                return Err(invalid(
                    id,
                    format!("Step {element} must exist and belong to just one activity."),
                ));
            }
        }
        let start = &flow.steps[self.entry()];
        let matches = match self.kind {
            Kind::Finish => self.elements.len() == 1 && matches!(start, Step::Finish { .. }),
            Kind::Action => match &self.elements[..] {
                [_] => matches!(
                    start,
                    Step::Call { .. } | Step::Choose { .. } | Step::WaitUntil { .. }
                ),
                [read, choice] => {
                    matches!(start, Step::Call { next, .. } if next == choice.as_str())
                        && matches!(
                            &flow.steps[choice.as_str()], Step::Choose { choose, .. }
                            if choose.references().into_iter().any(|(_, reference)|
                                matches!(reference, Reference::Step { step, .. } if step == read.as_str()))
                        )
                }
                _ => false,
            },
            Kind::CheckReport
            | Kind::AskForDecision
            | Kind::AskForAnswer
            | Kind::PrepareProposal => self.compound(flow, source),
        };
        if !matches {
            return Err(invalid(
                id,
                match self.kind {
                    Kind::AskForDecision => "A decision needs a review request, a wait for its result and a choice by the recorded status, not by the name of an outcome.",
                    _ => "The steps, source, completion or outcome selection do not match the activity kind.",
                },
            ));
        }
        if self.kind == Kind::AskForDecision {
            let Step::Choose { cases, .. } = &flow.steps[self.elements[2].as_str()] else {
                unreachable!("a decision ends with a choice");
            };
            // Choosing by status needs a route for every status the review
            // contract allows, and an answer has approved nothing.
            if cases.contains_key("answered") && cases.get("answered") == cases.get("approved") {
                return Err(invalid(
                    id,
                    "Route answered apart from approved. An answer is information and approves nothing.",
                ));
            }
        }
        if self.kind == Kind::AskForAnswer && !self.expects_answer(flow) {
            return Err(invalid(
                id,
                "An answer needs a Transform input that requires status, with answered in its enum. The enum may also list cancelled and superseded, but no other status.",
            ));
        }
        if self.kind != Kind::CheckReport && (self.subject.is_some() || self.pack.is_some()) {
            return Err(invalid(
                id,
                "Only a report check can use a report source or pack.",
            ));
        }
        // Each interior step is reached by one specific edge. Counting incoming
        // edges as well as predecessors catches two outcomes with the same target.
        // A step that hands its answer to the wait before it adds no other way.
        for pair in self.elements.windows(2) {
            let from = pair[0].as_str();
            let to = pair[1].as_str();
            let incoming = flow.steps.keys().flat_map(|step| {
                flow.edges(step)
                    .into_iter()
                    .filter_map(move |(member, target)| {
                        (target == to && !answers(flow, step, member, from))
                            .then_some(step.as_str())
                    })
            });
            if to == flow.start
                || flow.service_deadline.as_ref().is_some_and(|d| d.next == to)
                || !incoming.eq([from])
            {
                return Err(invalid(
                    id,
                    format!("A route can bypass the entry to {to}."),
                ));
            }
        }
        for (name, out) in &self.outputs {
            if !matches!(
                &flow.steps[self.last()], Step::Choose { cases, .. }
                if !out.on_exit.names().is_empty()
                    && out.on_exit.names().iter().all(|exit| cases.contains_key(exit.as_str()))
            ) {
                return Err(invalid(
                    id,
                    format!("Output {name} needs a matching final outcome."),
                ));
            }
        }
        Ok(())
    }

    // The Transform cannot receive a value its input schema refuses, so an
    // enumerated, required status is enough to rule out a decision. Nothing
    // here depends on what the function does or how an outcome is named.
    fn expects_answer(&self, flow: &Workflow) -> bool {
        let Step::Choose {
            choose: Mapping::Function { function, .. },
            ..
        } = &flow.steps[self.last()]
        else {
            return false;
        };
        flow.functions.get(function).is_some_and(|function| {
            function.inputs.values().all(|schema| {
                let required = schema["required"]
                    .as_array()
                    .is_some_and(|names| names.iter().any(|name| name == "status"));
                required
                    && schema["properties"]["status"]["enum"]
                        .as_array()
                        .is_some_and(|statuses| {
                            statuses.iter().any(|status| status == ANSWER_STATUSES[0])
                                && statuses.iter().all(|status| {
                                    ANSWER_STATUSES.iter().any(|known| status == known)
                                })
                        })
            })
        })
    }

    fn compound(&self, flow: &Workflow, source: Source) -> bool {
        let [read, wait, decision, rest @ ..] = &self.elements[..] else {
            return false;
        };
        let Step::Call { call, next, .. } = &flow.steps[read.as_str()] else {
            return false;
        };
        let Step::WaitFor {
            wait_for,
            next: route,
            on_timeout: Some(_),
            ..
        } = &flow.steps[wait.as_str()]
        else {
            return false;
        };
        if next != wait.as_str() || wait_for.step != read.as_str() || route != decision.as_str() {
            return false;
        }
        let choice = |element: &LocalId, field: &str| {
            matches!(
                &flow.steps[element.as_str()],
                Step::Choose {
                    choose: Mapping::Reference(Reference::Step { step, path: Some(path) }),
                    ..
                } if step == wait.as_str() && path == field
            )
        };
        match self.kind {
            Kind::AskForDecision => {
                rest.is_empty()
                    && call.operation == Operation::SubmitReviewRequest
                    && wait_for.name == "result"
                    && (choice(decision, "/status")
                        || passes_status(flow, wait.as_str(), decision.as_str(), source))
            }
            Kind::AskForAnswer => {
                rest.is_empty()
                    && call.operation == Operation::SubmitReviewRequest
                    && wait_for.name == "result"
                    && flow.completion_cutoffs.contains(wait.as_str())
                    && matches!(
                        &flow.steps[decision.as_str()],
                        Step::Choose { choose: Mapping::Function { inputs, .. }, .. }
                            if !inputs.is_empty() && inputs.values().all(|input| matches!(
                                input, Reference::Step { step, path: None } if step == wait.as_str()
                            ))
                    )
            }
            Kind::PrepareProposal => {
                rest.is_empty()
                    && call.operation == Operation::StartProposal
                    && wait_for.name == "proposal"
                    && choice(decision, "/outcome")
            }
            Kind::CheckReport => {
                // A service may give its sole poll a local name. Pinned
                // packs and reads with several completions keep the exact
                // report binding to avoid selecting a different observation.
                if call.operation != Operation::ExternalGet
                    || call.call_as != CallAs::Service
                    || (wait_for.name != "report"
                        && (self.uses_pack() || flow.operation(call).completions.len() != 1))
                    || !matches!(
                        flow.completion(wait_for).map(|completion| &completion.kind),
                        Some(CompletionKind::BoundedPoll { .. })
                    )
                {
                    return false;
                }
                match rest {
                    [] => choice(decision, "/result/finding") || choice(decision, "/state"),
                    [finding] => {
                        choice(decision, "/state")
                            && choice(finding, "/result/finding")
                            && matches!(
                                &flow.steps[decision.as_str()], Step::Choose { cases, .. }
                                if cases.len() == 2 && cases.contains_key("refused")
                                    && cases.get("complete").map(String::as_str) == Some(finding.as_str())
                            )
                    }
                    _ => false,
                }
            }
            _ => false,
        }
    }
}

/// Whether this edge carries the answer that `step` delivers for `wait`, and
/// no route reaches `step` without passing `wait`.
fn answers(flow: &Workflow, step: &str, member: &str, wait: &str) -> bool {
    let delivers = match &flow.steps[step] {
        Step::Call { .. } => member == "resultOf",
        Step::WaitFor { .. } => member == "next",
        _ => false,
    };
    if !delivers || flow.steps[step].result_of() != Some(wait) {
        return false;
    }
    let mut pending = vec![flow.start.as_str()];
    pending.extend(flow.service_deadline.as_ref().map(|d| d.next.as_str()));
    let mut visited = BTreeSet::from([wait]);
    while let Some(at) = pending.pop() {
        if at == step {
            return false;
        }
        if visited.insert(at) && flow.steps.contains_key(at) {
            pending.extend(flow.edges(at).into_iter().map(|(_, next)| next));
        }
    }
    true
}

fn passes_status(flow: &Workflow, wait: &str, gateway: &str, source: Source) -> bool {
    let Step::Choose {
        choose: Mapping::Function { function, .. },
        ..
    } = &flow.steps[gateway]
    else {
        return false;
    };
    let Some(definition) = flow.functions.get(function) else {
        return false;
    };
    let compiled = source(&definition.source).and_then(|code| {
        let mut definition = definition.clone();
        definition.revision = crate::functions::revision(&definition, &code).ok()?;
        Transforms::compile(
            &BTreeMap::from([(definition.source.clone(), code)]),
            &BTreeMap::from([(function.clone(), definition)]),
        )
        .ok()
    });
    // Loading the project refuses a missing or invalid source where it is
    // written, which helps its author more than a finding about the activity.
    compiled.is_none_or(|compiled| flow.routes_by_status(wait, gateway, &compiled))
}

// Removing just the named edges must disconnect the consumer. A node-level
// dominance check would accept an adverse route rejoining the good route.
fn requires_exit(flow: &Workflow, gateway: &str, exits: &Exits, consumer: &str) -> bool {
    let mut pending = vec![flow.start.as_str()];
    if let Some(deadline) = &flow.service_deadline {
        pending.push(&deadline.next);
    }
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if id == consumer {
            return false;
        }
        if !visited.insert(id) {
            continue;
        }
        let Some(step) = flow.steps.get(id) else {
            return false;
        };
        if let Step::Choose { cases, .. } = step {
            for (name, to) in cases {
                if id == gateway && exits.contains(name) {
                    continue;
                }
                pending.push(to);
                // The folded revision wait can expire only on the correction
                // route back to the read, never on the initial read.
                if flow.correction_routes.get(id) == Some(to) {
                    if let Some(window) = flow.correction_windows.get(to) {
                        pending.push(&window.expired);
                    }
                }
            }
        } else {
            pending.extend(flow.edges(id).into_iter().map(|(_, to)| to));
        }
    }
    true
}

fn query<'a>(
    id: &LocalId,
    flow: &'a Workflow,
    act: &Activity,
) -> Result<&'a BTreeMap<String, Member>> {
    if let Step::Call {
        input: Mapping::Fields { fields },
        ..
    } = &flow.steps[act.entry()]
    {
        // A selector allowlist is ineffective if private values can be
        // interpolated into the URL path or an additional request field.
        if let (
            Some(Member::Reference(Reference::Literal { value })),
            Some(Member::Fields(query)),
        ) = (fields.get("path"), fields.get("query"))
        {
            if fields.len() == 2 && value.is_string() {
                return Ok(&query.fields);
            }
        }
    }
    Err(invalid(
        id,
        "Use a fixed report path and list only the required query fields.",
    ))
}

fn validate_subject(
    id: &LocalId,
    act: &Activity,
    subject: &Subject,
    all: &BTreeMap<LocalId, Activity>,
    flow: &Workflow,
) -> Result<()> {
    let Some(producer) = all.values().find(|a| {
        (a.kind == Kind::CheckReport && a.elements.get(1) == Some(&subject.step))
            || (a.kind == Kind::Action && a.entry() == subject.step.as_str())
    }) else {
        return Err(invalid(
            id,
            "Name the observation that supplied this subject.",
        ));
    };
    let Some(output) = producer.outputs.get(&subject.output) else {
        return Err(invalid(
            id,
            "The named observation does not supply this subject.",
        ));
    };
    if !requires_exit(flow, producer.last(), &output.on_exit, act.entry()) {
        return Err(invalid(
            id,
            "This route can reach the report before its subject has been established.",
        ));
    }
    let projection = query(id, flow, act)?;
    if producer.kind == Kind::Action {
        let Step::Call { call, .. } = &flow.steps[producer.entry()] else {
            return Err(invalid(
                id,
                "Select an existing source read for this report.",
            ));
        };
        if call.operation != Operation::ExternalGet || act.pack.is_some() {
            return Err(invalid(
                id,
                "Select a read with a structured result for this report.",
            ));
        }
        let schema = &flow.operation(call).output["properties"]["body"]["properties"]
            [subject.output.as_str()];
        // A private selection releases exactly the fields in one closed,
        // required object. Carry all selectors together without its parent.
        let complete = schema["additionalProperties"] == false
            && schema["required"].as_array().is_some_and(|required| {
                !required.is_empty()
                    && projection.len() == required.len()
                    && required.iter().all(|key| {
                        key.as_str().is_some_and(|field| {
                            let expected = Member::Reference(Reference::Step {
                                step: subject.step.to_string(),
                                path: Some(format!("/body/{}/{field}", subject.output)),
                            });
                            projection.get(field) == Some(&expected)
                        })
                    })
            });
        if !complete {
            return Err(invalid(
                id,
                "Use all and only the selected subject's required fields from the same source read.",
            ));
        }
        return Ok(());
    }
    let expected = Member::Reference(Reference::Step {
        step: subject.step.to_string(),
        path: Some(format!("/result/{}", subject.output)),
    });
    if projection.get(subject.output.as_str()) != Some(&expected) {
        return Err(invalid(
            id,
            format!(
                "Use {} from {} instead of choosing the report subject again.",
                subject.output, subject.step
            ),
        ));
    }
    let source = query(id, flow, producer)?;
    for key in ["application", "revision"] {
        if source.get(key) != projection.get(key) {
            return Err(invalid(
                id,
                "Use the same application and revision as the source observation.",
            ));
        }
    }
    Ok(())
}

fn attach_pack(
    root: &Path,
    id: &LocalId,
    act: &Activity,
    pin: &PackPin,
    flow: &mut Workflow,
    document: &registry_platform_yaml::Document,
) -> Result<()> {
    let contract = packs::verify(root, pin)
        .map_err(|e| e.at("workflow.yaml", format!("/workflow/activities/{id}/pack")))?;
    let Some(subject) = &act.subject else {
        return Err(invalid(
            id,
            "Select the confirmed assignment for this report.",
        ));
    };
    let Step::Call {
        call,
        on_declared_refusal: None,
        on_failure: None,
        ..
    } = &flow.steps[act.entry()]
    else {
        return Err(invalid(
            id,
            "Use the pack's read without alternate error routes.",
        ));
    };
    if call.operation != Operation::ExternalGet || act.elements.len() != 4 {
        return Err(invalid(
            id,
            "Use the required read-only observation with release and finding checks.",
        ));
    }
    let Step::WaitFor {
        on_cancel: None, ..
    } = &flow.steps[act.elements[1].as_str()]
    else {
        return Err(invalid(
            id,
            "The pack wait cannot add a cancellation route.",
        ));
    };
    let fields = query(id, flow, act)?;
    if fields.keys().cloned().collect::<BTreeSet<_>>() != contract.sends_at_most
        || !fields.values().all(|v| matches!(v, Member::Reference(_)))
    {
        return Err(invalid(
            id,
            "The report query must use exactly the reviewed selector fields.",
        ));
    }
    for name in ["application", "revision"] {
        if !matches!(
            fields.get(name), Some(Member::Reference(Reference::Input { path: Some(path) }))
            if path == &format!("/{name}")
        ) {
            return Err(invalid(
                id,
                "The report must use the admitted application and revision.",
            ));
        }
    }
    if !matches!(
        fields.get("report"), Some(Member::Reference(Reference::Literal { value }))
        if value.as_str() == Some(contract.report.as_str())
    ) {
        return Err(invalid(
            id,
            "Select the reviewed report type in the source binding.",
        ));
    }
    let Step::Choose { cases, .. } = &flow.steps[act.last()] else {
        unreachable!()
    };
    let exits = cases
        .keys()
        .cloned()
        .chain(["withheld".into(), "expired".into()])
        .collect::<BTreeSet<_>>();
    let outputs = act
        .outputs
        .iter()
        .map(|(name, v)| (name.to_string(), v.on_exit.listed()))
        .collect::<BTreeMap<_, _>>();
    if exits != contract.exits || cases.len() + 2 != exits.len() || outputs != contract.outputs {
        return Err(invalid(
            id,
            "Connect every published result and keep each output on its declared outcome.",
        ));
    }
    // Index only the selected files. Inactive releases are checked separately.
    let pointer = format!("/workflow/activities/{id}/pack/digest");
    let mut source = document
        .diagnostic_at_value(
            registry_platform_yaml::Severity::Error,
            "coordinator.reference",
            &pointer,
            "",
            "",
        )
        .source
        .expect("the release pin is authored");
    source.file = "workflow.yaml".into();
    for (role, file) in ["manifest", "model", "examples"]
        .into_iter()
        .zip(contract.files)
    {
        let target = format!(
            "asset:packs/{}/{}/{}/{}",
            pin.publisher, pin.id, pin.version, file
        );
        flow.references.insert(
            format!("{pointer}/{role}"),
            crate::definition::SourceReference {
                target,
                source: source.clone(),
            },
        );
    }
    // These references come from the two authoritative sources. Neither
    // belongs in the selector sent to the laboratory.
    let Some(Step::WaitFor { wait_for, .. }) = flow.steps.get(subject.step.as_str()) else {
        return Err(invalid(
            id,
            "Select the assignment observation for this report.",
        ));
    };
    let Some(Step::Call {
        call: assignment, ..
    }) = flow.steps.get(&wait_for.step)
    else {
        return Err(invalid(id, "Select the read that supplies the assignment."));
    };
    let mut checks = Vec::new();
    for field in ["assignment", "visit"] {
        for source in [assignment, call] {
            let schema = &flow.operation(source).output["properties"]["body"]["properties"][field];
            if schema["type"] != "string" {
                return Err(invalid(
                    id,
                    format!(
                        "Declare a string {field} reference in the response body for {}.",
                        source.alias
                    ),
                ));
            }
        }
        checks.push(ObservationCheck {
            producer: subject.step.to_string(),
            output_path: format!("/result/{field}"),
            response_path: format!("/body/{field}"),
        });
    }
    flow.observation_checks.insert(act.entry().into(), checks);
    Ok(())
}

/// Describe only member paths. Literal values can include an address or message.
fn reminder_fields(input: &Mapping) -> Vec<String> {
    fn literal(prefix: &str, value: &serde_json::Value, result: &mut Vec<String>) {
        match value {
            serde_json::Value::Object(fields) if !fields.is_empty() => {
                for (key, member) in fields {
                    let path = if prefix.is_empty() {
                        key.clone()
                    } else {
                        format!("{prefix}.{key}")
                    };
                    literal(&path, member, result);
                }
            }
            _ if !prefix.is_empty() => result.push(prefix.to_owned()),
            _ => {}
        }
    }

    let mut result = Vec::new();
    if matches!(input, Mapping::Reference(_) | Mapping::Fields { .. }) {
        for (path, reference) in input.references() {
            let name = path.replace(".fields.", ".");
            let name = name.trim_start_matches('.');
            match reference {
                Reference::Literal { value } => literal(name, value, &mut result),
                _ if !name.is_empty() => result.push(name.to_owned()),
                _ => {}
            }
        }
    }
    result
}

pub(super) fn bind(
    root: &Path,
    groups: &BTreeMap<LocalId, Activity>,
    flow: &mut Workflow,
    document: &registry_platform_yaml::Document,
    source: Source,
) -> Result<()> {
    let mut used = BTreeSet::new();
    for (id, act) in groups {
        act.validate(id, flow, &mut used, source)?;
        // Every report needs a real observation, even without extra source checks.
        if act.kind == Kind::CheckReport {
            flow.observation_checks
                .entry(act.entry().into())
                .or_default();
        }
    }
    for (id, act) in groups {
        if let Some(subject) = &act.subject {
            validate_subject(id, act, subject, groups, flow)?;
        }
        for required in &act.requires {
            let Some(producer) = groups.get(&required.activity) else {
                return Err(invalid(
                    id,
                    format!("The activity supplying {} is missing.", required.output),
                ));
            };
            let Some(output) = producer.outputs.get(&required.output) else {
                return Err(invalid(
                    id,
                    format!("{} cannot supply {}.", required.activity, required.output),
                ));
            };
            if producer.subject != act.subject
                || !requires_exit(flow, producer.last(), &output.on_exit, act.entry())
            {
                return Err(invalid(
                    id,
                    format!(
                        "A route reaches {id} without {} for the same subject. Check the {} outcome of {}.",
                        required.output, output.on_exit.listed(), required.activity
                    ),
                ));
            }
            // Some requirements are just evidence of a successful route. When
            // a read also sends that value, it must come from the very same wait.
            if act.kind == Kind::CheckReport && producer.kind == Kind::CheckReport {
                if let Some(sent) = query(id, flow, act)?.get(required.output.as_str()) {
                    let expected = Member::Reference(Reference::Step {
                        step: producer.elements[1].to_string(),
                        path: Some(format!("/result/{}", required.output)),
                    });
                    if sent != &expected {
                        return Err(invalid(
                            id,
                            format!(
                                "Use {} from the {} result.",
                                required.output, required.activity
                            ),
                        ));
                    }
                }
            }
        }
        if let Some(pin) = &act.pack {
            attach_pack(root, id, act, pin, flow, document)?;
        }
        let mut group = json!(act);
        group["id"] = json!(id);
        let Some(metadata) = flow.presentation.steps.get_mut(act.entry()) else {
            return Err(invalid(
                id,
                "Use activity bindings only with procedure.bpmn.",
            ));
        };
        metadata["procedure"]["group"] = group;
    }
    // Attach checked facts once, on the wait that owns the reminder. Keep the
    // BPMN label and responsibility alongside them, even for ungrouped waits.
    for (wait, notice) in &flow.reminders {
        let fields = reminder_fields(&notice.input);
        let Some(step) = flow.presentation.steps.get_mut(wait) else {
            return Err(CoordinatorError::new(
                "procedure.reminder",
                "The reminder needs a bound wait.",
            ));
        };
        let summary = &mut step["procedure"]["reminder"];
        summary["seconds"] = json!(notice.after_seconds);
        summary["recipient"] = json!(notice.call.connection);
        summary["operation"] = json!(notice.call.alias);
        summary["fields"] = json!(fields);
    }
    Ok(())
}
