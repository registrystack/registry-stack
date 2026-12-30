// SPDX-License-Identifier: Apache-2.0
//! Bounded authoring queries over native sources. Assistance sees the same
//! route state and the same exact contract as the mandatory checker. It never
//! supplies an input to execution, package identity or authorization.
use crate::{
    check::{available, check_provider},
    fields::qualified,
    native, problem, Diagnostic, Errors, Field, Fields, Index, Kind, Mapping, Operation, Origin,
    Plan, Process, Project, Route, Step, Trigger, Type,
};
use registry_platform_config::sha256_uri;
use serde::Serialize;
use std::{collections::BTreeSet, path::Path};

mod navigation;
pub use navigation::{navigate, Binding, Navigation};

mod wiring;
pub use wiring::Wiring;

const TRIALS: usize = 16_384;
const NARROW:&str="The selection search reached its limit. Inspect one process and step with --at or narrow the upstream projection.";

/// The input definition with the evidence required by this particular call.
#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExpectedInput {
    #[serde(flatten, serialize_with = "expected_field")]
    #[cfg_attr(feature = "schema", schemars(with = "ExpectedField"))]
    pub field: Field,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub origin: Option<Box<Origin>>,
}

// In mapping diagnostics "origin" already identifies the required producer.
// Preserve that evidence, even when the integer also has a numeric origin.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct ExpectedField {
    #[serde(flatten)]
    field: Field,
    #[serde(rename = "stepOffset", skip_serializing_if = "Option::is_none")]
    step_offset: Option<i64>,
}

fn expected_field<S: serde::Serializer>(field: &Field, serializer: S) -> Result<S::Ok, S::Error> {
    if field.origin.is_none() {
        return field.serialize(serializer);
    }
    let mut field = field.clone();
    let step_offset = field.origin.take();
    ExpectedField { field, step_offset }.serialize(serializer)
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct MappingAdvice {
    pub process: String,
    pub step: String,
    pub input: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    pub expected: ExpectedInput,
    pub eligible_inputs: Vec<String>,
    pub complete: bool,
    pub reason: String,
    pub related_sources: Vec<String>,
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Point {
    pub process: String,
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub file: String,
    pub edge: bool,
    pub references: Fields,
    pub unavailable: Fields,
    pub current: Index<String>,
    pub eligible_inputs: Index<Vec<String>>,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
}

#[derive(Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Choice {
    pub reference: String,
    pub element: String,
    pub source: String,
    pub kind: String,
    pub version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::Digest>")
    )]
    pub digest: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trigger: Option<Trigger>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub operation: Option<Box<Operation>>,
    pub syntax: String,
    pub description: String,
}

#[derive(Default, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Authoring {
    pub partial: bool,
    pub complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blocker: Option<String>,
    pub starts: Vec<Choice>,
    pub activities: Vec<Choice>,
    pub processes: Index<Index<Vec<String>>>,
    pub trials: Index<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub at: Option<Point>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub drafts: Vec<crate::scaffold::Draft>,
    /// Native drafts consume these facts separately from ordinary discovery.
    #[serde(skip)]
    pub wiring: Vec<Wiring>,
}

pub struct Analysis {
    pub project: Result<Project, Errors>,
    pub authoring: Authoring,
    /// Selection errors never turn a valid graph into an invalid project.
    pub findings: Errors,
}

#[derive(Default)]
pub(crate) struct Query {
    target: Option<(String, String)>,
    scaffold: Option<String>,
    pub(crate) additional: Errors,
    facts: Authoring,
}

fn directory(path: &Path) -> &Path {
    if path.file_name().is_some_and(|s| s == "flow.yaml") {
        path.parent()
            .filter(|v| !v.as_os_str().is_empty())
            .unwrap_or(Path::new("."))
    } else {
        path
    }
}

/// The advice on register actions, with the files as the caller named them.
pub fn register_advice(path: &Path, project: &Project) -> Errors {
    let mut advice = project.register_advice();
    for d in &mut advice {
        if let Some(source) = &mut d.finding.source {
            source.file = directory(path).join(&source.file).display().to_string();
        }
    }
    advice
}

pub fn analyze(path: &Path, point: Option<(&str, &str)>, scaffold: Option<&str>) -> Analysis {
    let root = directory(path);
    // Attribute inventory failures to the project directory just like
    // failures reported after the files have been read.
    let mut result = match native::read_files(root, false) {
        Ok(files) => analyze_sources(files, point, scaffold),
        Err(errors) => Analysis {
            project: Err(errors),
            authoring: Authoring {
                partial: true,
                blocker: Some("The project could not be read.".into()),
                ..Authoring::default()
            },
            findings: vec![],
        },
    };
    match &mut result.project {
        Ok(p) => p.source_root = root.canonicalize().ok(),
        Err(errors) => {
            for d in errors {
                for related in &mut d.finding.related {
                    related.file = root.join(&related.file).display().to_string();
                }
                if let Some(source) = &mut d.finding.source {
                    source.file = root.join(&source.file).display().to_string()
                }
            }
        }
    }
    result
}

pub fn analyze_sources(
    files: Index<Vec<u8>>,
    point: Option<(&str, &str)>,
    scaffold: Option<&str>,
) -> Analysis {
    let mut query = Query {
        target: point.map(|(p, s)| (p.into(), s.into())),
        scaffold: scaffold.map(str::to_owned),
        ..Query::default()
    };
    let mut findings = Vec::new();
    let mut project = native::load_analyzed(
        files.clone(),
        0,
        &mut crate::imports::Budget::default(),
        &mut query,
    );
    let mut facts = query.facts;
    facts.partial = project.is_err();
    facts.complete = !facts.partial && facts.blocker.is_none();
    if let Some(root) = files.get("flow.yaml") {
        if let Ok((doc, composition)) = native::manifest(root) {
            let v2 = composition.is_some();
            let version = if v2 { "v1alpha2" } else { "v1alpha1" };
            facts.local(version, v2 || doc.value.capability_version.is_some());
            if let Ok(checked) = &project {
                facts.resources(version, &checked.plan);
            }
            // Only explicitly referenced, independently checked exports can
            // contribute partial choices. A rejected export supplies no facts.
            for (alias, provider) in &doc.value.connections {
                if !qualified(provider) || alias.as_str() == "local" {
                    continue;
                }
                let name = format!("contracts/providers/{provider}.json");
                let Some(bytes) = files.get(&name) else {
                    continue;
                };
                let partial;
                let contract = if let Some(contract) = project
                    .as_ref()
                    .ok()
                    .and_then(|p| p.plan.contracts.get(alias.as_str()))
                {
                    contract
                } else {
                    partial =
                        match native::provider_contract(&name, bytes, provider, v2).and_then(|c| {
                            check_provider(&c, v2)
                                .map(|()| c)
                                .map_err(|d| vec![d.at(&name)])
                        }) {
                            Ok(c) => c,
                            Err(errors) => {
                                if let Err(existing) = &mut project {
                                    for e in errors {
                                        if !existing
                                            .iter()
                                            .any(|d| d.file == e.file && d.code == e.code)
                                        {
                                            existing.push(e);
                                        }
                                    }
                                }
                                continue;
                            }
                        };
                    &partial
                };
                if contract.capability_version.is_some() && doc.value.capability_version.is_none() {
                    continue;
                }
                let digest = sha256_uri(bytes);
                let choice =
                    |kind: &str, key: &str, element: &str, syntax: String, description: &str| {
                        Choice {
                            reference: format!("{alias}.{key}"),
                            element: element.into(),
                            source: name.clone(),
                            kind: kind.into(),
                            version: contract.version.clone(),
                            provider: Some(provider.clone()),
                            digest: Some(digest.clone()),
                            trigger: None,
                            operation: None,
                            syntax,
                            description: description.into(),
                        }
                    };
                for (kind, triggers) in
                    [("event", &contract.events), ("request", &contract.requests)]
                {
                    for (id, t) in triggers {
                        let mut row = choice(
                            kind,
                            id,
                            "startEvent",
                            format!(
                                r#"<flow:{kind} ref="{alias}.{id}"{} />"#,
                                if kind == "event" {
                                    format!(r#" version="{}""#, t.version)
                                } else {
                                    String::new()
                                }
                            ),
                            if kind == "event" {
                                "An operator must bind the signed event."
                            } else {
                                "Choose the authorized machine roles."
                            },
                        );
                        row.trigger = Some(t.clone());
                        facts.starts.push(row)
                    }
                }
                for (id, variants) in &contract.operations {
                    let mut ordered: Vec<_> = variants.iter().collect();
                    ordered.sort_by_key(|op| &op.settings);
                    for op in ordered {
                        let element = if op.activity.human() {
                            "userTask"
                        } else {
                            "serviceTask"
                        };
                        let tuple = op
                            .settings
                            .iter()
                            .map(|(k, v)| format!(r#" {k}="{v}""#))
                            .collect::<String>();
                        let mut row=choice(op.activity.id(),id,element,
                            format!(r#"<flow:call ref="{alias}.{id}"{tuple}/>"#),
                            "This is an exported choice. Check its installed grant and current owner permission separately.");
                        if op.enforces_expiry && op.activity.human() {
                            let seconds = op
                                .permitted_deadline_seconds
                                .as_ref()
                                .and_then(|list| list.first())
                                .map_or(86400, |s| s.get());
                            let mut timer=choice("owner-expiry",id,"boundaryEvent",
                                format!(r#"<boundaryEvent id="limit" attachedToRef="review"><timerEventDefinition><timeDuration>PT{seconds}S</timeDuration></timerEventDefinition></boundaryEvent>"#),
                                "Attach to an office task with a permitted duration. The office must confirm expiry before the expiry route can run.");
                            timer.reference = "owner-expiry".into();
                            timer.provider = None;
                            timer.digest = None;
                            if !facts
                                .activities
                                .iter()
                                .any(|a| a.kind == timer.kind && a.source == timer.source)
                            {
                                facts.activities.push(timer);
                            }
                        }
                        row.operation = Some(Box::new(op.clone()));
                        facts.activities.push(row)
                    }
                }
            }
        }
    }
    if let Ok(p) = &project {
        for (name, process) in &p.plan.processes {
            facts.processes.insert(
                name.clone(),
                process
                    .steps
                    .iter()
                    .map(|(id, s)| (id.clone(), s.outgoing.clone()))
                    .collect(),
            );
        }
    }
    for choices in [&mut facts.starts, &mut facts.activities] {
        choices.sort_by(|a, b| {
            (&a.source, &a.reference, &a.kind).cmp(&(&b.source, &b.reference, &b.kind))
        });
    }
    if point.is_some() && facts.at.is_none() {
        let message = if facts.partial {
            "The source check did not reach this point. Resolve the earlier error first."
        } else {
            "This process, node or edge is not in the checked definition."
        };
        facts.blocker = Some(message.into());
        facts.complete = false;
        if project.is_ok() {
            findings.push(problem(
                "inspect.point",
                "",
                message,
                "Run flow inspect and choose a listed process and node or edge ID.",
            ))
        }
    }
    if let Some(name) = scaffold {
        facts.drafts = facts.render_drafts(project.as_ref().ok(), point, name);
        if facts.drafts.is_empty() {
            findings.push(problem(
                "inspect.reference",
                "",
                "No checked export offers this selection.",
                "Use the connection alias and an event, request or operation from flow inspect.",
            ))
        }
    }
    if facts.partial && facts.blocker.is_none() {
        facts.blocker = Some(
            "The project has source errors. Only independently checked choices are available."
                .into(),
        );
    }
    Analysis {
        project,
        authoring: facts,
        findings,
    }
}

impl Authoring {
    // Only the checked plan supplies named local and imported resources.
    fn resources(&mut self, version: &str, plan: &Plan) {
        let choice = |kind: &str,
                      id: &str,
                      element: &str,
                      source: String,
                      syntax: String,
                      description: String| Choice {
            reference: id.into(),
            kind: kind.into(),
            element: element.into(),
            source,
            syntax,
            description,
            version: version.into(),
            provider: None,
            digest: None,
            trigger: None,
            operation: None,
        };
        for name in plan.local.keys() {
            let id = format!("local.{name}");
            self.starts.push(choice(
                "request",
                &id,
                "startEvent",
                format!("contracts/requests/{name}.schema.json"),
                format!(r#"<flow:request ref="{id}"/>"#),
                "Local input schema. Only the assigned machine roles can start the process.".into(),
            ));
        }
        for (id, table) in &plan.decisions {
            let inputs = table.inputs.keys().cloned().collect::<Vec<_>>().join(", ");
            self.activities.push(choice(
                "decide",
                id,
                "businessRuleTask",
                table.file.clone(),
                format!(r#"<flow:decision ref="{id}"/>"#),
                format!(
                    "Supply {inputs}. Route {} using {}.",
                    table.output,
                    table.codes.join(", ")
                ),
            ));
        }
        if let Some(c) = &plan.composition {
            for (id, interface) in &c.interfaces {
                let import = c.imports.get(id);
                let source = import
                    .map(|i| i.file.clone())
                    .unwrap_or_else(|| plan.processes[id].definition.file.clone());
                let ends = interface
                    .returns
                    .keys()
                    .map(|k| k.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                let mut row=choice("call",id,"callActivity",source,format!(r#"<callActivity id="invoke" calledElement="{id}"/>"#),
                    format!("Map the declared procedure inputs. Route the outcomes {ends}. The calling service provides the authority."));
                row.digest = import.map(|i| i.digest.to_string());
                self.activities.push(row);
            }
        }
    }

    fn local(&mut self, version: &str, extended: bool) {
        let mut add = |id: &str, element: &str, syntax: &str, description: &str| {
            self.activities.push(Choice {
                reference: id.into(),
                element: element.into(),
                source: "flow.yaml".into(),
                kind: id.into(),
                version: version.into(),
                provider: None,
                digest: None,
                trigger: None,
                operation: None,
                syntax: syntax.into(),
                description: description.into(),
            });
        };
        add(
            "decide",
            "businessRuleTask",
            r#"<flow:decision ref="table_id"/>"#,
            "Use a named DMN table and map each input from a field in scope.",
        );
        add("route","exclusiveGateway",r#"<exclusiveGateway id="route" gatewayDirection="Diverging"/>"#,"Cover every declared code once. A merge keeps only fields available on every incoming route.");
        add(
            "end",
            "endEvent",
            r#"<endEvent id="finished"/>"#,
            "Publish only permitted fields present on this route.",
        );
        if extended {
            add(
                "prepare",
                "task",
                r#"<flow:prepare><flow:input name="field" from="start.field"/><flow:project name="copy" from="field"/></flow:prepare>"#,
                "Project, filter, count or test for any match using mapped inputs. No external call.",
            );
            add("each-local","task",r#"<flow:each items="start.items" item="row" output="result" maxItems="10" maxBytes="4096"><flow:decision ref="table_id"><flow:input name="field" from="row.field"/></flow:decision></flow:each>"#,
                "Map one row and explicit outer fields to a local decision or projection. Limit rows and encoded bytes. This makes no external calls.");
        }
        if version == "v1alpha2" {
            add(
                "call",
                "callActivity",
                r#"<callActivity id="invoke" calledElement="procedure_id"/>"#,
                "Choose a reviewed callable. Map explicit inputs and route each named outcome.",
            );
            add(
                "wait",
                "intermediateCatchEvent",
                "<timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition>",
                "Wait for a positive duration or until a confirmed instant. No request is sent.",
            );
        }
    }
}

impl Point {
    fn new(p: &Process, id: &str, state: &Fields) -> Self {
        let (references, unavailable) = state
            .iter()
            .map(|(key, value)| (key.clone(), value.clone()))
            .partition(|(key, _)| available(state, key).is_some());
        let current = p
            .steps
            .get(id)
            .into_iter()
            .flat_map(|s| &s.inputs)
            .filter_map(|(name, mapping)| Some((name.clone(), mapping.source()?.to_string())))
            .collect();
        Self {
            process: p.id.clone(),
            id: id.into(),
            file: p.definition.file.clone(),
            edge: p.routes.contains_key(id),
            references,
            unavailable,
            current,
            eligible_inputs: Index::new(),
            complete: p.routes.contains_key(id),
            blocker: (!p.routes.contains_key(id)).then(|| {
                "The checker reached this node but could not verify its operation or inputs."
                    .to_owned()
            }),
        }
    }
}

#[derive(Default)]
pub(crate) struct Scopes {
    // Keep at most the prefix that can be inspected with this invocation's
    // budget. The node requested by the caller always goes first.
    sites: Index<(usize, Fields)>,
    insertion: Option<(String, Fields)>,
    cost: usize,
    truncated: bool,
}

impl Scopes {
    pub(crate) fn node(
        &mut self,
        plan: &Plan,
        query: &mut Query,
        p: &Process,
        step: &Step,
        state: &Fields,
    ) {
        // The edge callback has the exact post-condition scope. The next
        // visit provides the plan, even when the target is a join or the
        // first call which fails validation.
        if let Some((id, scope)) = self.insertion.take() {
            query.wire(plan, p, &id, &scope, Index::new());
        }
        let selected = query.selected(p, &step.id);
        if selected {
            query.facts.at = Some(Point::new(p, &step.id, state))
        }
        let ports = match step.kind {
            Kind::User | Kind::Service => plan.operation(step).map_or(0, |o| o.inputs.len()),
            Kind::Decide | Kind::Call => step.inputs.len(),
            Kind::End | Kind::Split => 1,
            Kind::Event
            | Kind::Request
            | Kind::Callable
            | Kind::Timer
            | Kind::Merge
            | Kind::Fork
            | Kind::Join
            | Kind::Wait
            | Kind::Local => 0,
        };
        let cost = state.len().saturating_mul(ports);
        if cost == 0 || selected {
            return;
        }
        self.sites.insert(step.id.clone(), (cost, state.clone()));
        self.cost = self.cost.saturating_add(cost);
        while let Some((_, (last, _))) = self.sites.last_key_value() {
            if self.cost.saturating_sub(*last) < TRIALS {
                break;
            }
            self.cost -= *last;
            self.sites.pop_last();
            self.truncated = true;
        }
    }
    pub(crate) fn edge(&mut self, query: &mut Query, p: &Process, edge: &Route, next: &Fields) {
        if query.selected(p, &edge.id) {
            query.facts.at = Some(Point::new(p, &edge.id, next));
            if query.scaffold.is_some() {
                self.insertion = Some((edge.id.clone(), next.clone()));
            }
        }
    }
    pub(crate) fn finish(self, query: &mut Query, plan: &Plan, p: &mut Process) {
        let mut budget = query.remaining(p);
        let mut incomplete = self.truncated;
        if let Some(at) = query
            .facts
            .at
            .as_ref()
            .filter(|a| a.process == p.id && !a.edge)
        {
            p.steps
                .get_mut(&at.id)
                .unwrap()
                .eligible_inputs
                .clone_from(&at.eligible_inputs);
        }
        for (id, (_, state)) in self.sites {
            let (choices, complete) = eligible(plan, p, &p.steps[&id], &state, &mut budget, None);
            p.steps.get_mut(&id).unwrap().eligible_inputs = choices;
            if !complete {
                incomplete = true;
                break;
            }
        }
        if incomplete {
            query.facts.blocker = Some(NARROW.into());
        }
        query.facts.trials.insert(p.id.clone(), TRIALS - budget);
    }
}

// One trial changes a single input. An individually well-typed reference is
// insufficient: the real checker verifies every other input and proof role.
fn eligible(
    plan: &Plan,
    p: &Process,
    step: &Step,
    state: &Fields,
    budget: &mut usize,
    mut draft: Option<&mut Index<Vec<String>>>,
) -> (Index<Vec<String>>, bool) {
    let mut choices = Index::<Vec<String>>::new();
    let op = plan.operation(step);
    // One substitution cannot validate an otherwise unwired multi-input
    // task. Collect potential sources in this same pass, then try at most
    // one combined mapping with the mandatory checker.
    let several_missing = draft.is_some()
        && op.is_some_and(|o| {
            o.inputs
                .iter()
                .filter(|(k, f)| !f.optional && !step.inputs.contains_key(*k))
                .nth(1)
                .is_some()
        });
    let inputs: Vec<&str> = match step.kind {
        Kind::User | Kind::Service => op
            .into_iter()
            .flat_map(|o| o.inputs.keys().map(String::as_str))
            .collect(),
        Kind::Decide | Kind::Call => step.inputs.keys().map(String::as_str).collect(),
        Kind::End => vec!["output"],
        Kind::Split => vec!["condition"],
        _ => vec![],
    };
    // The checker only borrows a step. Reuse one private copy for all
    // substitutions at this site, and check unchanged mappings in place.
    let mut edited = None;
    for name in inputs {
        let original = step.inputs.get(name);
        let current = original.and_then(Mapping::source);
        let required = op.and_then(|o| o.inputs.get(name));
        for key in state.keys() {
            if *budget == 0 {
                return (choices, false);
            }
            *budget -= 1;
            let Some(from) = available(state, key) else {
                continue;
            };
            let matches = match step.kind {
                Kind::User | Kind::Service | Kind::Call => {
                    if required.is_some_and(|input| !input.takes(from)) {
                        continue;
                    }
                    if let Some(potential) = draft.as_deref_mut() {
                        if let Some(origin) = op.and_then(|o| o.origins.get(name)) {
                            if plan
                                .origin(p, state, &mut Index::new(), origin, key, &step.id)
                                .is_err()
                            {
                                continue;
                            }
                        }
                        potential.entry(name.into()).or_default().push(key.clone());
                        if several_missing {
                            continue;
                        }
                    }
                    let trial = if current == Some(key.as_str()) {
                        step
                    } else {
                        let trial = edited.get_or_insert_with(|| step.clone());
                        trial.inputs.insert(name.into(), Mapping::From(key.clone()));
                        trial
                    };
                    if step.kind == Kind::Call {
                        plan.call_outputs(p, trial, state).is_ok()
                    } else {
                        plan.check_call(p, trial, state).is_ok()
                    }
                }
                Kind::Decide => {
                    (plan.composition.is_some() || from.basis != crate::Basis::Proposed)
                        && plan.decisions[&step.reference].inputs.get(name) == Some(&from.kind)
                        && current
                            .and_then(|k| available(state, k))
                            .is_some_and(|f| f.accepts_type(from))
                }
                Kind::End => from.publish && !from.optional,
                Kind::Split => from.kind == Type::Code && !from.optional && from.codes.len() > 1,
                _ => false,
            };
            if matches {
                choices.entry(name.into()).or_default().push(key.clone());
            }
        }
        // The next input must see every other mapping exactly as authored,
        // including an absent optional input or a literal.
        if let Some(trial) = &mut edited {
            if let Some(value) = original {
                trial.inputs.insert(name.into(), value.clone());
            } else {
                trial.inputs.remove(name);
            }
        }
    }
    (choices, true)
}

impl Query {
    fn selected(&self, p: &Process, id: &str) -> bool {
        self.target
            .as_ref()
            .is_some_and(|(proc, node)| proc == &p.id && node == id)
    }

    fn remaining(&self, p: &Process) -> usize {
        TRIALS.saturating_sub(self.facts.trials.get(&p.id).copied().unwrap_or_default())
    }

    // Only the requested point is evaluated before the rest of the graph.
    // A later rejection must not turn its checked incoming choices into a
    // purportedly complete empty list. Charge all attempts to one budget.
    pub(crate) fn checked_point(&mut self, plan: &Plan, p: &Process, step: &Step, state: &Fields) {
        if self.selected(p, &step.id) {
            self.choices(plan, p, step, state);
        }
    }

    fn choices(
        &mut self,
        plan: &Plan,
        p: &Process,
        step: &Step,
        state: &Fields,
    ) -> (Index<Vec<String>>, bool) {
        let mut budget = self.remaining(p);
        let mut potential = Index::new();
        let selected = self.selected(p, &step.id);
        let draft = selected && self.scaffold.as_deref() == Some(step.reference.as_str());
        let (choices, exhaustive) = eligible(
            plan,
            p,
            step,
            state,
            &mut budget,
            draft.then_some(&mut potential),
        );
        self.facts.trials.insert(p.id.clone(), TRIALS - budget);
        if !exhaustive {
            self.facts.blocker = Some(NARROW.to_owned());
        }
        if selected {
            if let Some(point) = &mut self.facts.at {
                point.eligible_inputs.clone_from(&choices);
                point.complete = exhaustive;
                point.blocker = (!exhaustive).then(|| NARROW.to_owned());
            }
            if matches!(step.kind, Kind::User | Kind::Service) {
                self.wire(plan, p, &step.id, state, potential);
            }
        }
        (choices, exhaustive)
    }

    pub(crate) fn failed(
        &mut self,
        plan: &Plan,
        p: &Process,
        step: &Step,
        state: &Fields,
        original: Diagnostic,
    ) -> Diagnostic {
        let Some(op) = plan.operation(step) else {
            return original;
        };
        if !matches!(
            original.code.as_str(),
            "flow.mapping.origin" | "flow.mapping.invalid"
        ) {
            if self.scaffold.is_some() && self.selected(p, &step.id) {
                self.choices(plan, p, step, state);
            }
            return original;
        }
        let mut implicated = BTreeSet::<String>::new();
        let mut related = Index::<BTreeSet<String>>::new();
        // Inspect origin bindings independently. A disagreement identifies the
        // consuming fields, never a preferred producer or a new grant.
        let mut groups = Index::<Index<BTreeSet<String>>>::new();
        for (name, field) in &op.inputs {
            let required = op.origins.get(name);
            let port = format!("{}.{name}", step.id);
            let Some(input) = step.inputs.get(name) else {
                if !field.optional {
                    implicated.insert(name.clone());
                }
                continue;
            };
            let Some(from) = input.source() else {
                if required.is_some()
                    || !matches!(input,Mapping::Value(value) if field.literal(value).is_some())
                {
                    implicated.insert(name.clone());
                }
                continue;
            };
            if available(state, from).is_none_or(|f| !field.takes(f)) {
                implicated.insert(name.clone());
            }
            if let Some(origin) = required {
                let mut bindings = Index::new();
                if let Err(d) = plan.origin(p, state, &mut bindings, origin, from, &port) {
                    implicated.insert(name.clone());
                    if d.field != port {
                        related.entry(name.clone()).or_default().insert(d.field);
                    }
                } else {
                    for (group, producer) in bindings {
                        groups
                            .entry(group)
                            .or_default()
                            .entry(producer)
                            .or_default()
                            .insert(name.clone());
                    }
                }
            }
        }
        for group in groups.values().filter(|g| g.len() > 1) {
            let ports: Vec<_> = group.values().flatten().collect();
            for name in &ports {
                implicated.insert((*name).clone());
                for other in ports.iter().filter(|other| *other != name) {
                    related
                        .entry((*name).clone())
                        .or_default()
                        .insert(format!("{}.{}", step.id, other));
                }
            }
        }
        if let Some((id, name)) = original.field.split_once('.') {
            if id == step.id && op.inputs.contains_key(name) {
                implicated.insert(name.into());
            }
        }
        if implicated.is_empty() {
            return original;
        }
        let (choices, exhaustive) = self.choices(plan, p, step, state);
        let multiple = implicated.len() > 1;
        let mut results = Vec::new();
        let mut implicated: Vec<_> = implicated.into_iter().collect();
        // Keep the first rejection from the checker as the primary diagnostic.
        implicated.sort_by_key(|name| original.field != format!("{}.{name}", step.id));
        for name in implicated {
            let mut d = original.clone();
            let port = format!("{}.{name}", step.id);
            d.object_id = step.id.clone();
            // The original field can point to an upstream prerequisite. Keep
            // that field for existing clients, but mark the input to fix here.
            if !related
                .get(&name)
                .is_some_and(|r| r.contains(&original.field))
                || original.object_id == step.id
            {
                d.field = port.clone();
            }
            d.finding.path = format!("/{}/{name}", step.id);
            let candidates = choices.get(&name).cloned().unwrap_or_default();
            let mut expected = op.inputs[&name].clone();
            let origin = op.origins.get(&name).cloned();
            let mut required = match origin.as_ref() {
                Some(o) => {
                    let source = match (&o.provider, &o.operation, &o.decision) {
                        (Some(provider), Some(operation), _) => {
                            let alias = plan
                                .contracts
                                .iter()
                                .find(|(_, c)| &c.provider == provider)
                                .map(|(a, _)| a)
                                .unwrap_or(provider);
                            format!("{alias}.{operation}")
                        }
                        (_, _, Some(decision)) => decision.to_string(),
                        _ => "the verified start".into(),
                    };
                    let selected = o
                        .settings
                        .iter()
                        .map(|(k, v)| format!(" {k}={v}"))
                        .collect::<String>();
                    format!(
                        " from {source}{} ({}{})",
                        selected,
                        o.field,
                        o.code
                            .as_ref()
                            .map(|s| format!(" = {s}"))
                            .unwrap_or_default()
                    )
                }
                None => String::new(),
            };
            // Expose an availability condition only when all verified
            // substitutions agree. No first-choice inference across roles.
            let mut conditions = candidates
                .iter()
                .filter_map(|s| state.get(s))
                .map(|f| &f.on);
            if let Some(on) = conditions
                .next()
                .filter(|on| !on.is_empty() && conditions.all(|other| other == *on))
            {
                expected.on.clone_from(on);
                required.push_str(&format!(
                    " on {}",
                    on.iter()
                        .map(|v| v.as_str())
                        .collect::<Vec<_>>()
                        .join(" or ")
                ));
            }
            // The right source with a wider range has its own repair.
            let wider = step
                .inputs
                .get(&name)
                .and_then(Mapping::source)
                .filter(|_| candidates.is_empty() && !multiple)
                .and_then(|from| Some((from, available(state, from)?)))
                .and_then(|(from, source)| {
                    let ((low, high), (least, most)) = (source.bounds()?, expected.bounds()?);
                    (source.kind == expected.kind && (low < least || high > most))
                        .then_some((from, low, high, least, most))
                });
            // So does a source that does not name the type of its record.
            let untyped = step
                .inputs
                .get(&name)
                .and_then(Mapping::source)
                .and_then(|from| available(state, from))
                .is_some_and(|source| {
                    source.kind == Type::Reference
                        && source.resource.is_none()
                        && expected.resource.is_some()
                });
            let complete = exhaustive && !multiple;
            // The structured advice retains every verified source. Bound
            // the human preview independently from the search budget.
            let preview = candidates
                .iter()
                .take(4)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let more = if candidates.len() > 4 {
                " and more"
            } else {
                ""
            };
            let reason = if let Some((from, _, _, least, most)) = wider {
                format!("Limit {from} to a range within {least} to {most} where it is declared, then run flow check again. For a register field with a range that is too narrow, ask its owner to change it and export again.")
            } else if multiple {
                format!("Several inputs disagree, including {port}. Check the original filing, its version and the inputs together, then run flow check again. No single edit is established.")
            } else if !exhaustive {
                let mut note = format!("The search for {port} is incomplete. {NARROW}");
                if !preview.is_empty() {
                    note.push_str(&format!(" Verified choices include {preview}{more}."));
                }
                note
            } else {
                match candidates.as_slice(){
                    [only]=>format!("Use {only} for {port}. Replace the mapping with <flow:input name=\"{name}\" from=\"{only}\"/> and run flow check again."),
                    [] if untyped=>original.suggested_action.clone(),
                    []=>"No one-field substitution passes the call. Check the upstream route, required proof and common filing revision.".into(),
                    _=>format!("Choose one verified source for {port} and run flow check again. Choices include {preview}{more}."),
                }
            };
            let kind = serde_json::to_value(expected.kind).unwrap_or_default();
            d.finding.message = format!(
                "{} / {port} requires a {}{required}. {}",
                p.id,
                kind.as_str().unwrap_or("typed field"),
                match wider {
                    Some((from, low, high, least, most)) => format!(
                        "{from} allows {low} to {high}, and the step accepts only {least} to {most}."
                    ),
                    None => original.message.clone(),
                }
            );
            d.finding.suggested_action = reason.clone();
            let from = step
                .inputs
                .get(&name)
                .and_then(Mapping::source)
                .filter(|s| state.contains_key(*s))
                .map(str::to_string);
            d.mapping = Some(Box::new(MappingAdvice {
                process: p.id.clone(),
                step: step.id.clone(),
                input: name.clone(),
                from,
                expected: ExpectedInput {
                    field: expected,
                    origin: origin.map(Box::new),
                },
                eligible_inputs: candidates,
                complete,
                reason,
                related_sources: related
                    .remove(&name)
                    .unwrap_or_default()
                    .into_iter()
                    .collect(),
            }));
            results.push(d);
        }
        let mut reports = results.into_iter();
        let first = reports.next().unwrap_or(original);
        self.additional.extend(reports);
        first
    }
}
