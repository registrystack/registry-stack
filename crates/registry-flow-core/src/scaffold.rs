// SPDX-License-Identifier: Apache-2.0
//! Non-writing native authoring suggestions. The caller supplies checked inputs
//! and verifies the complete source overlay. A fragment is never a grant.
use crate::{
    fields::{field_name, local, qualified, selection},
    xml, Activity, Index, Kind, Operation, Process, Project, Settings, Step, Trigger, Type,
};
use registry_platform_yaml::{Diagnostic, LocalId};
use serde::Serialize;
use std::collections::BTreeSet;

mod call;
mod change;

const BPMN: &str = "http://www.omg.org/spec/BPMN/20100524/MODEL";
const FLOW: &str = "urn:registry:flow:1";

#[derive(Clone, Copy)]
pub enum Variant<'a> {
    Event(&'a Trigger),
    Request(&'a Trigger),
    Operation(&'a Operation),
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Fragment {
    pub file: String,
    pub insertion_point: String,
    pub text: String,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Port {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: Type,
    pub optional: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub on: Vec<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub from: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub choices: Vec<String>,
    /// Not verified by the mandatory call check. Never a source for wiring.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub potential: Vec<String>,
}

impl Port {
    fn new(name: &str, field: &crate::Field) -> Self {
        Self {
            name: name.into(),
            kind: field.kind,
            optional: field.optional,
            on: field.on.to_vec(),
            role: None,
            from: None,
            choices: Vec::new(),
            potential: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Outcome {
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sequence_flow: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    pub default: bool,
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Impact {
    pub activity: Activity,
    pub recipient: LocalId,
    pub purpose: LocalId,
    pub effects: Vec<LocalId>,
    pub disclosures: Vec<String>,
    pub requires_initiator: bool,
    pub verified_initiator: bool,
}

#[derive(Clone, Serialize, Default)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Draft {
    pub kind: &'static str,
    pub reference: String,
    pub settings: Settings,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub element: Option<String>,
    pub fragments: Vec<Fragment>,
    pub companion_edits: Vec<Fragment>,
    pub questions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inputs: Vec<Port>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outputs: Vec<Port>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<LocalId>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub machine_roles: Vec<LocalId>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub as_service: Option<crate::Service>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous: Option<Impact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub impact: Option<Impact>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gateway: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub routes: Vec<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timer: Option<Deadline>,
    pub complete: bool,
    // Inline the platform diagnostic. The report's Diagnostic definition
    // describes the extended source finding with the same schema name.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "Diagnostic::json_schema"))]
    pub blocker: Option<Diagnostic>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub diff: Option<String>,
    /// Changed files only. Never send this overlay to a report or log.
    #[serde(skip)]
    pub proposed: Index<Vec<u8>>,
    #[serde(skip)]
    pending: Option<change::Pending>,
}

#[derive(Debug, Clone, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Deadline {
    pub required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub deadline_seconds: Option<registry_platform_yaml::BoundedU32<1, 31536000>>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permitted_deadline_seconds: Vec<registry_platform_yaml::BoundedU32<1, 31536000>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry_target: Option<String>,
}

impl std::fmt::Debug for Draft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Draft")
            .field("kind", &self.kind)
            .field("reference", &self.reference)
            .field("complete", &self.complete)
            .finish_non_exhaustive()
    }
}

impl Draft {
    fn block(&mut self, code: &str, message: &str, fix: &str) {
        self.blocker = Some(Diagnostic::error(
            format!("flow.scaffold.{code}"),
            "",
            message,
            fix,
        ));
    }

    fn edit(&mut self, file: &str, at: &str, text: &str) {
        self.companion_edits.push(Fragment {
            file: file.into(),
            insertion_point: at.into(),
            text: text.into(),
        });
    }

    fn fragment(&mut self, file: &str, at: &str, text: String) {
        self.fragments.push(Fragment {
            file: file.into(),
            insertion_point: at.into(),
            text,
        });
    }
}

#[derive(Default)]
struct Ids(BTreeSet<String>);

impl Ids {
    fn reserve(&mut self, id: &str) -> bool {
        self.0.insert(id.replace('-', "_"))
    }
    fn next(&mut self, base: &str) -> String {
        if self.reserve(base) {
            return base.to_owned();
        }
        // All bases are checked local identifiers (ASCII). Reserve room for
        // the suffix even when the supplied operation name has 64 bytes.
        for n in 2.. {
            let suffix = format!("_{n}");
            let id = format!("{}{suffix}", &base[..base.len().min(64 - suffix.len())]);
            if self.reserve(&id) {
                return id;
            }
        }
        unreachable!("bounded XML has fewer than 16,384 ids")
    }
}

struct Place<'a> {
    project: Option<&'a Project>,
    process: Option<&'a Process>,
    step: Option<&'a Step>,
    route: Option<&'a crate::Route>,
    file: &'a str,
    doc: Option<roxmltree::Document<'a>>,
    ids: Ids,
}

impl<'a> Place<'a> {
    fn resolve(
        project: Option<&'a Project>,
        process: Option<&'a Process>,
        at: Option<&str>,
        variant: Variant<'_>,
    ) -> Option<Self> {
        let process = match (process, project) {
            (Some(p), Some(project)) => Some(project.plan.processes.get(&p.id)?),
            _ => process,
        };
        let file = process.map_or("processes/*.bpmn", |p| p.definition.file.as_str());
        let mut ids = Ids::default();
        let doc = match (project, process) {
            (Some(project), Some(_)) => {
                let source = std::str::from_utf8(project.sources().get(file)?).ok()?;
                let doc = xml::parse(source).ok()?;
                for id in doc.descendants().filter_map(|n| n.attribute("id")) {
                    ids.reserve(id);
                }
                Some(doc)
            }
            _ => None,
        };
        let mut place = Self {
            project,
            process,
            step: None,
            route: None,
            file,
            doc,
            ids,
        };
        if let Some(at) = at {
            let p = process?;
            let id = at.strip_prefix(&format!("{}.", p.id)).unwrap_or(at);
            if !local(id) || place.doc.is_none() {
                return None;
            }
            if let Some(s) = p.steps.get(id) {
                let compatible = match variant {
                    Variant::Operation(op) => {
                        s.kind
                            == if op.activity.human() {
                                Kind::User
                            } else {
                                Kind::Service
                            }
                    }
                    _ => p.start == s.id && matches!(s.kind, Kind::Event | Kind::Request),
                };
                if !compatible {
                    return None;
                }
                place.step = Some(s);
            } else if matches!(variant, Variant::Operation(_)) {
                let edge = p.routes.get(id)?;
                let source = p.steps.get(&edge.source)?;
                // No insertion between a multi-outcome call and its required split.
                if matches!(source.kind, Kind::Timer | Kind::Recheck)
                    || matches!(source.kind, Kind::Service | Kind::User)
                        && project?
                            .plan
                            .operation(source)?
                            .outputs
                            .get("status")?
                            .codes
                            .len()
                            > 1
                {
                    return None;
                }
                place.route = Some(edge);
            } else {
                return None;
            }
        }
        Some(place)
    }

    fn node(&self, id: &str) -> Option<roxmltree::Node<'_, 'a>> {
        self.doc
            .as_ref()?
            .descendants()
            .find(|n| n.attribute("id") == Some(id))
    }

    fn template(&self) -> bool {
        self.step.is_none() && self.route.is_none()
    }
}

fn valid_ports(fields: &crate::Fields) -> bool {
    fields.len() <= 128
        && fields
            .iter()
            .all(|(k, f)| field_name(k) && f.on.len() <= 128 && f.codes.len() <= 128)
}

impl Variant<'_> {
    fn valid(self) -> bool {
        match self {
            Self::Event(t) | Self::Request(t) => selection(&t.version) && valid_ports(&t.fields),
            Self::Operation(op) => {
                op.settings
                    .iter()
                    .all(|(k, v)| crate::model::CALL_SETTINGS.contains(&k.as_str()) && selection(v))
                    && valid_ports(&op.inputs)
                    && valid_ports(&op.outputs)
                    && op
                        .outputs
                        .get("status")
                        .is_some_and(|f| !f.codes.is_empty())
                    && op.origins.len() <= 128
                    && op.requires.len() <= 16
            }
        }
    }

    fn location(self) -> &'static str {
        match self {
            Self::Event(_)|Self::Request(_)=> "Choose the existing request or event startEvent in a local entry process.",
            Self::Operation(op) if op.activity.human()=> "Choose a userTask or an ordinary sequenceFlow by ID. Keep a multi-outcome task next to its required gateway.",
            Self::Operation(_)=> "Choose a serviceTask or an ordinary sequenceFlow by ID. Keep a multi-outcome task next to its required gateway.",
        }
    }
}

/// Render a template (no point), start, replacement or one sequence flow.
/// Only the checker can supply eligible sources and validate their combined use.
pub fn draft(
    project: Option<&Project>,
    process: Option<&Process>,
    at: Option<&str>,
    reference: &str,
    variant: Variant<'_>,
    verified: &Index<Vec<String>>,
    combined: bool,
) -> Draft {
    let mut d = Draft {
        kind: match variant {
            Variant::Event(_) => "event",
            Variant::Request(_) => "request",
            Variant::Operation(_) => "operation",
        },
        ..Draft::default()
    };
    if !qualified(reference)
        || !variant.valid()
        || verified.len() > 128
        || verified
            .values()
            .try_fold(16384_usize, |balance, choices| {
                balance.checked_sub(choices.len())
            })
            .is_none()
        || verified.values().flatten().any(|s| !call::path(s))
    {
        d.block(
            "selection",
            "The selection is incomplete or invalid.",
            "Choose a checked provider reference and one exact selection.",
        );
        return d;
    }
    d.reference = reference.into();
    let (alias, name) = reference.split_once('.').unwrap();
    let Some(mut place) = Place::resolve(project, process, at, variant) else {
        d.block(
            "point",
            "This selection cannot be placed here.",
            variant.location(),
        );
        return d;
    };
    if place.template() {
        d.questions.push(variant.location().into());
    }
    let mut namespaces = format!("xmlns=\"{BPMN}\" xmlns:flow=\"{FLOW}\"");
    if matches!(variant,Variant::Operation(op) if op.outputs["status"].codes.len()>1)
        || place.route.is_some_and(|edge| edge.condition.is_some())
    {
        namespaces.push_str(&format!(" xmlns:bpmn=\"{BPMN}\" xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\" expressionLanguage=\"urn:registry:flow:condition:1\""));
    }
    d.fragment(
        place.file,
        "definitions, reuse matching namespace declarations and add only missing ones",
        namespaces,
    );
    let connection = project.and_then(|p| p.plan.contracts.get(alias));
    let present = match variant {
        Variant::Event(t) => connection
            .and_then(|c| c.events.get(name))
            .is_some_and(|e| e.version == t.version),
        Variant::Request(t) => connection
            .and_then(|c| c.requests.get(name))
            .is_some_and(|r| r.version == t.version),
        Variant::Operation(op) => connection
            .and_then(|c| c.operations.get(name))
            .is_some_and(|ops| ops.iter().any(|a| a.settings == op.settings)),
    };
    if !present {
        d.edit(
            "flow.yaml",
            "connections",
            &format!("Bind {alias} to the reviewed provider export in contracts/providers/."),
        );
        d.questions
            .push("Which approved provider export supplies this exact selection?".into());
    }
    match variant {
        Variant::Event(t) | Variant::Request(t) => {
            d.start(&mut place, t, matches!(variant, Variant::Event(_)))
        }
        Variant::Operation(op) => d.call(&mut place, op, verified, combined),
    }
    if let Some(p) = place.process {
        if let Some(project) = project {
            for (file, _) in project
                .examples
                .iter()
                .filter(|(_, e)| e.process.as_str() == p.id)
            {
                d.edit(file,"input and independent expectations","Check inputs, simulated replies, expected calls, disclosures, routes, ends and outputs independently. Update affected examples before using the change.");
            }
        }
    }
    if !d
        .companion_edits
        .iter()
        .any(|e| e.file.starts_with("examples/"))
    {
        d.edit("examples/","independent examples","Provide independent examples for each outcome, including any business refusal or confirmed expiry.");
        d.questions
            .push("Which independent examples exercise the affected routes?".into());
    }
    if !d.questions.is_empty() {
        d.block(
            "incomplete",
            "The draft needs author decisions.",
            "Resolve the questions and check the complete project with independent examples.",
        );
        d.pending = None;
    } else if d.pending.is_some() {
        d.block(
            "unchecked",
            "The change has not been checked.",
            "Check the proposed sources and run the independent examples.",
        );
    } else if d.blocker.is_none() {
        d.block(
            "unchanged",
            "The checked selection is already present.",
            "Keep the existing mapping and routes.",
        );
    }
    if !d.bounded() {
        let mut refused = Draft {
            kind: d.kind,
            ..Draft::default()
        };
        refused.block(
            "limit",
            "The draft exceeds the report bound.",
            "Choose a smaller selection with fewer source choices.",
        );
        return refused;
    }
    d
}

impl Draft {
    fn start(&mut self, place: &mut Place<'_>, t: &Trigger, event: bool) {
        let file = place.file;
        let old = place.step;
        let id = old
            .map(|s| s.id.clone())
            .unwrap_or_else(|| place.ids.next("start"));
        let mut start = format!("<startEvent id=\"{id}\">\n  <extensionElements>");
        self.version = Some(t.version.clone());
        self.element = Some("startEvent".into());
        self.outputs = t.fields.iter().map(|(k, f)| Port::new(k, f)).collect();
        let callers = place.process.and_then(|p| p.definition.callers.as_ref());
        self.machine_roles = callers
            .and_then(|c| c.machine.as_ref())
            .map(|m| m.roles.to_vec())
            .unwrap_or_default();
        let process = place.process.map_or("processes", |p| &p.id);
        let at = format!("{process}.callers");
        let mut event_definition = String::new();
        if event {
            self.settings.insert("version".into(), t.version.clone());
            if callers.is_some() {
                self.edit(
                    "flow.yaml",
                    &at,
                    "Remove callers from this event-started process.",
                );
            }
            self.edit("installation","event binding","Arrange authenticated event delivery with the matching provider, event and version. Keep credentials outside the project.");
            self.questions
                .push("Which approved event binding authenticates this version and source?".into());
            let binding = format!(
                "<flow:event ref=\"{}\" version=\"{}\"/>",
                self.reference, t.version
            );
            // The loader already matched messageRef to the sole message.
            // Modeler IDs can use uppercase letters unlike Flow's local IDs.
            let definition = place.node(&id).and_then(|node| {
                xml::children(node).find(|n| n.has_tag_name((BPMN, "messageEventDefinition")))
            });
            let message = definition.and_then(|n| n.attribute("messageRef"));
            let definition_id = definition.and_then(|n| n.attribute("id"));
            if [message, definition_id].into_iter().flatten().any(|value| {
                !value
                    .chars()
                    .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-' | '.'))
            }) {
                self.edit(file, &id, "Keep the existing message, messageEventDefinition and links. Replace only flow:event inside extensionElements.");
                self.fragment(
                    file,
                    &format!("startEvent {id}, extensionElements"),
                    binding,
                );
                return;
            }
            let attribute = definition_id
                .map(|id| format!(" id=\"{id}\""))
                .unwrap_or_default();
            let message = message
                .map(str::to_string)
                .unwrap_or_else(|| place.ids.next("message"));
            event_definition =
                format!("\n  <messageEventDefinition{attribute} messageRef=\"{message}\"/>");
            self.fragment(
                file,
                "definitions, reuse the matching message or add before process",
                format!("<message id=\"{message}\"/>"),
            );
            start.push_str(&binding);
            start.push_str("</extensionElements>");
        } else {
            start.push_str(&format!(
                "<flow:request ref=\"{}\"/></extensionElements>",
                self.reference
            ));
            self.edit(
                "flow.yaml",
                &at,
                "Name who may start this request. Use callers.page for people and callers.machine for systems, with their roles.",
            );
            if callers.is_none()
                || old.is_none_or(|s| s.kind != Kind::Request || s.reference != self.reference)
            {
                self.questions.push(
                    "Who may start this request? Name roles under callers.page, callers.machine or both.".into(),
                );
            }
            if old.is_some_and(|s| s.kind == Kind::Event) {
                self.edit(file,"definitions and startEvent","Remove the former message and messageEventDefinition and retire the event binding.");
            }
        }
        if let Some(step) = old {
            if let (Some(project), Some(name)) =
                (place.project, step.reference.strip_prefix("local."))
            {
                if step.reference != self.reference
                    && !project.plan.processes.values().any(|p| {
                        Some(p.id.as_str()) != place.process.map(|p| p.id.as_str())
                            && p.steps
                                .get(&p.start)
                                .is_some_and(|s| s.reference == step.reference)
                    })
                {
                    self.edit(
                        &format!("contracts/requests/{name}.schema.json"),
                        "project files",
                        "Remove this local request schema after replacing its last start.",
                    );
                }
            }
            if let Some(node) = place.node(&id) {
                for link in xml::children(node).filter(|n| n.tag_name().name() == "outgoing") {
                    if let Some(edge) = link.text().map(str::trim).filter(|s| local(s)) {
                        start.push_str(&format!("\n  <outgoing>{edge}</outgoing>"));
                    }
                }
            }
        }
        start.push_str(&event_definition);
        start.push_str("\n</startEvent>");
        self.fragment(
            file,
            &format!(
                "process, preserve startEvent {id}, its name, documentation and outgoing flow"
            ),
            start,
        );
    }
}
