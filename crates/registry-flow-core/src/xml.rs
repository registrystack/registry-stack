// SPDX-License-Identifier: Apache-2.0
use crate::{
    fields::{field_name, local, qualified},
    problem, Checked, Condition, Index, Kind, Mapping, Process, ProcessFile, Route, Step, Timer,
};
use registry_platform_yaml::{lookalike_local_id_pairs, DisplayText};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeSet;

const BPMN: &str = "http://www.omg.org/spec/BPMN/20100524/MODEL";
const EXT: &str = "urn:registry:flow:1";
const LANGUAGE: &str = "urn:registry:flow:condition:1";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const DI: &str = "http://www.omg.org/spec/BPMN/20100524/DI";
const DRAW: &str = "http://www.omg.org/spec/DD/20100524/DI";
const DC: &str = "http://www.omg.org/spec/DD/20100524/DC";
pub(crate) const DMN: &str = "https://www.omg.org/spec/DMN/20191111/MODEL/";

pub(crate) fn parse(text: &str) -> Checked<Document<'_>> {
    let bad = || {
        problem("xml.invalid","","Cannot read this bounded XML document.","Use UTF-8 XML without DTDs or processing instructions, with at most 16,384 nodes and depth 32.")
    };
    if text.len() > 1_048_576 || text.contains("<!DOCTYPE") {
        return Err(bad());
    }
    let doc = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16384,
            entity_resolver: None,
        },
    )
    .map_err(|_| bad())?;
    let mut ids = BTreeSet::new();
    for n in doc.descendants() {
        if n.is_pi() || n.ancestors().nth(33).is_some() {
            return Err(bad());
        }
        if let Some(id) = n.attribute("id") {
            if id.is_empty() || id.len() > 128 || !ids.insert(id) {
                return Err(reject(n));
            }
        }
        if n.attribute("name")
            .is_some_and(|s| s.len() > 512 || DisplayText::new(s).is_err())
        {
            return Err(reject(n));
        }
    }
    if !lookalike_local_id_pairs(ids.iter().copied().filter(|s| local(s))).is_empty() {
        return Err(bad());
    }
    Ok(doc)
}

pub(crate) fn reject(n: Node<'_, '_>) -> crate::Diagnostic {
    let id = n
        .ancestors()
        .filter_map(|a| a.attribute("id"))
        .find(|s| local(s))
        .unwrap_or_default();
    problem(
        "xml.unsupported",
        id,
        "Unsupported element, attribute, duplicate identifier or broken XML reference.",
        "Use the Flow XML profile and keep unsupported source read-only.",
    )
}

pub(crate) fn children<'a, 'b>(n: Node<'a, 'b>) -> impl Iterator<Item = Node<'a, 'b>> {
    n.children().filter(Node::is_element)
}

pub(crate) fn attr<'a, 'b>(n: Node<'a, 'b>, key: &str) -> Checked<&'a str> {
    n.attribute(key)
        .filter(|v| !v.is_empty())
        .ok_or_else(|| reject(n))
}
pub(crate) fn id(n: Node<'_, '_>) -> Checked<String> {
    attr(n, "id").and_then(|v| {
        if local(v) {
            Ok(v.to_owned())
        } else {
            Err(reject(n))
        }
    })
}
pub(crate) fn one<'a, 'b>(n: Node<'a, 'b>, name: &str) -> Checked<Node<'a, 'b>> {
    let mut iter = children(n).filter(|c| c.tag_name().name() == name);
    let node = iter.next().ok_or_else(|| reject(n))?;
    if iter.next().is_some() {
        return Err(reject(n));
    }
    Ok(node)
}

/// Validate both the placement and namespace of every child. Prefixes have no
/// significance, including a prefix that looks like a supported extension.
pub(crate) fn shape(n: Node<'_, '_>, attrs: &[&str], allowed: &[&str]) -> Checked<()> {
    for a in n.attributes() {
        if a.namespace() == Some(XSI)
            && a.name() == "type"
            && n.tag_name().name() == "conditionExpression"
        {
            continue;
        }
        if a.namespace().is_some() || !attrs.contains(&a.name()) {
            return Err(reject(n));
        }
    }
    for c in n.children() {
        if c.is_text() && !c.text().unwrap_or("").trim().is_empty() && !allowed.contains(&"#text") {
            return Err(reject(n));
        }
        if !c.is_element() {
            continue;
        }
        let ns = if n.tag_name().name() == "extensionElements" {
            Some(EXT)
        } else {
            n.tag_name().namespace()
        };
        let layout = n.has_tag_name((BPMN, "definitions")) && c.has_tag_name((DI, "BPMNDiagram"));
        if !layout && (c.tag_name().namespace() != ns || !allowed.contains(&c.tag_name().name())) {
            return Err(reject(c));
        }
    }
    Ok(())
}

pub(crate) fn content<'a, 'b>(n: Node<'a, 'b>) -> Checked<&'a str> {
    if children(n).next().is_some() || n.children().filter(Node::is_text).count() != 1 {
        return Err(reject(n));
    }
    n.text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| reject(n))
}

fn duration(n: Node<'_, '_>) -> Checked<u64> {
    let s = content(n)?;
    let value = s
        .strip_prefix("PT")
        .and_then(|number| {
            let unit = match number.as_bytes().last()? {
                b'H' => 3600,
                b'M' => 60,
                b'S' => 1,
                _ => return None,
            };
            let digits = &number[..number.len() - 1];
            if !digits.bytes().all(|c| c.is_ascii_digit()) {
                return None;
            }
            digits.parse::<u64>().ok()?.checked_mul(unit)
        })
        .filter(|s| (1..=31_536_000).contains(s));
    value.ok_or_else(|| {
        problem(
            "timer.duration",
            "",
            "The timer needs a positive elapsed duration.",
            "Use whole seconds, minutes or hours between one second and 365 days.",
        )
    })
}

fn layout(diagram: Node<'_, '_>, p: &Process) -> Checked<()> {
    for n in diagram.descendants().filter(Node::is_element) {
        let t = n.tag_name();
        let allowed: &[&str] = match (t.namespace(), t.name()) {
            (Some(DI), "BPMNDiagram") => &["id", "name", "resolution"],
            (Some(DI), "BPMNPlane") => &["id", "bpmnElement"],
            (Some(DI), "BPMNShape") => &[
                "id",
                "bpmnElement",
                "isMarkerVisible",
                "isExpanded",
                "isHorizontal",
            ],
            (Some(DI), "BPMNEdge") => &["id", "bpmnElement", "sourceElement", "targetElement"],
            (Some(DI), "BPMNLabel") => &["id", "labelStyle"],
            (Some(DC), "Bounds") => &["x", "y", "width", "height"],
            (Some(DRAW), "waypoint") => &["x", "y"],
            _ => return Err(reject(n)),
        };
        for a in n.attributes() {
            if a.namespace().is_some() || !allowed.contains(&a.name()) {
                return Err(reject(n));
            }
            if matches!(a.name(), "x" | "y" | "width" | "height")
                && !a
                    .value()
                    .parse::<f64>()
                    .is_ok_and(|v| v.abs() <= 1_000_000.0)
            {
                return Err(reject(n));
            }
        }
        if let Some(s) = n.attribute("bpmnElement") {
            if s != p.id && !p.steps.contains_key(s) && !p.routes.contains_key(s) {
                return Err(reject(n));
            }
        }
    }
    Ok(())
}

fn mapping(n: Node<'_, '_>, step: &mut Step) -> Checked<()> {
    shape(n, &["name", "from", "value"], &[])?;
    let name = attr(n, "name")?;
    let map = match (n.attribute("from"), n.attribute("value")) {
        (Some(from), None)
            if from
                .split_once('.')
                .is_some_and(|(s, f)| local(s) && field_name(f)) =>
        {
            Mapping::From(from.into())
        }
        (None, Some(value)) if value.len() <= 4096 => Mapping::Value(value.into()),
        _ => return Err(reject(n)),
    };
    if !field_name(name) || step.inputs.insert(name.into(), map).is_some() {
        return Err(reject(n));
    }
    Ok(())
}

fn extension(n: Node<'_, '_>, step: &mut Step) -> Checked<()> {
    let ext = one(n, "extensionElements")?;
    if step.kind == Kind::End {
        shape(ext, &[], &["output"])?;
        for child in children(ext) {
            mapping(child, step)?;
        }
        return Ok(());
    }
    let choice = match step.kind {
        Kind::Event => "event",
        Kind::Request => "request",
        Kind::Decide => "decision",
        _ => "call",
    };
    shape(ext, &[], &[choice])?;
    let op = one(ext, choice)?;
    match step.kind {
        Kind::Event => {
            shape(op, &["ref", "version"], &[])?;
            attr(op, "version")?;
        }
        Kind::Request => shape(op, &["ref"], &[])?,
        Kind::Decide => shape(op, &["ref"], &["input"])?,
        _ => shape(
            op,
            &[
                "ref",
                "projection",
                "policy",
                "action",
                "template",
                "version",
                "locale",
                "evidence",
                "sender",
                "custodian",
                "expiryHours",
                "office",
                "recordType",
                "selector",
                "documentType",
                "granteeKind",
            ],
            &["input"],
        )?,
    }
    let name = attr(op, "ref")?;
    if !(if step.kind == Kind::Decide {
        local(name)
    } else {
        qualified(name)
    }) {
        return Err(reject(op));
    }
    step.reference = name.into();
    for a in op.attributes().filter(|a| a.name() != "ref") {
        if a.value().is_empty()
            || a.value().len() > 64
            || !a
                .value()
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(reject(op));
        }
        step.settings.insert(a.name().into(), a.value().into());
    }
    for input in children(op) {
        mapping(input, step)?;
    }
    Ok(())
}

fn route(n: Node<'_, '_>, language: Option<&str>) -> Checked<Route> {
    shape(
        n,
        &["id", "name", "sourceRef", "targetRef"],
        &["conditionExpression"],
    )?;
    let mut edge = Route {
        id: id(n)?,
        label: n.attribute("name").unwrap_or_default().into(),
        source: attr(n, "sourceRef")?.into(),
        target: attr(n, "targetRef")?.into(),
        condition: None,
    };
    if children(n).next().is_some() {
        let c = one(n, "conditionExpression")?;
        shape(c, &["language"], &["#text"])?;
        let formal = c.attribute((XSI, "type")).is_some_and(|s| {
            let (prefix, name) = s.split_once(':').map_or((None, s), |(p, k)| (Some(p), k));
            name == "tFormalExpression" && c.lookup_namespace_uri(prefix) == Some(BPMN)
        });
        if !formal
            || language != Some(LANGUAGE)
            || c.attribute("language").is_some_and(|s| s != LANGUAGE)
        {
            return Err(problem("route.language",&edge.id,"The gateway condition language is missing or unsupported.","Declare urn:registry:flow:condition:1 on definitions and use a BPMN tFormalExpression."));
        }
        let (field, code) = content(c)?.split_once('=').ok_or_else(|| reject(c))?;
        let field = field.trim();
        let code = code
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| local(s))
            .ok_or_else(|| reject(c))?;
        if !field
            .split_once('.')
            .is_some_and(|(s, f)| local(s) && field_name(f))
        {
            return Err(reject(c));
        }
        edge.condition = Some(Condition {
            field: field.into(),
            code: code.into(),
        });
    }
    Ok(edge)
}

pub(crate) fn process(text: &str, decl: &ProcessFile) -> Checked<Process> {
    let doc = parse(text)?;
    let root = doc.root_element();
    if !root.has_tag_name((BPMN, "definitions")) {
        return Err(reject(root));
    }
    shape(
        root,
        &[
            "id",
            "name",
            "targetNamespace",
            "expressionLanguage",
            "exporter",
            "exporterVersion",
        ],
        &["process", "message"],
    )?;
    attr(root, "targetNamespace")?;
    let lang = root.attribute("expressionLanguage");
    let body = one(root, "process")?;
    shape(
        body,
        &["id", "name", "isExecutable"],
        &[
            "startEvent",
            "serviceTask",
            "businessRuleTask",
            "userTask",
            "exclusiveGateway",
            "boundaryEvent",
            "endEvent",
            "sequenceFlow",
        ],
    )?;
    if attr(body, "isExecutable")? != "true" {
        return Err(reject(body));
    }
    let mut p = Process {
        id: id(body)?,
        definition: decl.clone(),
        start: String::new(),
        input: Index::new(),
        steps: Index::new(),
        timers: Index::new(),
        routes: Index::new(),
    };
    let mut message = None;
    let mut listed = Vec::new();
    for n in children(body) {
        let kind = match n.tag_name().name() {
            "sequenceFlow" => {
                let e = route(n, lang)?;
                p.routes.insert(e.id.clone(), e);
                continue;
            }
            "startEvent" => {
                shape(
                    n,
                    &["id", "name"],
                    &["messageEventDefinition", "extensionElements", "outgoing"],
                )?;
                if !p.start.is_empty() {
                    return Err(reject(n));
                }
                p.start = id(n)?;
                if children(n).any(|c| c.tag_name().name() == "messageEventDefinition") {
                    let m = one(n, "messageEventDefinition")?;
                    shape(m, &["id", "messageRef"], &[])?;
                    message = Some(attr(m, "messageRef")?);
                    Kind::Event
                } else {
                    Kind::Request
                }
            }
            "boundaryEvent" => {
                shape(
                    n,
                    &["id", "name", "attachedToRef", "cancelActivity"],
                    &["timerEventDefinition", "outgoing"],
                )?;
                let timer = one(n, "timerEventDefinition")?;
                shape(timer, &["id"], &["timeDuration"])?;
                let elapsed = one(timer, "timeDuration")?;
                shape(elapsed, &[], &["#text"])?;
                let limit = Timer {
                    id: id(n)?,
                    seconds: duration(elapsed)?,
                };
                if attr(n, "cancelActivity")? != "true"
                    || p.timers
                        .insert(attr(n, "attachedToRef")?.into(), limit)
                        .is_some()
                {
                    return Err(reject(n));
                }
                Kind::Timer
            }
            "exclusiveGateway" => {
                shape(
                    n,
                    &["id", "name", "gatewayDirection", "default"],
                    &["incoming", "outgoing"],
                )?;
                match attr(n, "gatewayDirection")? {
                    "Diverging" => Kind::Split,
                    "Converging" if !n.has_attribute("default") => Kind::Merge,
                    _ => return Err(reject(n)),
                }
            }
            name => {
                shape(
                    n,
                    &["id", "name"],
                    &["extensionElements", "incoming", "outgoing"],
                )?;
                match name {
                    "serviceTask" => Kind::Service,
                    "businessRuleTask" => Kind::Decide,
                    "userTask" => Kind::User,
                    "endEvent" => Kind::End,
                    _ => return Err(reject(n)),
                }
            }
        };
        let mut step = Step {
            id: id(n)?,
            label: n.attribute("name").unwrap_or_default().into(),
            kind,
            reference: String::new(),
            default: n.attribute("default").map(str::to_owned),
            inputs: Index::new(),
            settings: Index::new(),
            incoming: Vec::new(),
            outgoing: Vec::new(),
            initiator: None,
            eligible_inputs: Index::new(),
        };
        if !matches!(kind, Kind::Merge | Kind::Split | Kind::Timer)
            && (kind != Kind::End
                || children(n).any(|c| c.tag_name().name() == "extensionElements"))
        {
            extension(n, &mut step)?
        }
        for direction in ["incoming", "outgoing"] {
            let ids = children(n)
                .filter(|c| c.tag_name().name() == direction)
                .map(|child| {
                    shape(child, &[], &["#text"])?;
                    content(child)
                })
                .collect::<Checked<Vec<_>>>()?;
            if !ids.is_empty() {
                listed.push((step.id.clone(), direction, ids))
            }
        }
        p.steps.insert(step.id.clone(), step);
    }
    if p.start.is_empty() || p.steps.len() > 256 || p.routes.len() > 512 {
        return Err(reject(body));
    }
    let messages: Vec<_> = children(root)
        .filter(|n| n.tag_name().name() == "message")
        .collect();
    if messages.len() != usize::from(message.is_some()) {
        return Err(reject(root));
    }
    for n in messages {
        shape(n, &["id", "name"], &[])?;
        if Some(attr(n, "id")?) != message {
            return Err(reject(n));
        }
    }
    for edge in p.routes.values() {
        p.steps
            .get_mut(&edge.source)
            .ok_or_else(|| reject(body))?
            .outgoing
            .push(edge.id.clone());
        p.steps
            .get_mut(&edge.target)
            .ok_or_else(|| reject(body))?
            .incoming
            .push(edge.id.clone());
    }
    for (s, d, ids) in listed {
        let edges = if d == "incoming" {
            &p.steps[&s].incoming
        } else {
            &p.steps[&s].outgoing
        };
        if ids.len() != edges.len() || !edges.iter().all(|e| ids.contains(&e.as_str())) {
            return Err(reject(body));
        }
    }
    for di in children(root).filter(|n| n.has_tag_name((DI, "BPMNDiagram"))) {
        layout(di, &p)?
    }
    Ok(p)
}
