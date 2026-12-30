// SPDX-License-Identifier: Apache-2.0
use crate::{
    fields::{field_name, local, qualified},
    problem,
    recovery::called,
    words, Checked, Condition, Index, Kind, Mapping, Process, ProcessFile, Route, Step, Timer,
    Wait,
};
use registry_platform_yaml::{lookalike_local_id_pairs, DisplayText};
use roxmltree::{Document, Node, ParsingOptions};
use std::collections::BTreeSet;
use time::{format_description::well_known::Rfc3339, OffsetDateTime};

mod presentation;

const BPMN: &str = "http://www.omg.org/spec/BPMN/20100524/MODEL";
const EXT: &str = "urn:registry:flow:1";
const LANGUAGE: &str = "urn:registry:flow:condition:1";
const XSI: &str = "http://www.w3.org/2001/XMLSchema-instance";
const DI: &str = "http://www.omg.org/spec/BPMN/20100524/DI";
const DRAW: &str = "http://www.omg.org/spec/DD/20100524/DI";
const DC: &str = "http://www.omg.org/spec/DD/20100524/DC";
pub(crate) const DMN: &str = "https://www.omg.org/spec/DMN/20191111/MODEL/";

#[derive(Clone, Copy, PartialEq, Eq)]
enum Profile {
    Legacy,
    Entry,
    Procedure,
}

fn document(text: &str) -> Result<Document<'_>, roxmltree::Error> {
    Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16384,
            entity_resolver: None,
        },
    )
}

pub(crate) fn parse(text: &str) -> Checked<Document<'_>> {
    let bad = || {
        problem(
            "xml.invalid",
            "",
            "Flow cannot read this file, because it is no plain XML file or is too large.",
            "Use UTF-8 XML without DTDs or processing instructions, with at most 1 MiB, 16,384 nodes and depth 32.",
        )
    };
    if text.len() > 1_048_576 || text.contains("<!DOCTYPE") {
        return Err(bad());
    }
    let doc = document(text).map_err(|e| match e {
        roxmltree::Error::NodesLimitReached | roxmltree::Error::DtdDetected => {
            bad().position(e.pos())
        }
        _ => problem(
            "xml.invalid",
            "",
            "The XML is broken here.",
            "Correct the file at this place, or save it again with the tool that made it.",
        )
        .position(e.pos()),
    })?;
    let mut ids = BTreeSet::new();
    for n in doc.descendants() {
        if n.is_pi() || n.ancestors().nth(33).is_some() {
            return Err(bad().position(doc.text_pos_at(n.range().start)));
        }
        if let Some(id) = n.attribute("id") {
            if id.is_empty() || id.len() > 128 {
                return Err(refuse(
                    n,
                    "An ID needs 1 to 128 characters.",
                    "Give this element another ID.",
                ));
            }
            if !ids.insert(id) {
                return Err(refuse(
                    n,
                    "Another element of this file has the same ID.",
                    "Give this element an ID of its own.",
                ));
            }
        }
        if n.attribute("name")
            .is_some_and(|s| s.len() > 512 || DisplayText::new(s).is_err())
        {
            return Err(refuse(
                n,
                "The title is too long or has characters that cannot be shown.",
                "Write a title of one line with at most 512 bytes.",
            ));
        }
    }
    let names: Vec<_> = ids.iter().copied().filter(|s| local(s)).collect();
    if let Some((first, other)) = lookalike_local_id_pairs(names.iter().copied()).first() {
        return Err(problem(
            "xml.invalid",
            "",
            &format!(
                "The IDs {} differ only by _ and -.",
                words::listed([names[*first], names[*other]])
            ),
            "Rename one of them.",
        ));
    }
    Ok(doc)
}

pub(crate) fn reject(n: Node<'_, '_>) -> crate::Diagnostic {
    refuse(
        n,
        &format!("Flow cannot use \"{}\" as it is written here.", tag(n)),
        "Compare it with the examples of Flow and correct or remove it.",
    )
}

fn tag<'a>(n: Node<'a, '_>) -> &'a str {
    n.tag_name().name()
}

pub(crate) fn refuse(n: Node<'_, '_>, message: &str, fix: &str) -> crate::Diagnostic {
    let id = n
        .ancestors()
        .filter_map(|a| a.attribute("id"))
        .find(|s| local(s))
        .unwrap_or_default();
    problem("xml.unsupported", id, message, fix).position(n.document().text_pos_at(n.range().start))
}

/// How a person knows an element: by its title, or by its ID without one.
/// A path has no title to go by, so the steps at its two ends name it.
fn place(n: Node<'_, '_>, id: &str) -> String {
    let title = |id: &str| {
        let name = n
            .document()
            .descendants()
            .find(|n| n.attribute("id") == Some(id))
            .and_then(|n| n.attribute("name"))
            .filter(|name| !name.is_empty());
        format!("\"{}\"", name.unwrap_or(id))
    };
    match (n.attribute("sourceRef"), n.attribute("targetRef")) {
        (Some(from), Some(to)) => format!("the path from {} to {}", title(from), title(to)),
        _ => title(id),
    }
}

// Only re-open a verified document on an error path. Attaching a title and
// coordinates to authoring diagnostics must never change execution or package
// identity. Every finding about a step passes here once.
pub(crate) fn locate(mut d: crate::Diagnostic, text: &str) -> crate::Diagnostic {
    if d.object_id.is_empty() {
        return d;
    }
    let Ok(doc) = document(text) else { return d };
    let Some(node) = doc
        .descendants()
        .find(|n| n.attribute("id") == Some(&d.object_id))
    else {
        return d;
    };
    let place = place(node, &d.object_id);
    if !d.message.contains(&place) {
        d.finding.message = format!("At {place}: {}", d.message);
    }
    if d.source.as_ref().is_some_and(|s| s.line.is_some()) {
        return d;
    }
    let input = |node: Node<'_, '_>, field: &str| {
        node.descendants()
            .find(|n| n.tag_name().namespace() == Some(EXT) && n.attribute("name") == Some(field))
            .unwrap_or(node)
            .range()
            .start
    };
    if let Some(m) = &d.mapping {
        for reference in &m.related_sources {
            let Some((id, field)) = reference.split_once('.') else {
                continue;
            };
            let Some(producer) = doc.descendants().find(|n| n.attribute("id") == Some(id)) else {
                continue;
            };
            let pos = doc.text_pos_at(input(producer, field));
            d.finding.related.push(registry_platform_yaml::Related {
                file: d.file.clone(),
                line: Some(pos.row as usize),
                column: Some(pos.col as usize),
                path: format!("/{id}/{field}"),
                message: format!("{reference} must agree with the same source and version."),
            });
        }
    }
    let field = d
        .mapping
        .as_ref()
        .map(|m| m.input.as_str())
        .or_else(|| d.field.split_once('.').map(|(_, f)| f));
    let offset = field.map_or(node.range().start, |f| input(node, f));
    d.position(doc.text_pos_at(offset))
}

pub(crate) fn children<'a, 'b>(n: Node<'a, 'b>) -> impl Iterator<Item = Node<'a, 'b>> {
    n.children().filter(Node::is_element)
}

pub(crate) fn attr<'a, 'b>(n: Node<'a, 'b>, key: &str) -> Checked<&'a str> {
    n.attribute(key).filter(|v| !v.is_empty()).ok_or_else(|| {
        refuse(
            n,
            &format!("\"{}\" does not say its \"{key}\".", tag(n)),
            &format!("Add {key} with a value."),
        )
    })
}
pub(crate) fn id(n: Node<'_, '_>) -> Checked<String> {
    attr(n, "id").and_then(|v| {
        if local(v) {
            Ok(v.to_owned())
        } else {
            Err(refuse(
                n,
                &format!("Flow cannot use the ID of this \"{}\".", tag(n)),
                "Begin the ID with a lowercase letter. Use up to 64 lowercase letters, digits, _ and -.",
            ))
        }
    })
}
pub(crate) fn one<'a, 'b>(n: Node<'a, 'b>, name: &str) -> Checked<Node<'a, 'b>> {
    let mut iter = children(n).filter(|c| c.tag_name().name() == name);
    let node = iter.next().ok_or_else(|| {
        refuse(
            n,
            &format!("\"{}\" has no \"{name}\" inside it.", tag(n)),
            &format!("Add one {name}."),
        )
    })?;
    if iter.next().is_some() {
        return Err(refuse(
            n,
            &format!("\"{}\" has more than one \"{name}\".", tag(n)),
            &format!("Keep one {name}."),
        ));
    }
    Ok(node)
}

/// Validate both the placement and namespace of every child. Prefixes have no
/// significance, including a prefix that looks like a supported extension.
pub(crate) fn shape(n: Node<'_, '_>, attrs: &[&str], allowed: &[&str]) -> Checked<()> {
    check_shape(n, attrs, allowed, false)
}

impl Profile {
    fn shape(self, n: Node<'_, '_>, attrs: &[&str], allowed: &[&str]) -> Checked<()> {
        check_shape(n, attrs, allowed, self != Self::Legacy)
    }
}

fn check_shape(
    n: Node<'_, '_>,
    attrs: &[&str],
    allowed: &[&str],
    documentation: bool,
) -> Checked<()> {
    for a in n.attributes() {
        if a.namespace() == Some(XSI)
            && a.name() == "type"
            && matches!(
                n.tag_name().name(),
                "conditionExpression" | "timeDuration" | "timeDate"
            )
        {
            continue;
        }
        if a.namespace().is_some() || !attrs.contains(&a.name()) {
            return Err(refuse(
                n,
                &format!(
                    "Flow knows no attribute \"{}\" of \"{}\".",
                    a.name(),
                    tag(n)
                ),
                &remedy(attrs),
            ));
        }
    }
    for c in n.children() {
        if c.is_text() && !c.text().unwrap_or("").trim().is_empty() && !allowed.contains(&"#text") {
            return Err(refuse(
                n,
                &format!(
                    "There is a text inside \"{}\", and Flow does not read one there.",
                    tag(n)
                ),
                "Remove the text, or move it into the title or the documentation.",
            ));
        }
        if !c.is_element() {
            continue;
        }
        if documentation && c.has_tag_name((BPMN, "documentation")) {
            presentation::text(c, &["id", "textFormat"])?;
            continue;
        }
        let ns = if n.tag_name().name() == "extensionElements" {
            Some(EXT)
        } else {
            n.tag_name().namespace()
        };
        let layout = n.has_tag_name((BPMN, "definitions")) && c.has_tag_name((DI, "BPMNDiagram"));
        if !layout && !allowed.contains(&tag(c)) {
            return Err(refuse(
                c,
                &format!(
                    "Flow does not support \"{}\" inside \"{}\".",
                    tag(c),
                    tag(n)
                ),
                &remedy(allowed),
            ));
        }
        if !layout && c.tag_name().namespace() != ns {
            return Err(refuse(
                c,
                &format!("\"{}\" has the wrong XML namespace.", tag(c)),
                &format!(
                    "Give it the prefix of the namespace {}.",
                    ns.unwrap_or_default()
                ),
            ));
        }
    }
    Ok(())
}

fn remedy(known: &[&str]) -> String {
    let known: Vec<_> = known.iter().filter(|name| **name != "#text").collect();
    if known.is_empty() {
        "Remove it.".into()
    } else {
        format!("Remove it, or use one of: {}.", words::listed(known))
    }
}

pub(crate) fn content<'a, 'b>(n: Node<'a, 'b>) -> Checked<&'a str> {
    let missing = || {
        refuse(
            n,
            &format!("\"{}\" needs one text and nothing else.", tag(n)),
            "Write the text between its tags.",
        )
    };
    if children(n).next().is_some() || n.children().filter(Node::is_text).count() != 1 {
        return Err(missing());
    }
    n.text()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(missing)
}

fn formal_expression(c: Node<'_, '_>) -> bool {
    c.attribute((XSI, "type")).is_some_and(|s| {
        let (prefix, name) = s.split_once(':').map_or((None, s), |(p, k)| (Some(p), k));
        name == "tFormalExpression" && c.lookup_namespace_uri(prefix) == Some(BPMN)
    })
}

fn elapsed_seconds(s: &str) -> Option<u64> {
    let parts = s.strip_prefix('P')?;
    let (date, time) = parts
        .split_once('T')
        .map_or((parts, None), |(d, t)| (d, Some(t)));
    let mut total = 0u64;
    let mut add = |value: &str, factor: u64| -> Option<()> {
        if value.is_empty() || !value.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        total = total.checked_add(value.parse::<u64>().ok()?.checked_mul(factor)?)?;
        Some(())
    };
    if !date.is_empty() {
        add(date.strip_suffix('D')?, 86_400)?;
    }
    if let Some(mut time) = time {
        if time.is_empty() {
            return None;
        }
        for (suffix, unit) in [('H', 3600), ('M', 60), ('S', 1)] {
            if let Some((digits, rest)) = time.split_once(suffix) {
                add(digits, unit)?;
                time = rest;
            }
        }
        if !time.is_empty() {
            return None;
        }
    }
    (1..=31_536_000).contains(&total).then_some(total)
}

fn duration(n: Node<'_, '_>, timer: &str) -> Checked<u64> {
    elapsed_seconds(content(n)?).ok_or_else(|| {
        problem(
            "timer.duration",
            timer,
            "The timer needs a positive elapsed duration.",
            "Use whole seconds, minutes, hours or 24-hour days between one second and 365 days.",
        )
        .position(n.document().text_pos_at(n.range().start))
    })
}

fn timer_expression(value: Node<'_, '_>) -> Checked<()> {
    shape(value, &[], &["#text"])?;
    if value.attribute((XSI, "type")).is_some() && !formal_expression(value) {
        return Err(reject(value));
    }
    Ok(())
}

fn wait(n: Node<'_, '_>, step: &str, profile: Profile) -> Checked<Wait> {
    let timer = one(n, "timerEventDefinition")?;
    profile.shape(timer, &["id"], &["timeDuration", "timeDate"])?;
    let mut choices = children(timer).filter(|c| !c.has_tag_name((BPMN, "documentation")));
    let (Some(value), None) = (choices.next(), choices.next()) else {
        return Err(problem(
            "wait.definition",
            step,
            "A standalone timer needs one time value.",
            "Choose exactly one timeDuration or timeDate.",
        )
        .position(timer.document().text_pos_at(timer.range().start)));
    };
    timer_expression(value)?;
    if value.has_tag_name((BPMN, "timeDuration")) {
        return duration(value, step).map(Wait::Delay);
    }
    let date = content(value)?;
    // The time crate permits any single byte between the date and time.
    if matches!(date.as_bytes().get(10), Some(b'T' | b't'))
        && OffsetDateTime::parse(date, &Rfc3339).is_ok()
    {
        Ok(Wait::Instant(date.into()))
    } else if field_path(date) {
        Ok(Wait::Field(date.into()))
    } else {
        Err(problem(
            "wait.instant",
            step,
            "This wait does not say a time that Flow can use.",
            "Write a date and a time with an offset, for example 2031-05-01T09:00:00Z, or a value such as start.day.",
        )
        .position(value.document().text_pos_at(value.range().start)))
    }
}

fn gateway_kind(n: Node<'_, '_>, step: &Step) -> Checked<Kind> {
    let refused = |message: &str, fix: &str| {
        problem("gateway.direction", &step.id, message, fix)
            .position(n.document().text_pos_at(n.range().start))
    };
    let invalid = || {
        refused(
            "The attribute gatewayDirection does not fit the paths of this gateway.",
            "Remove gatewayDirection. The paths already say what the gateway does.",
        )
    };
    let (kind, direction) = match (step.incoming.len(), step.outgoing.len()) {
        (1, 2..) => (Kind::Split, "Diverging"),
        (2.., 1) if step.default.is_none() => (Kind::Merge, "Converging"),
        (2.., 1) => {
            return Err(refused(
                "This gateway only brings paths together, so it has no default path.",
                "Remove its default.",
            ))
        }
        (into, out) => {
            return Err(refused(
                &format!("This gateway has {into} paths in and {out} paths out."),
                "Lead one path in and several out, or several in and one out. Use two gateways for both.",
            ))
        }
    };
    match n.attribute("gatewayDirection") {
        None | Some("Unspecified") => Ok(kind),
        Some(explicit) if explicit == direction => Ok(kind),
        _ => Err(invalid()),
    }
}

fn layout(
    diagram: Node<'_, '_>,
    p: &Process,
    metadata: &presentation::Metadata<'_>,
) -> Checked<()> {
    // All diagram references must describe the very same graph. In particular,
    // a visible edge must never connect different tasks than the actual route.
    let plane = one(diagram, "BPMNPlane")?;
    let mut shapes = Index::new();
    let mut drawn = BTreeSet::new();
    for shape in children(plane).filter(|n| n.has_tag_name((DI, "BPMNShape"))) {
        let target = attr(shape, "bpmnElement")?;
        if !(p.steps.contains_key(target) || metadata.shapes.contains(target))
            || !drawn.insert(target)
        {
            return Err(reject(shape));
        }
        shapes.insert(attr(shape, "id")?.to_owned(), target);
    }
    for n in diagram.descendants().filter(Node::is_element) {
        let t = n.tag_name();
        let parent = n.parent_element().ok_or_else(|| reject(n))?;
        let container = parent.tag_name().name();
        let allowed: &[&str] = match (t.namespace(), t.name(), container) {
            (Some(DI), "BPMNDiagram", "definitions") => &["id", "name", "resolution"],
            (Some(DI), "BPMNPlane", "BPMNDiagram") if attr(n, "bpmnElement")? == p.id => {
                &["id", "bpmnElement"]
            }
            (Some(DI), "BPMNShape", "BPMNPlane") => {
                one(n, "Bounds")?;
                &[
                    "id",
                    "bpmnElement",
                    "isMarkerVisible",
                    "isExpanded",
                    "isHorizontal",
                ]
            }
            (Some(DI), "BPMNEdge", "BPMNPlane") => {
                let target = attr(n, "bpmnElement")?;
                let (from, to) = p
                    .routes
                    .get(target)
                    .map(|edge| (edge.source.as_str(), edge.target.as_str()))
                    .or_else(|| metadata.links.get(target).copied())
                    .ok_or_else(|| reject(n))?;
                if !drawn.insert(target)
                    || children(n)
                        .filter(|c| c.has_tag_name((DRAW, "waypoint")))
                        .count()
                        < 2
                {
                    return Err(reject(n));
                }
                for (key, endpoint) in [("sourceElement", from), ("targetElement", to)] {
                    if n.attribute(key)
                        .is_some_and(|id| shapes.get(id).copied() != Some(endpoint))
                    {
                        return Err(reject(n));
                    }
                }
                &["id", "bpmnElement", "sourceElement", "targetElement"]
            }
            (Some(DI), "BPMNLabel", "BPMNShape" | "BPMNEdge") => {
                one(parent, "BPMNLabel")?;
                if children(n).next().is_some() {
                    one(n, "Bounds")?;
                }
                &["id"]
            }
            (Some(DC), "Bounds", "BPMNShape" | "BPMNLabel") => {
                for field in ["x", "y", "width", "height"] {
                    attr(n, field)?;
                }
                &["x", "y", "width", "height"]
            }
            (Some(DRAW), "waypoint", "BPMNEdge") => {
                attr(n, "x")?;
                attr(n, "y")?;
                &["x", "y"]
            }
            _ => return Err(reject(n)),
        };
        if n.children()
            .any(|c| c.is_text() && !c.text().unwrap_or("").trim().is_empty())
        {
            return Err(reject(n));
        }
        for a in n.attributes() {
            let valid = match a.name() {
                "width" | "height" | "resolution" => a
                    .value()
                    .parse::<f64>()
                    .is_ok_and(|v| v > 0.0 && v <= 1_000_000.0),
                "x" | "y" => a
                    .value()
                    .parse::<f64>()
                    .is_ok_and(|v| v.abs() <= 1_000_000.0),
                "isExpanded" | "isHorizontal" | "isMarkerVisible" => {
                    matches!(a.value(), "true" | "false")
                }
                _ => true,
            };
            if a.namespace().is_some() || !allowed.contains(&a.name()) || !valid {
                return Err(reject(n));
            }
        }
    }
    Ok(())
}

fn field_path(path: &str) -> bool {
    path.split_once('.')
        .is_some_and(|(s, f)| local(s) && field_name(f))
}

pub(crate) fn mapping(n: Node<'_, '_>, step: &mut Step) -> Checked<()> {
    shape(n, &["name", "from", "value"], &[])?;
    let name = attr(n, "name")?;
    let map = match (n.attribute("from"), n.attribute("value")) {
        (Some(from), None) if field_path(from) => Mapping::From(from.into()),
        (None, Some(value)) if value.len() <= 4096 => Mapping::Value(value.into()),
        (Some(_), None) => return Err(refuse(
            n,
            "The attribute \"from\" names no value of a step.",
            "Write the ID of the step, a dot and the name of the value, for example start.name.",
        )),
        (None, Some(_)) => {
            return Err(refuse(
                n,
                "The fixed value is longer than 4096 bytes.",
                "Shorten it.",
            ))
        }
        _ => {
            return Err(refuse(
                n,
                "This value needs either \"from\" or \"value\".",
                "Use from for a value of a step, or value for a fixed value.",
            ))
        }
    };
    if !field_name(name) {
        return Err(refuse(
            n,
            "Flow cannot use the name of this value.",
            "Begin the name with a lowercase letter. Use up to 64 letters, digits, _ and -.",
        ));
    }
    if step.inputs.insert(name.into(), map).is_some() {
        return Err(refuse(
            n,
            &format!("The step gives \"{name}\" two values."),
            "Keep one of them.",
        ));
    }
    Ok(())
}

fn call_controls(n: Node<'_, '_>, step: &mut Step) -> Checked<()> {
    use crate::Control;
    let call_id = step.id.clone();
    let invalid = || {
        problem("call.control",&call_id,
        "A repeated call needs one matching BPMN loop marker and finite positive bounds.",
        "Select items with sequential mode or an explicit concurrency of at least two. For a repeat set loopMaximum, whileOutcome and delayDays and omit testBefore or use false.")
        .position(n.document().text_pos_at(n.range().start))
    };
    let integer = |s: &str| {
        s.parse::<u32>()
            .ok()
            .filter(|v| *v > 0 && s.bytes().all(|b| b.is_ascii_digit()))
            .ok_or_else(invalid)
    };
    let mut markers = children(n).filter(|c| {
        matches!(
            c.tag_name().name(),
            "standardLoopCharacteristics" | "multiInstanceLoopCharacteristics"
        )
    });
    let marker = markers.next();
    if markers.next().is_some() {
        return Err(invalid());
    }
    let mut clause = None;
    if children(n).any(|c| c.tag_name().name() == "extensionElements") {
        let ext = one(n, "extensionElements")?;
        shape(ext, &[], &["input", "items", "repeat"])?;
        for child in children(ext) {
            if child.tag_name().name() == "input" {
                mapping(child, step)?;
            } else if clause.replace(child).is_some() {
                return Err(invalid());
            }
        }
    }
    let (marker, rule) = match (marker, clause) {
        (None, None) => return Ok(()),
        (Some(m), Some(c)) => (m, c),
        _ => return Err(invalid()),
    };
    step.control = Some(match (marker.tag_name().name(), rule.tag_name().name()) {
        ("multiInstanceLoopCharacteristics", "items") => {
            shape(marker, &["id", "isSequential"], &[])?;
            shape(
                rule,
                &[
                    "from",
                    "item",
                    "output",
                    "concurrency",
                    "maximumItems",
                    "maximumBytes",
                ],
                &[],
            )?;
            let concurrency = rule.attribute("concurrency").map(integer).transpose()?;
            let concurrency = match (marker.attribute("isSequential"), concurrency) {
                (Some("true"), None | Some(1)) => 1,
                (None | Some("false"), Some(c @ 2..)) => c,
                _ => return Err(invalid()),
            };
            let source = attr(rule, "from")?;
            let item = attr(rule, "item")?;
            let output = attr(rule, "output")?;
            if !field_path(source)
                || !local(item)
                || !field_name(output)
                || item == "start"
                || output == "count"
            {
                return Err(invalid());
            }
            Control::Items {
                source: source.into(),
                item: item.into(),
                output: output.into(),
                concurrency,
                maximum_items: rule.attribute("maximumItems").map(integer).transpose()?,
                maximum_bytes: rule.attribute("maximumBytes").map(integer).transpose()?,
            }
        }
        ("standardLoopCharacteristics", "repeat") => {
            shape(marker, &["id", "testBefore", "loopMaximum"], &[])?;
            shape(rule, &["whileOutcome", "delayDays", "exhausted"], &[])?;
            let code = attr(rule, "whileOutcome")?;
            let exhausted = rule.attribute("exhausted").unwrap_or("limit_reached");
            if !matches!(marker.attribute("testBefore"), None | Some("false"))
                || !local(code)
                || !local(exhausted)
            {
                return Err(invalid());
            }
            Control::Repeat {
                while_outcome: code.into(),
                exhausted: exhausted.into(),
                delay_days: integer(attr(rule, "delayDays")?)?,
                maximum: integer(attr(marker, "loopMaximum")?)?,
            }
        }
        _ => return Err(invalid()),
    });
    Ok(())
}

fn extension(n: Node<'_, '_>, step: &mut Step, profile: Profile) -> Checked<()> {
    if !children(n).any(|c| tag(c) == "extensionElements") {
        let (message, element) = match step.kind {
            Kind::Event => ("Nothing says which event starts this flow.", "flow:event"),
            Kind::Request => (
                "Nothing says which request starts this flow.",
                "flow:request",
            ),
            Kind::Decide => ("Nothing says which table this step uses.", "flow:decision"),
            Kind::Local if tag(n) == "scriptTask" => {
                ("Nothing says which script this step runs.", "flow:script")
            }
            Kind::Local => (
                "Nothing says which values this step prepares.",
                "flow:prepare",
            ),
            _ => ("Nothing says what this step does.", "flow:call"),
        };
        return Err(refuse(
            n,
            message,
            &format!("Add {element} inside its extensionElements."),
        ));
    }
    let ext = one(n, "extensionElements")?;
    if profile == Profile::Entry
        && step.kind == Kind::Request
        && children(ext).any(|c| c.has_tag_name((EXT, "scheduled")))
    {
        shape(ext, &[], &["scheduled"])?;
        shape(one(ext, "scheduled")?, &[], &[])?;
        // A request reference must be qualified. This marker cannot be
        // spelled as a request, event or provider operation.
        step.reference = "scheduled".into();
        return Ok(());
    }
    if n.tag_name().name() == "scriptTask" {
        shape(ext, &[], &["script"])?;
        let script = one(ext, "script")?;
        shape(script, &["ref"], &["input"])?;
        let name = attr(script, "ref")?;
        if !local(name) {
            return Err(reject(script));
        }
        for input in children(script) {
            if !input.has_attribute("from") {
                return Err(reject(input));
            }
            mapping(input, step)?;
        }
        step.local = Some(crate::local::Local::Script(name.into()));
        return Ok(());
    }
    if step.kind == Kind::Local {
        return crate::local::parse(ext, step, profile != Profile::Legacy);
    }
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
        _ => {
            shape(
                op,
                &[&["ref"][..], crate::model::CALL_SETTINGS].concat(),
                &["input", "source"],
            )?;
        }
    }
    let name = attr(op, "ref")?;
    if !(if step.kind == Kind::Decide {
        local(name)
    } else {
        qualified(name)
    }) {
        return Err(refuse(
            op,
            "The attribute \"ref\" names nothing that Flow can find.",
            if step.kind == Kind::Decide {
                "Write the ID of a decision table of this project."
            } else {
                "Write the connection, a dot and the name, for example register.read."
            },
        ));
    }
    step.reference = name.into();
    for a in op.attributes().filter(|a| a.name() != "ref") {
        if !crate::fields::selection(a.value()) {
            return Err(refuse(
                op,
                &format!("Flow cannot use the value of \"{}\".", a.name()),
                "Use 1 to 64 letters, digits, _, - and dots.",
            ));
        }
        step.settings.insert(a.name().into(), a.value().into());
    }
    for input in children(op) {
        if input.tag_name().name() == "source" {
            if profile == Profile::Legacy {
                shape(input, &["role", "step"], &[])?;
            } else {
                shape(input, &["role", "step", "source"], &[])?;
            }
            let role = attr(input, "role")?;
            let producer = attr(input, "step")?;
            if !local(role)
                || !local(producer)
                || step.sources.insert(role.into(), producer.into()).is_some()
            {
                return Err(reject(input));
            }
            if let Some(source) = input.attribute("source") {
                if !local(source) {
                    return Err(reject(input));
                }
                step.source_names.insert(role.into(), source.into());
            }
        } else {
            mapping(input, step)?;
        }
    }
    Ok(())
}

fn route(n: Node<'_, '_>, language: Option<&str>, profile: Profile) -> Checked<Route> {
    profile.shape(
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
    if children(n).any(|c| c.has_tag_name((BPMN, "conditionExpression"))) {
        let c = one(n, "conditionExpression")?;
        shape(c, &["language"], &["#text"])?;
        if !formal_expression(c)
            || language != Some(LANGUAGE)
            || c.attribute("language").is_some_and(|s| s != LANGUAGE)
        {
            return Err(problem("route.language",&edge.id,"The gateway condition language is missing or unsupported.","Declare urn:registry:flow:condition:1 on definitions and use a BPMN tFormalExpression.").position(c.document().text_pos_at(c.range().start)));
        }
        let (field, code) = content(c)?.split_once('=').ok_or_else(|| reject(c))?;
        let field = field.trim();
        let code = code
            .trim()
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .filter(|s| local(s))
            .ok_or_else(|| reject(c))?;
        if !field_path(field) {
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
    read_process(text, decl, Profile::Legacy)
}

pub(crate) fn process_v2(text: &str, decl: &ProcessFile, callable: bool) -> Checked<Process> {
    let profile = if callable {
        Profile::Procedure
    } else {
        Profile::Entry
    };
    read_process(text, decl, profile)
}

fn read_process(text: &str, decl: &ProcessFile, profile: Profile) -> Checked<Process> {
    let doc = parse(text)?;
    let root = doc.root_element();
    if !root.has_tag_name((BPMN, "definitions")) {
        return Err(reject(root));
    }
    profile.shape(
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
    let mut elements = vec![
        "startEvent",
        "serviceTask",
        "task",
        "businessRuleTask",
        "userTask",
        "exclusiveGateway",
        "boundaryEvent",
        "endEvent",
        "sequenceFlow",
    ];
    let later = [
        "scriptTask",
        "callActivity",
        "parallelGateway",
        "intermediateCatchEvent",
        "laneSet",
        "textAnnotation",
        "association",
    ];
    if profile != Profile::Legacy {
        elements.extend(later);
    } else if let Some(n) = children(body).find(|n| later.contains(&tag(*n))) {
        return Err(refuse(
            n,
            &format!("A project of format v1alpha1 has no \"{}\".", tag(n)),
            "Remove it, or use the project format v1alpha2.",
        ));
    }
    profile.shape(body, &["id", "name", "isExecutable"], &elements)?;
    if attr(body, "isExecutable")? != "true" {
        return Err(refuse(
            body,
            "This process is not marked as one that runs.",
            "Write isExecutable=\"true\".",
        ));
    }
    let mut p = Process {
        work: None,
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
    let mut gateways = Vec::new();
    for n in children(body) {
        let kind = match n.tag_name().name() {
            "documentation" | "laneSet" | "textAnnotation" | "association" => continue,
            "sequenceFlow" => {
                let e = route(n, lang, profile)?;
                p.routes.insert(e.id.clone(), e);
                continue;
            }
            "startEvent" => {
                if !p.start.is_empty() {
                    return Err(refuse(
                        n,
                        "This flow already has a start, and it can have only one.",
                        "Remove one of the starts, or make a process of its own for it.",
                    ));
                }
                p.start = id(n)?;
                if profile == Profile::Procedure {
                    profile.shape(n, &["id", "name"], &["outgoing"])?;
                    Kind::Callable
                } else {
                    profile.shape(
                        n,
                        &["id", "name"],
                        &["messageEventDefinition", "extensionElements", "outgoing"],
                    )?;
                    if children(n).any(|c| c.tag_name().name() == "messageEventDefinition") {
                        let m = one(n, "messageEventDefinition")?;
                        profile.shape(m, &["id", "messageRef"], &[])?;
                        message = Some(attr(m, "messageRef")?);
                        Kind::Event
                    } else {
                        Kind::Request
                    }
                }
            }
            "scriptTask" => {
                profile.shape(
                    n,
                    &["id", "name", "scriptFormat"],
                    &["extensionElements", "incoming", "outgoing"],
                )?;
                if attr(n, "scriptFormat")? != "rhai" {
                    return Err(refuse(
                        n,
                        "Flow does not run scripts in this language.",
                        "Write the script in Rhai and use scriptFormat=\"rhai\".",
                    ));
                }
                Kind::Local
            }
            "callActivity" => {
                profile.shape(
                    n,
                    &["id", "name", "calledElement"],
                    &[
                        "extensionElements",
                        "incoming",
                        "outgoing",
                        "standardLoopCharacteristics",
                        "multiInstanceLoopCharacteristics",
                    ],
                )?;
                Kind::Call
            }
            "intermediateCatchEvent" => {
                profile.shape(
                    n,
                    &["id", "name"],
                    &["timerEventDefinition", "incoming", "outgoing"],
                )?;
                Kind::Wait
            }
            "boundaryEvent" => {
                profile.shape(
                    n,
                    &["id", "name", "attachedToRef", "cancelActivity"],
                    &["timerEventDefinition", "outgoing"],
                )?;
                let timer = one(n, "timerEventDefinition")?;
                profile.shape(timer, &["id"], &["timeDuration"])?;
                let elapsed = one(timer, "timeDuration")?;
                timer_expression(elapsed)?;
                let limit = Timer {
                    id: id(n)?,
                    seconds: duration(elapsed, &id(n)?)?,
                };
                if n.attribute("cancelActivity").is_some_and(|v| v != "true") {
                    return Err(refuse(
                        n,
                        "This deadline would let its step go on, and Flow cannot do that.",
                        "Make it an interrupting timer: remove cancelActivity or set it to true.",
                    ));
                }
                if p.timers
                    .insert(attr(n, "attachedToRef")?.into(), limit)
                    .is_some()
                {
                    return Err(refuse(
                        n,
                        "Its step already has a deadline.",
                        "Keep one deadline for each step.",
                    ));
                }
                Kind::Timer
            }
            "parallelGateway" => {
                profile.shape(
                    n,
                    &["id", "name", "gatewayDirection"],
                    &["incoming", "outgoing"],
                )?;
                gateways.push(n);
                Kind::Split
            }
            "exclusiveGateway" => {
                profile.shape(
                    n,
                    &["id", "name", "gatewayDirection", "default"],
                    &["incoming", "outgoing"],
                )?;
                if profile != Profile::Legacy {
                    // Resolve after linking all sequence flows. A modeler may
                    // omit both direction and the redundant incoming/outgoing.
                    gateways.push(n);
                    Kind::Split
                } else {
                    match attr(n, "gatewayDirection")? {
                        "Diverging" => Kind::Split,
                        "Converging" if !n.has_attribute("default") => Kind::Merge,
                        _ => {
                            return Err(refuse(
                                n,
                                "Nothing says whether this gateway splits or joins paths.",
                                "Use gatewayDirection=\"Diverging\" to split, or \"Converging\" without a default to join.",
                            ))
                        }
                    }
                }
            }
            name => {
                profile.shape(
                    n,
                    &["id", "name"],
                    &["extensionElements", "incoming", "outgoing"],
                )?;
                match name {
                    "task" => Kind::Local,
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
            evidence_sources: Vec::new(),
            sources: Index::new(),
            source_names: Index::new(),
            wait: None,
            control: None,
            item_identity: None,
            roles: Index::new(),
            local: None,
            local_outputs: Index::new(),
            decision_inputs: Index::new(),
            exit_codes: Index::new(),
        };
        if kind == Kind::Wait {
            step.wait = Some(wait(n, &step.id, profile)?);
        }
        if kind == Kind::Call {
            call_controls(n, &mut step)?;
            step.reference = n
                .attribute("calledElement")
                .filter(|v| local(v))
                .ok_or_else(|| {
                    problem(
                        "call.target",
                        &step.id,
                        "The call must name one local procedure.",
                        "Set calledElement to the exact procedure identifier in this project.",
                    )
                    .position(n.document().text_pos_at(n.range().start))
                })?
                .into();
        }
        if !matches!(
            kind,
            Kind::Merge | Kind::Split | Kind::Timer | Kind::Callable | Kind::Wait | Kind::Call
        ) && (!matches!(kind, Kind::End)
            || children(n).any(|c| c.tag_name().name() == "extensionElements"))
        {
            extension(n, &mut step, profile)?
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
    if p.start.is_empty() {
        return Err(refuse(
            body,
            "This flow has no start.",
            "Add a start event and a path from it to the first step.",
        ));
    }
    if p.steps.len() > 256 || p.routes.len() > 512 {
        return Err(refuse(
            body,
            "This flow has more than 256 steps or 512 paths.",
            "Move a part of it into a process of its own.",
        ));
    }
    let messages: Vec<_> = children(root)
        .filter(|n| n.tag_name().name() == "message")
        .collect();
    if messages.len() != usize::from(message.is_some()) {
        return Err(refuse(
            root,
            "The file needs one message for a start by an event, and none for another start.",
            "Add or remove the message element.",
        ));
    }
    for n in messages {
        profile.shape(n, &["id", "name"], &[])?;
        if Some(attr(n, "id")?) != message {
            return Err(refuse(
                n,
                "The start event names another message.",
                "Use the ID of this message as messageRef of the start event.",
            ));
        }
    }
    for edge in p.routes.values() {
        let loose = |end: &str, fix: &str| {
            let n = children(body)
                .find(|n| n.attribute("id") == Some(edge.id.as_str()))
                .unwrap_or(body);
            refuse(
                n,
                &format!("There is no step \"{end}\" for this path."),
                fix,
            )
        };
        p.steps
            .get_mut(&edge.source)
            .ok_or_else(|| {
                loose(
                    &edge.source,
                    "Let the path begin at a step of this process, or remove it.",
                )
            })?
            .outgoing
            .push(edge.id.clone());
        p.steps
            .get_mut(&edge.target)
            .ok_or_else(|| {
                loose(
                    &edge.target,
                    "Lead the path to a step of this process, or remove it.",
                )
            })?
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
            let title = called(&p.steps[&s]);
            return Err(refuse(
                body,
                &format!(
                    "The {d} list of \"{title}\" does not name exactly the paths that are drawn."
                ),
                &format!("Correct the {d} elements of that step, or remove all of them."),
            ));
        }
    }
    for gateway in gateways {
        let step = p
            .steps
            .get_mut(attr(gateway, "id")?)
            .ok_or_else(|| reject(gateway))?;
        step.kind = match (gateway.tag_name().name(), gateway_kind(gateway, step)?) {
            ("parallelGateway", Kind::Split) => Kind::Fork,
            ("parallelGateway", Kind::Merge) => Kind::Join,
            (_, k) => k,
        };
    }
    let metadata = presentation::Metadata::read(body, &p, profile)?;
    for di in children(root).filter(|n| n.has_tag_name((DI, "BPMNDiagram"))) {
        layout(di, &p, &metadata).map_err(|mut d| {
            d.finding.message = "The drawing in this file does not match the flow.".into();
            d.finding.suggested_action =
                "Open the file in a BPMN editor and save it again, or remove BPMNDiagram.".into();
            d
        })?
    }
    Ok(p)
}

#[cfg(test)]
mod authoring;
