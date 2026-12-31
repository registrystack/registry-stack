// SPDX-License-Identifier: Apache-2.0
//! Declaration navigation in one admitted Flow project. An export names an
//! operation family. Only Flow's point analysis chooses a variant or verifies
//! a source for an input. Never run an example or process to fill that gap.
use super::{providers::document, *};
use crate::yaml::{SourceMap, YamlValue};
use registry_platform_yaml::{first_xml_element_deeper_than, LocalId};
use roxmltree::{Document, ParsingOptions};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tower_lsp_server::ls_types::{Position, Range};

#[cfg(test)]
#[path = "flow/tests.rs"]
mod tests;

const BPMN: &str = "http://www.omg.org/spec/BPMN/20100524/MODEL";
const EXT: &str = "urn:registry:flow:1";
const DMN: &str = "https://www.omg.org/spec/DMN/20191111/MODEL/";
/// Declarations held for one question. Flow accepts 512 operations from one
/// provider and 64 providers in one target, so a project that Flow can run stays
/// below this. The number of files, processes, connections and decisions needs
/// no other limit here, because the selection bounds its files and their bytes.
const MAX_LINKS: usize = 64 * 512;
const UNAVAILABLE: &str = "Flow requires an admitted declaration and a matching contract.";
const ELIGIBILITY: &str = "Use Flow inspection on this revision to check eligible inputs.";

struct Declaration {
    definition: Location,
    references: Vec<Location>,
    version: String,
    digest: Option<String>,
}

impl Declaration {
    fn add_reference(&mut self, path: &str, range: Range) {
        self.references.push(Location {
            file: path.into(),
            range,
            provider: "native".into(),
            relationship: "reference".into(),
            target: self.definition.target.clone(),
        });
    }

    fn selected(&self, request: &Request) -> bool {
        if let Some(target) = &request.target {
            return self.definition.target == *target;
        }
        let Some(cursor) = &request.position else {
            return false;
        };
        let at = Position::new(cursor.line, cursor.character);
        std::iter::once(&self.definition)
            .chain(&self.references)
            .any(|location| {
                location.file == cursor.file
                    && location.range.start <= at
                    && at < location.range.end
            })
    }
}

fn definition(
    project: &str,
    path: &str,
    range: Range,
    kind: &str,
    key: &str,
    owner: Option<&str>,
) -> Location {
    Location {
        file: path.into(),
        range,
        provider: "native".into(),
        relationship: "definition".into(),
        target: Identity {
            project: project.into(),
            product: "flow".into(),
            service: None,
            instance: None,
            module: None,
            container: owner.map(str::to_owned),
            kind: kind.into(),
            key: key.into(),
        },
    }
}

fn unavailable(response: &mut Response, reason: &str) {
    response.coverage.status = Status::Unavailable;
    response.coverage.reasons.push(reason.into());
}

fn named(path: &str, prefix: &str, extension: &str) -> bool {
    path.strip_prefix(prefix)
        .and_then(|p| p.strip_suffix(extension))
        .is_some_and(|id| LocalId::new(id).is_ok())
}

fn xml(text: &str) -> Option<Document<'_>> {
    if text.len() > 1_048_576
        || text.contains("<!DOCTYPE")
        || first_xml_element_deeper_than(text, 32).is_some()
    {
        return None;
    }
    let document = Document::parse_with_options(
        text,
        ParsingOptions {
            allow_dtd: false,
            nodes_limit: 16384,
            entity_resolver: None,
        },
    )
    .ok()?;
    let mut ids = BTreeSet::new();
    for node in document.descendants() {
        if node.is_pi()
            || node.ancestors().nth(33).is_some()
            || node.attribute("id").is_some_and(|id| !ids.insert(id))
        {
            return None;
        }
    }
    Some(document)
}

/// Match the declared owner, profile and spelling of the operation key. The
/// body of a variant is outside this syntax query.
fn provider(
    project: &str,
    alias: &str,
    owner: &str,
    file: &File,
    profile: &str,
    connection: Range,
    links: &mut BTreeMap<String, Declaration>,
) -> Option<()> {
    let raw = file.text().ok()?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    serde_json::from_str::<serde_json::Value>(text).ok()?;
    let contract = document(&raw, "FlowProvider")?;
    let provider = contract.get_scalar("provider")?;
    let version = &contract.get_scalar("version")?.value;
    if contract.get_scalar("apiVersion")?.value
        != format!("id.registrystack.org/formats/flow/provider/{profile}")
        || provider.value != owner
        || version.is_empty()
        || version.len() > 64
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return None;
    }
    let operations = contract
        .get("operations")
        .and_then(YamlValue::as_mapping)
        .unwrap_or_default();
    // Flow refuses a contract with more operations than this.
    if operations.len() > 512 {
        return None;
    }
    let entry = |location| Declaration {
        definition: location,
        references: Vec::new(),
        version: version.clone(),
        digest: file.sha256.as_ref().map(|s| format!("sha256:{s}")),
    };
    let mut export = entry(definition(
        project,
        &file.path,
        provider.range,
        "provider",
        owner,
        None,
    ));
    export.add_reference(project, connection);
    links.insert(format!("provider/{alias}"), export);
    for op in operations {
        if LocalId::new(&op.key.value).is_err()
            || op.value.as_sequence().is_none_or(|variants| {
                variants.is_empty()
                    || variants.len() > 128
                    || variants
                        .iter()
                        .any(|v| v.get_scalar("activity").is_none_or(|s| s.value.is_empty()))
            })
        {
            continue;
        }
        let target = definition(
            project,
            &file.path,
            op.key.range,
            "operation",
            &op.key.value,
            Some(owner),
        );
        links.insert(format!("{alias}.{}", op.key.value), entry(target));
    }
    Some(())
}

fn decision(project: &str, file: &File, profile: &str) -> Option<Declaration> {
    let text = file.text().ok()?;
    let doc = xml(&text)?;
    let root = doc.root_element();
    if !root.has_tag_name((DMN, "definitions")) {
        return None;
    }
    let mut decisions = root
        .children()
        .filter(|n| n.has_tag_name((DMN, "decision")));
    let id = decisions.next()?.attribute_node("id")?;
    if decisions.next().is_some() || LocalId::new(id.value()).is_err() {
        return None;
    }
    let span = id.range_value();
    Some(Declaration {
        definition: definition(
            project,
            &file.path,
            SourceMap::new(&text).range(span.start, span.end),
            "decision",
            id.value(),
            None,
        ),
        references: vec![],
        version: profile.into(),
        digest: None,
    })
}

// Match only the namespace-qualified reference at a supported extension
// site. No sequence order, route, input compatibility or authority is inferred.
fn uses(
    file: &File,
    process: &str,
    profile: &str,
    links: &mut BTreeMap<String, Declaration>,
    diagnostics: &mut Vec<Diagnostic>,
    hover: Option<&Cursor>,
    point: &mut Option<serde_json::Value>,
) -> Option<()> {
    let text = file.text().ok()?;
    let doc = xml(&text)?;
    let root = doc.root_element();
    if !root.has_tag_name((BPMN, "definitions")) {
        return None;
    }
    let mut processes = root
        .children()
        .filter(|n| n.has_tag_name((BPMN, "process")));
    let body = processes.next()?;
    if processes.next().is_some() || body.attribute("id") != Some(process) {
        return None;
    }
    let map = SourceMap::new(&text);
    let hover = hover.filter(|c| c.file == file.path);
    for task in body.children() {
        if profile == "v1alpha2" && task.has_tag_name((BPMN, "exclusiveGateway")) {
            if let Some(cursor) = hover.filter(|_| point.is_none()) {
                *point = round_at(task, process, cursor, &map);
            }
            continue;
        }
        let (element, kind) =
            if task.has_tag_name((BPMN, "serviceTask")) || task.has_tag_name((BPMN, "userTask")) {
                ("call", "operation")
            } else if task.has_tag_name((BPMN, "businessRuleTask")) {
                ("decision", "decision")
            } else {
                continue;
            };
        let mut refs = task
            .children()
            .filter(|n| n.has_tag_name((BPMN, "extensionElements")))
            .flat_map(|n| n.children())
            .filter(|n| n.has_tag_name((EXT, element)));
        let Some(extension) = refs.next() else {
            continue;
        };
        let Some(reference) = extension.attribute_node("ref") else {
            continue;
        };
        if refs.next().is_some() {
            continue;
        }
        let span = reference.range_value();
        let range = map.range(span.start, span.end);
        if let Some(target) = links
            .get_mut(reference.value())
            .filter(|l| l.definition.target.kind == kind)
        {
            target.add_reference(&file.path, range);
            if let Some(cursor) = hover.filter(|_| point.is_none()) {
                *point = input_at(extension, process, cursor, &map);
            }
        } else {
            diagnostics.push(diagnostic(&file.path, range));
        }
    }
    Some(())
}

// Show the declared limit and exit. Flow checks the paths into and out of the merge.
fn round_at(
    gateway: roxmltree::Node<'_, '_>,
    process: &str,
    cursor: &Cursor,
    map: &SourceMap<'_>,
) -> Option<serde_json::Value> {
    let id = gateway.attribute_node("id")?;
    let maximum = gateway.attribute_node((EXT, "maximumRounds"))?;
    let exit = gateway.attribute_node((EXT, "exhausted"))?;
    for name in [process, id.value(), exit.value()] {
        LocalId::new(name).ok()?;
    }
    let rounds = maximum.value().parse::<u32>().ok()?;
    if !maximum.value().bytes().all(|b| b.is_ascii_digit()) || !(2..=10_000).contains(&rounds) {
        return None;
    }
    let at = Position::new(cursor.line, cursor.character);
    for attr in [&id, &maximum, &exit] {
        let span = attr.range_value();
        let range = map.range(span.start, span.end);
        if range.start <= at && at < range.end {
            return Some(
                json!({"kind":"flow-round","process":process,"step":id.value(),
                "maximumRounds":rounds,"exhausted":exit.value(),"file":cursor.file,"range":range}),
            );
        }
    }
    None
}

// Give a host the precise point at which to ask Flow. Never infer a
// suitable source from a name or from a preceding task in the XML.
fn input_at(
    extension: roxmltree::Node<'_, '_>,
    process: &str,
    cursor: &Cursor,
    map: &SourceMap<'_>,
) -> Option<serde_json::Value> {
    let step = extension
        .parent_element()?
        .parent_element()?
        .attribute("id")?;
    LocalId::new(step).ok()?;
    LocalId::new(process).ok()?;
    let at = Position::new(cursor.line, cursor.character);
    let inputs = extension
        .children()
        .filter(|n| n.has_tag_name((EXT, "input")));
    for item in inputs {
        let Some(from) = item.attribute_node("from") else {
            continue;
        };
        let span = from.range_value();
        let range = map.range(span.start, span.end);
        if !(range.start <= at && at < range.end) {
            continue;
        }
        let field = item.attribute("name")?;
        if field.len() > 64
            || !field.starts_with(|ch: char| ch.is_ascii_lowercase())
            || !field
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return None;
        }
        if extension
            .children()
            .filter(|n| n.has_tag_name((EXT, "input")) && n.attribute("name") == Some(field))
            .count()
            != 1
        {
            return None;
        }
        return Some(
            json!({"kind":"flow-input","process":process,"step":step,"input":field,
            "file":cursor.file,"range":range}),
        );
    }
    None
}

fn diagnostic(file: &str, range: Range) -> Diagnostic {
    Diagnostic {
        file: file.into(),
        range,
        provider: "native".into(),
        code: None,
        recovery: "Check the Flow connection, source files and contract version.".into(),
    }
}

pub(super) fn query(
    request: &Request,
    snapshot: &Snapshot,
    response: &mut Response,
) -> Result<(), Failure> {
    if matches!(
        response.coverage.status,
        Status::Stale | Status::Ambiguous | Status::Unavailable
    ) {
        return Ok(());
    }
    if !matches!(
        request.operation,
        Operation::Definition
            | Operation::References
            | Operation::Hover
            | Operation::Symbols
            | Operation::Diagnostics
    ) {
        unavailable(
            response,
            if request.operation == Operation::Completion {
                ELIGIBILITY
            } else {
                UNAVAILABLE
            },
        );
        return Ok(());
    }
    let project = snapshot.selection.as_str();
    let Some(prefix) = project
        .strip_suffix("flow.yaml")
        .filter(|p| p.is_empty() || p.ends_with('/'))
    else {
        return Err(Failure::Invalid);
    };
    let files: BTreeMap<_, _> = snapshot
        .files
        .iter()
        .filter(|f| f.role == Role::Source)
        .filter_map(|f| Some((f.path.strip_prefix(prefix)?, f)))
        .collect();
    let Some(manifest) = files
        .get("flow.yaml")
        .and_then(|file| file.text().ok())
        .and_then(|s| document(&s, "FlowProject"))
    else {
        unavailable(response, UNAVAILABLE);
        return Ok(());
    };
    let Some(profile) = manifest
        .get_scalar("apiVersion")
        .and_then(|s| {
            s.value
                .strip_prefix("id.registrystack.org/formats/flow/project/")
        })
        .filter(|p| matches!(*p, "v1alpha1" | "v1alpha2"))
    else {
        unavailable(response, UNAVAILABLE);
        return Ok(());
    };
    let mut links = BTreeMap::new();
    let mut diagnostics = Vec::new();
    let connections = manifest
        .get("connections")
        .and_then(YamlValue::as_mapping)
        .unwrap_or_default();
    let mut owners = BTreeSet::new();
    for connection in connections {
        let Some(id) = connection.value.as_scalar() else {
            continue;
        };
        let owner = id.value.as_str();
        if !owners.insert(owner) {
            response.coverage.status = Status::Ambiguous;
            response
                .coverage
                .reasons
                .push("A Flow provider has multiple connections.".into());
            return Ok(());
        }
        let alias = connection.key.value.as_str();
        let qualified = owner
            .split_once('.')
            .is_some_and(|(a, b)| LocalId::new(a).is_ok() && LocalId::new(b).is_ok());
        if !qualified
            || alias == "local"
            || LocalId::new(alias).is_err()
            || files
                .get(format!("contracts/providers/{owner}.json").as_str())
                .and_then(|f| provider(project, alias, owner, f, profile, id.range, &mut links))
                .is_none()
        {
            diagnostics.push(diagnostic(project, id.range));
        }
        if links.len() > MAX_LINKS {
            return Err(Failure::Limit);
        }
    }
    let decisions = manifest
        .get("decisions")
        .and_then(YamlValue::as_sequence)
        .unwrap_or_default();
    let mut seen = BTreeSet::new();
    for path in decisions.iter().filter_map(YamlValue::as_scalar) {
        let file = path.value.as_str();
        if !seen.insert(file) {
            return Err(Failure::Invalid);
        }
        let Some(row) = files
            .get(file)
            .filter(|_| named(file, "decisions/", ".dmn"))
            .and_then(|file| decision(project, file, profile))
        else {
            diagnostics.push(diagnostic(project, path.range));
            continue;
        };
        let key = row.definition.target.key.clone();
        if links.insert(key, row).is_some() {
            response.coverage.status = Status::Ambiguous;
            response
                .coverage
                .reasons
                .push("Flow declarations share an identifier.".into());
            return Ok(());
        }
    }
    let processes = manifest
        .get("processes")
        .and_then(YamlValue::as_mapping)
        .unwrap_or_default();
    let mut point = None;
    let hover = request
        .position
        .as_ref()
        .filter(|_| request.operation == Operation::Hover);
    for item in processes {
        let Some(path) = item.value.get_scalar("file") else {
            continue;
        };
        if !seen.insert(path.value.as_str()) {
            return Err(Failure::Invalid);
        }
        if files
            .get(path.value.as_str())
            .filter(|_| named(&path.value, "processes/", ".bpmn"))
            .and_then(|file| {
                uses(
                    file,
                    &item.key.value,
                    profile,
                    &mut links,
                    &mut diagnostics,
                    hover,
                    &mut point,
                )
            })
            .is_none()
        {
            diagnostics.push(diagnostic(project, path.range));
        }
    }
    response
        .coverage
        .relationships
        .extend(["flow-provider", "flow-operation", "flow-decision"].map(String::from));
    response.coverage.status = Status::Partial;
    response.coverage.reasons.push(
        "Flow declaration links only. Check mappings and operation settings with Flow.".into(),
    );
    if let Some(point) = point {
        if point["kind"] == "flow-input" {
            response.coverage.relationships.push("flow-input".into());
            response.coverage.reasons.push(ELIGIBILITY.into());
        } else {
            response.coverage.relationships.push("flow-round".into());
        }
        response.facts.push(point);
        return Ok(());
    }
    if request.operation == Operation::Diagnostics {
        response.diagnostics = diagnostics;
        return Ok(());
    }
    if request.operation == Operation::Symbols {
        response
            .locations
            .extend(links.into_values().map(|x| x.definition));
        return Ok(());
    }
    let Some(row) = links.into_values().find(|d| d.selected(request)) else {
        unavailable(response, UNAVAILABLE);
        return Ok(());
    };
    let target = &row.definition.target;
    let owner = target
        .container
        .as_deref()
        .or_else(|| (target.kind == "provider").then_some(target.key.as_str()));
    response.facts.push(
        json!({"kind":"flow-declaration","provider":owner,"version":row.version,
        "source":row.definition.file,"digest":row.digest}),
    );
    response.target = Some(target.clone());
    if request.operation == Operation::References {
        response.locations = row.references;
    } else {
        response.locations.push(row.definition);
    }
    Ok(())
}
