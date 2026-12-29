// SPDX-License-Identifier: Apache-2.0
//! BReg Action Plan links over admitted source bytes. Bind from the selected
//! project first. A matching filename or literal never creates authority.

use super::*;
use crate::yaml::{SourceMap, YamlPointerResolver};
use registry_breg::rhai_planner::authoring::{
    bindings_with_assets, Analysis, Binding, BindingError, Kind, Literal,
};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use tower_lsp_server::ls_types::{Position, Range};

const PROVIDER: &str = "breg-rhai";
const MAX_REFERENCE_SCRIPTS: usize = 32;

struct Caller {
    binding: Binding,
    targets: Vec<(Kind, Location)>,
    plan_file: String,
    plan_location: Range,
    entrypoint_location: Range,
}

impl Caller {
    fn target(&self, literal: &Literal) -> Option<&Location> {
        self.targets
            .iter()
            .find(|(kind, location)| *kind == literal.kind && location.target.key == literal.key)
            .map(|(_, location)| location)
    }

    fn facts(&self, analysis: &Analysis) -> serde_json::Value {
        let writes = self
            .targets
            .iter()
            .filter(|(kind, _)| *kind == Kind::Effect)
            .map(|(_, slot)| {
                let fields = self
                    .targets
                    .iter()
                    .filter_map(|(kind, item)| match kind {
                        Kind::Field(key) if key == &slot.target.key => Some(&item.target.key),
                        _ => None,
                    })
                    .collect::<Vec<_>>();
                json!({"effect":slot.target.key,"fields":fields})
            })
            .collect::<Vec<_>>();
        json!({"kind":"breg-plan","provider":PROVIDER,"action":self.binding.action,
            "plan":self.binding.plan,"entrypoint":self.binding.entrypoint,"helpers":analysis.helpers,
            "disabledSymbols":analysis.disabled_symbols,"writes":writes})
    }
}

fn text(snapshot: &Snapshot, path: &str) -> Result<String, Failure> {
    snapshot
        .files
        .iter()
        .find(|f| f.path == path && f.role == Role::Source)
        .ok_or(Failure::Unavailable)?
        .text()
}

fn document(directory: &str, module: Option<&str>) -> String {
    match module {
        None => format!("{directory}registry.yaml"),
        Some(id) => format!("{directory}modules/{id}/module.yaml"),
    }
}

type Calls = BTreeMap<String, Vec<Caller>>;

fn collect(
    snapshot: &Snapshot,
    project: &str,
    instance: Option<&str>,
    out: &mut Calls,
) -> Result<(), Failure> {
    let directory = project
        .strip_suffix("registry.yaml")
        .ok_or(Failure::Unavailable)?;
    if !directory.is_empty() && !directory.ends_with('/') {
        return Err(Failure::Unavailable);
    }
    let root = text(snapshot, project)?;
    let mut modules = BTreeMap::new();
    for file in &snapshot.files {
        let Some(id) = file
            .path
            .strip_prefix(directory)
            .and_then(|s| s.strip_prefix("modules/"))
            .and_then(|s| s.strip_suffix("/module.yaml"))
        else {
            continue;
        };
        if file.role == Role::Source && !id.contains('/') {
            modules.insert(id.to_owned(), file.text()?);
        }
    }
    let calls = bindings_with_assets(&root, &modules, |id, path| {
        text(snapshot, &format!("{directory}modules/{id}/{path}"))
            .ok()
            .map(String::into_bytes)
    })
    .map_err(|e| match e {
        BindingError::Limit => Failure::Limit,
        BindingError::Ambiguous => Failure::Invalid,
        BindingError::Unavailable => Failure::Unavailable,
    })?;
    let mut documents = BTreeMap::new();
    let mut range = |module: Option<&String>, pointer: &str| -> Result<Range, Failure> {
        let key = module.cloned();
        if !documents.contains_key(&key) {
            let source = match module {
                None => &root,
                Some(id) => modules.get(id).ok_or(Failure::Unavailable)?,
            };
            documents.insert(
                key.clone(),
                YamlPointerResolver::parse(source.clone()).ok_or(Failure::Unavailable)?,
            );
        }
        documents[&key]
            .range_at_pointer(pointer)
            .ok_or(Failure::Unavailable)
    };
    for binding in calls {
        let mut targets = Vec::new();
        for declaration in &binding.declarations {
            let kind = match declaration.kind {
                Kind::Input | Kind::RefusalField => "action-input",
                Kind::Effect => "action-effect",
                Kind::Refusal => "action-refusal",
                Kind::Field(_) | Kind::Clear(_) => "field",
            };
            let target = Identity {
                product: "breg".into(),
                project: project.to_owned(),
                instance: instance.map(str::to_owned),
                service: instance.map(|_| snapshot.selection.clone()),
                module: declaration.module.clone(),
                container: Some(declaration.container.clone()),
                kind: kind.into(),
                key: declaration.key.clone(),
            };
            targets.push((
                declaration.kind.clone(),
                Location {
                    file: document(directory, declaration.module.as_deref()),
                    target,
                    provider: PROVIDER.into(),
                    relationship: "definition".into(),
                    range: range(declaration.module.as_ref(), &declaration.pointer)?,
                },
            ));
        }
        let plan_location = range(
            binding.plan_module.as_ref(),
            &format!("/actionPlans/{}/source", binding.plan),
        )?;
        let entrypoint_location = range(
            binding.plan_module.as_ref(),
            &format!("/actionPlans/{}/entrypoint", binding.plan),
        )?;
        let plan_file = document(directory, binding.plan_module.as_deref());
        let path = format!("{directory}{}", binding.script);
        if path
            .split('/')
            .any(|part| part.starts_with('.') || part == "secrets")
        {
            return Err(Failure::Unavailable);
        }
        out.entry(path).or_default().push(Caller {
            binding,
            targets,
            plan_file,
            plan_location,
            entrypoint_location,
        });
    }
    Ok(())
}

fn callers(
    snapshot: &Snapshot,
    cursor: Option<&str>,
    target: Option<&Identity>,
) -> Result<Calls, Failure> {
    let mut calls = Calls::new();
    let entry = &snapshot.selection;
    if entry.rsplit('/').next() == Some("registry.yaml") {
        collect(snapshot, entry, None, &mut calls)?;
    } else if entry.rsplit('/').next() == Some("service.yaml") {
        let source = text(snapshot, entry)?;
        for binding in service::bindings(entry, &source)? {
            if binding.product != "breg"
                || target.is_some_and(|t| {
                    t.project != binding.project || t.instance.as_deref() != Some(&binding.instance)
                })
            {
                continue;
            }
            let Some(directory) = binding.project.strip_suffix("registry.yaml") else {
                continue;
            };
            if cursor.is_some_and(|file| !file.starts_with(directory)) {
                continue;
            }
            collect(
                snapshot,
                &binding.project,
                Some(&binding.instance),
                &mut calls,
            )?;
        }
    }
    Ok(calls)
}

fn gap(response: &mut Response, status: Status, reason: &str) {
    if response.coverage.status == Status::Complete
        || response.coverage.status == Status::Partial && status != Status::Partial
    {
        response.coverage.status = status;
    }
    if !response.coverage.reasons.iter().any(|r| r == reason) {
        response.coverage.reasons.push(reason.to_string());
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
    let cursor = request
        .position
        .as_ref()
        .filter(|p| p.file.ends_with(".rhai"));
    let selected = response.target.as_ref().or(request.target.as_ref());
    if cursor.is_none()
        && (request.operation != Operation::References
            || selected.is_some_and(|t| {
                t.product != "breg"
                    || !matches!(
                        t.kind.as_str(),
                        "action-input" | "action-effect" | "field" | "action-refusal"
                    )
            }))
    {
        return Ok(());
    }
    let calls = match callers(snapshot, cursor.map(|c| c.file.as_str()), selected) {
        Ok(calls) => calls,
        Err(Failure::Limit) => return Err(Failure::Limit),
        Err(e) => {
            let status = if cursor.is_none() {
                Status::Partial
            } else if e == Failure::Invalid {
                Status::Ambiguous
            } else {
                Status::Unavailable
            };
            gap(response, status, "plan-context-unavailable");
            return Ok(());
        }
    };
    if let Some(cursor) = cursor {
        let Some(group) = calls.get(&cursor.file) else {
            gap(response, Status::Unavailable, "plan-unbound");
            return Ok(());
        };
        let Ok(source) = text(snapshot, &cursor.file) else {
            gap(response, Status::Unavailable, "plan-source-unavailable");
            return Ok(());
        };
        let position = Position::new(cursor.line, cursor.character);
        let caller = &group[0];
        if group.len() != 1 {
            gap(response, Status::Ambiguous, "multiple-plan-callers");
            if request.operation == Operation::Completion {
                complete(
                    group,
                    &source,
                    position,
                    &caller.binding.analyze(&source),
                    response,
                );
            }
            return Ok(());
        }
        let analysis = caller.binding.analyze(&source);
        response.coverage.relationships.push("plan-literal".into());
        response.facts.push(caller.facts(&analysis));
        if analysis.partial {
            gap(response, Status::Partial, "plan-analysis-incomplete");
        }
        let map = SourceMap::new(&source);
        match request.operation {
            Operation::Completion => complete(group, &source, position, &analysis, response),
            Operation::Diagnostics => {
                for finding in analysis.findings {
                    let (file, range) = match finding.offset {
                        Some(offset) => {
                            let range = analysis
                                .literals
                                .iter()
                                .find(|literal| {
                                    literal.range.start == offset + usize::from(literal.quoted)
                                })
                                .map_or_else(
                                    || map.range(offset, offset),
                                    |literal| map.range(literal.range.start, literal.range.end),
                                );
                            (cursor.file.clone(), range)
                        }
                        None if finding.code == "breg.action.handler-entrypoint" => {
                            (caller.plan_file.clone(), caller.entrypoint_location)
                        }
                        None => (caller.plan_file.clone(), caller.plan_location),
                    };
                    response.diagnostics.push(Diagnostic {
                        file,
                        range,
                        code: Some(finding.code.to_owned()),
                        recovery: finding.recovery.to_owned(),
                        provider: PROVIDER.into(),
                    });
                }
            }
            Operation::Definition | Operation::Hover | Operation::References => {
                if let Some(item) = byte_at(&source, position).and_then(|byte| {
                    analysis
                        .literals
                        .iter()
                        .find(|item| item.range.contains(&byte))
                }) {
                    if let Some(location) = caller.target(item) {
                        response.target = Some(location.target.clone());
                        if request.operation != Operation::References {
                            response.locations.push(location.clone());
                        }
                    } else {
                        gap(response, Status::Partial, "plan-literal-undeclared");
                    }
                }
            }
            _ => gap(response, Status::Unavailable, "plan-operation-unsupported"),
        }
    } else if response.target.is_none() {
        // A refusal code may have no independent YAML index entry. Resolve
        // it only when the project and caller identity are unambiguous.
        let candidates = calls
            .values()
            .flatten()
            .flat_map(|call| &call.targets)
            .filter(|(_, location)| {
                if let Some(target) = request.target.as_ref() {
                    location.target == *target
                } else {
                    request.position.as_ref().is_some_and(|cursor| {
                        let point = Position::new(cursor.line, cursor.character);
                        location.file == cursor.file
                            && location.range.start <= point
                            && point < location.range.end
                    })
                }
            })
            .map(|(_, location)| &location.target)
            .collect::<BTreeSet<_>>();
        if candidates.len() > 1 {
            gap(response, Status::Ambiguous, "multiple-plan-callers");
            return Ok(());
        }
        response.target = candidates.first().copied().cloned();
    }
    if request.operation == Operation::References {
        if let Some(target) = response.target.clone() {
            if cursor.is_some() {
                index::references_to(request, snapshot, response, &target)?;
            }
            references(snapshot, &calls, &target, response);
        }
    }
    Ok(())
}

fn references(snapshot: &Snapshot, calls: &Calls, target: &Identity, response: &mut Response) {
    let mut examined = 0;
    for (file, group) in calls {
        if !group
            .iter()
            .any(|call| call.targets.iter().any(|(_, loc)| loc.target == *target))
        {
            continue;
        }
        if !response
            .coverage
            .relationships
            .iter()
            .any(|s| s == "plan-literal")
        {
            response.coverage.relationships.push("plan-literal".into());
        }
        let [caller] = group.as_slice() else {
            gap(response, Status::Partial, "multiple-plan-callers");
            continue;
        };
        examined += 1;
        if examined > MAX_REFERENCE_SCRIPTS {
            gap(response, Status::Partial, "plan-analysis-limit");
            break;
        }
        let Ok(source) = text(snapshot, file) else {
            gap(response, Status::Partial, "plan-source-unavailable");
            continue;
        };
        let analysis = caller.binding.analyze(&source);
        if analysis.partial {
            gap(response, Status::Partial, "plan-analysis-incomplete");
        }
        let map = SourceMap::new(&source);
        for item in &analysis.literals {
            if caller
                .target(item)
                .is_some_and(|location| location.target == *target)
            {
                response.locations.push(Location {
                    file: file.clone(),
                    range: map.range(item.range.start, item.range.end),
                    provider: PROVIDER.into(),
                    relationship: "reference".into(),
                    target: target.clone(),
                });
            }
        }
    }
}

struct Edit {
    kind: Kind,
    range: Range,
    before: &'static str,
    after: &'static str,
}

fn byte_at(source: &str, position: Position) -> Option<usize> {
    let mut offset = 0;
    for (line, text) in source.split('\n').enumerate() {
        if line == position.line as usize {
            let mut column = position.character as usize;
            for ch in text.chars() {
                if column == 0 {
                    break;
                }
                column = column.checked_sub(ch.len_utf16())?;
                offset += ch.len_utf8();
            }
            return (column == 0).then_some(offset);
        }
        offset += text.len() + 1;
    }
    None
}

fn edit(binding: &Binding, source: &str, position: Position, analysis: &Analysis) -> Option<Edit> {
    let byte = byte_at(source, position)?;
    let map = SourceMap::new(source);
    if let Some(item) = analysis
        .literals
        .iter()
        .find(|item| item.range.start <= byte && byte <= item.range.end)
    {
        let mut start = item.range.start;
        let (before, after) = if item.quoted {
            ("", "")
        } else if item.kind == Kind::Input {
            // Replace the dot as well, so a hyphen cannot become subtraction.
            start = start.checked_sub(1)?;
            if source.as_bytes().get(start) != Some(&b'.') {
                return None;
            }
            ("[\"", "\"]")
        } else {
            ("\"", "\"")
        };
        return Some(Edit {
            kind: item.kind.clone(),
            range: map.range(start, item.range.end),
            before,
            after,
        });
    }
    if !analysis
        .findings
        .iter()
        .any(|f| f.code == "breg.action.handler-parse")
    {
        return None;
    }

    // Try a single bounded repair, for suggestions only. Even a syntactically
    // plausible prefix has to occupy a supported site in the repaired AST.
    let prefix = &source[..byte];
    let suffix = source[byte..].trim_start();
    let (start, repair, before, after) = if prefix.trim_end().ends_with('[') {
        if suffix.starts_with(']') {
            (byte, "\"\"", "\"", "\"")
        } else {
            (byte, "\"\"]", "\"", "\"]")
        }
    } else if prefix.trim_end().ends_with(':') {
        (byte, "\"\"", "\"", "\"")
    } else {
        let (head, partial) = prefix.rsplit_once('"')?;
        if !partial
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return None;
        }
        let start = byte - partial.len();
        if head.trim_end().ends_with('[') && !suffix.starts_with(']') {
            (start, "\"]", "", "\"]")
        } else {
            (start, "\"", "", "\"")
        }
    };
    let mut repaired = source.to_owned();
    repaired.insert_str(byte, repair);
    if suffix.is_empty() {
        repaired.push('}');
    }
    let fixed = binding.analyze(&repaired);
    let token = fixed.literals.into_iter().find(|item| {
        item.quoted
            && item.range.start == start + before.len()
            && item.range.end == byte + before.len()
    })?;
    Some(Edit {
        kind: token.kind,
        range: map.range(start, byte),
        before,
        after,
    })
}

fn complete(
    group: &[Caller],
    source: &str,
    position: Position,
    analysis: &Analysis,
    response: &mut Response,
) {
    let first = &group[0];
    let Some(edit) = edit(&first.binding, source, position, analysis) else {
        return;
    };
    for (kind, item) in &first.targets {
        let id = &item.target;
        if *kind != edit.kind {
            continue;
        }
        if group.len() > 1
            && (*kind != Kind::Input
                || !group
                    .iter()
                    .all(|caller| first.binding.shares_input(&caller.binding, &id.key)))
        {
            continue;
        }
        response.completions.push(Completion {
            label: id.key.clone(),
            insert_text: format!("{}{}{}", edit.before, id.key, edit.after),
            range: edit.range,
            provider: PROVIDER.into(),
            target: (group.len() == 1).then(|| id.clone()),
        });
    }
}
