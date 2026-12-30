// SPDX-License-Identifier: Apache-2.0
//! Native project navigation for one authorized stateless query.

mod disk;

use super::*;
use crate::{
    refs::{IndexedLocation, IndexedSymbol, ProjectIndex, SymbolKind},
    workspace::{
        inventory::{relative, CaptureError, NativeFiles},
        ParsedSources,
    },
};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    path::{Path, PathBuf},
};
use tower_lsp_server::ls_types::Position;

/// A file has a name that no capture may carry, so the answer cannot cover it.
pub(super) const FILE_NAME_WITHHELD: &str = "file-name-withheld";

/// The saved files, and whether a document is left out because of its name.
pub(super) fn capture(
    selection: &str,
    known: &mut ParsedSources,
) -> Result<(Snapshot, bool), Failure> {
    let root =
        std::env::current_dir().map_err(|_private_working_directory| Failure::Unavailable)?;
    disk::read(&root, selection, known)
}

fn failure(error: CaptureError) -> Failure {
    match error {
        CaptureError::Invalid => Failure::Invalid,
        CaptureError::Limit => Failure::Limit,
        CaptureError::Unavailable => Failure::Unavailable,
        CaptureError::Stale => Failure::Stale,
    }
}

fn file_name(path: &Path) -> Result<String, Failure> {
    path.to_str()
        .filter(|_| relative(path))
        .map(str::to_owned)
        .ok_or(Failure::Invalid)
}

fn is_service(path: &Path) -> bool {
    path.file_name().is_some_and(|name| name == "service.yaml")
}

pub(super) fn is_module(selection: &str) -> bool {
    Path::new(selection).ends_with("module.yaml")
}

fn product(path: &Path) -> Option<&'static str> {
    match path.file_name()?.to_str()? {
        "flow.yaml" => Some("flow"),
        crate::evidence::PROJECT_FILE => Some("evidence"),
        _ => crate::products::product_for_entry(path).map(|kind| kind.name()),
    }
}

fn permitted_token(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 256
        && text
            .bytes()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, b'.' | b'-' | b'_'))
}

fn permitted_name(text: &str) -> bool {
    text.len() <= 512 && relative(Path::new(text)) && text.split('/').all(permitted_token)
}

pub(super) fn partial(response: &mut Response, reason: &str) {
    if response.coverage.status == Status::Complete {
        response.coverage.status = Status::Partial;
    }
    if !response.coverage.reasons.iter().any(|s| s == reason) {
        response.coverage.reasons.push(reason.into());
    }
}

fn ambiguous(response: &mut Response) {
    response.coverage.status = Status::Ambiguous;
    response
        .coverage
        .reasons
        .push("multiple-native-targets".into());
    response.target = None;
    response.locations.clear();
    response.completions.clear();
    response.diagnostics.clear();
}

struct Project {
    entry: String,
    product: String,
    service: Option<String>,
    instance: Option<String>,
}

impl Project {
    fn selected(&self, request: &Request) -> bool {
        request.target.as_ref().is_none_or(|target| {
            self.entry == target.project
                && self.product == target.product
                && self.service == target.service
                && self.instance == target.instance
        })
    }

    fn identity(&self, index: &ProjectIndex, symbol: &IndexedSymbol) -> Option<Identity> {
        if !permitted_name(&symbol.name) {
            return None;
        }
        let kind = match symbol.kind {
            SymbolKind::Evidence(kind) => kind.slug().to_owned(),
            SymbolKind::Product(_, label) => {
                let stem = [
                    "BReg ",
                    "Casework ",
                    "Booking ",
                    "Notifications ",
                    "Document Generation ",
                ]
                .iter()
                .find_map(|prefix| label.strip_prefix(prefix))
                .unwrap_or(label);
                stem.replace(' ', "-").to_ascii_lowercase()
            }
        };
        let file = &symbol.location.path;
        let module = if self.product == "breg"
            && file != Path::new(&self.entry)
            && file.ends_with("module.yaml")
        {
            let mut names = index
                .symbols()
                .iter()
                .filter(|item| item.location.path == *file && item.kind.label() == "BReg module");
            let name = &names.next()?.name;
            if names.next().is_some() || !permitted_token(name) {
                return None;
            }
            Some(name.clone())
        } else {
            None
        };
        // The walker's internal scopes for file completions include path
        // transforms. Expose only an admitted native destination.
        let container = if kind == "authored-file" {
            Some(file_name(file).ok()?)
        } else {
            symbol.container_name.clone()
        };
        if container
            .as_deref()
            .is_some_and(|name| !permitted_name(name))
        {
            return None;
        }
        Some(Identity {
            project: self.entry.clone(),
            product: self.product.clone(),
            service: self.service.clone(),
            instance: self.instance.clone(),
            module,
            container,
            kind,
            key: symbol.name.clone(),
        })
    }
}

fn projects(snapshot: &Snapshot, files: &NativeFiles) -> Result<Vec<Project>, Failure> {
    let selection = &snapshot.selection;
    let entry = Path::new(selection);
    let source = files.sources.get(entry).ok_or(Failure::Unavailable)?;
    if !is_service(entry) {
        return Ok(vec![Project {
            entry: selection.clone(),
            product: product(entry).ok_or(Failure::Unavailable)?.to_owned(),
            instance: None,
            service: None,
        }]);
    }
    Ok(service::bindings(selection, source)?
        .into_iter()
        .filter(|binding| {
            let path = Path::new(&binding.project);
            relative(path)
                && product(path) == Some(binding.product.as_str())
                && permitted_token(&binding.instance)
        })
        .map(|binding| Project {
            entry: binding.project,
            product: binding.product,
            instance: Some(binding.instance),
            service: Some(selection.clone()),
        })
        .collect())
}

fn inputs(snapshot: &Snapshot) -> Result<NativeFiles, Failure> {
    if snapshot.files.len() > MAX_FILES {
        return Err(Failure::Limit);
    }
    let mut files = NativeFiles::default();
    let mut seen = BTreeSet::new();
    for file in &snapshot.files {
        let path = Path::new(&file.path);
        if !relative(path) || !seen.insert(path) {
            return Err(Failure::Invalid);
        }
        match file.role {
            Role::Source => {
                files.sources.insert(path.to_owned(), file.text()?);
            }
            Role::Asset => {
                files.assets.insert(path.to_owned());
            }
            Role::Absent => {
                files.absent.insert(path.to_owned());
            }
        }
    }
    Ok(files)
}

fn location(
    at: &IndexedLocation,
    target: &Identity,
    relationship: &str,
) -> Result<Location, Failure> {
    Ok(Location {
        file: file_name(&at.path)?,
        range: at.range,
        provider: "native".into(),
        relationship: relationship.into(),
        target: target.clone(),
    })
}

fn check_cursor(cursor: &Cursor, snapshot: &Snapshot, files: &NativeFiles) -> Result<(), Failure> {
    let source = files
        .sources
        .get(Path::new(&cursor.file))
        .ok_or(Failure::Unavailable)?;
    let version = snapshot
        .files
        .iter()
        .find(|file| file.path == cursor.file)
        .and_then(|file| file.version)
        .ok_or(Failure::Invalid)?;
    if version != cursor.version {
        return Err(Failure::Stale);
    }
    // Columns include an initial BOM and count complete Unicode scalars as
    // one or two UTF-16 units. CRLF and LF have no addressable columns.
    let line = source
        .split('\n')
        .nth(cursor.line as usize)
        .ok_or(Failure::Invalid)?;
    let line = line.strip_suffix('\r').unwrap_or(line);
    let mut remaining = cursor.character as usize;
    for ch in line.chars() {
        if remaining == 0 {
            break;
        }
        remaining = remaining
            .checked_sub(ch.len_utf16())
            .ok_or(Failure::Invalid)?;
    }
    if remaining != 0 {
        return Err(Failure::Invalid);
    }
    Ok(())
}

fn complete(
    project: &Project,
    index: &ProjectIndex,
    files: &NativeFiles,
    cursor: &Cursor,
    response: &mut Response,
) {
    let path = Path::new(&cursor.file);
    let at = Position::new(cursor.line, cursor.character);
    for item in index.completions_at(path, at) {
        if !permitted_name(&item.filter_text) {
            partial(response, "unsupported-native-name");
            continue;
        }
        let matches = index.completion_targets(path, at, &item.filter_text);
        let target = match matches.as_slice() {
            [symbol] if files.sources.contains_key(&symbol.location.path) => {
                project.identity(index, symbol)
            }
            [_] | [] => None,
            _ => {
                partial(response, "non-unique-completion");
                None
            }
        };
        response.completions.push(Completion {
            label: item.label,
            insert_text: item.new_text,
            range: item.range,
            provider: "native".into(),
            target,
        });
    }
}

// Module references in the registry are locks. Only a use in a module
// declaration describes another dependent. Walk these in native source
// order, breadth first, so even cyclic drafts have one shortest path each.
fn module_impact(
    project: &Project,
    index: &ProjectIndex,
    symbol: &IndexedSymbol,
    target: &Identity,
    response: &mut Response,
) -> Result<(), Failure> {
    partial(response, "declarations-only");
    response
        .coverage
        .relationships
        .push("module-dependency".into());
    let modules = index
        .symbols()
        .iter()
        .filter(|s| s.kind.label() == "BReg module")
        .map(|s| (s.location.path.as_path(), s))
        .collect::<BTreeMap<_, _>>();
    let mut visited = BTreeSet::from([symbol.location.path.as_path()]);
    let mut queue = VecDeque::from([(symbol, vec![target.clone()])]);
    // Bound the total number of identities, including repeated path prefixes.
    let mut remaining = MAX_RESULTS;
    while let Some((current, path)) = queue.pop_front() {
        for at in index.uses_of(current) {
            if path.len() == 1 {
                response.locations.push(location(&at, target, "reference")?);
            }
            let Some(&next) = modules.get(at.path.as_path()) else {
                continue;
            };
            if !visited.insert(next.location.path.as_path()) {
                continue;
            }
            let Some(id) = project.identity(index, next) else {
                partial(response, "unsupported-native-name");
                continue;
            };
            let Some(left) = remaining.checked_sub(path.len() + 1) else {
                partial(response, "truncated");
                return Ok(());
            };
            remaining = left;
            response
                .locations
                .push(location(&next.location, &id, "module-dependency")?);
            let mut extended = path.clone();
            extended.push(id);
            response
                .facts
                .push(json!({"kind":"moduleDependency","impactPath":extended}));
            queue.push_back((next, extended));
        }
    }
    Ok(())
}

fn answer(
    project: &Project,
    index: &ProjectIndex,
    files: &NativeFiles,
    request: &Request,
    response: &mut Response,
) -> Result<(), Failure> {
    let selected = request.position.as_ref().map(|c| Path::new(&c.file));
    if !index.diagnostics().is_empty() {
        partial(response, "native-diagnostics");
    }
    if index.withholds_names() {
        partial(response, FILE_NAME_WITHHELD);
    }
    match request.operation {
        Operation::Diagnostics => {
            for d in index
                .diagnostics()
                .iter()
                .filter(|d| selected.is_none_or(|file| file == d.path))
            {
                response.diagnostics.push(Diagnostic {
                    code: d.code.clone(),
                    file: file_name(&d.path)?,
                    range: d.range,
                    provider: "native".into(),
                    recovery: "Check the declaration and run the owning product's checker.".into(),
                });
            }
            return Ok(());
        }
        Operation::Symbols => {
            for symbol in index.symbols().iter().filter(|symbol| {
                selected.is_none_or(|file| file == symbol.location.path)
                    && files.sources.contains_key(&symbol.location.path)
            }) {
                if let Some(target) = project.identity(index, symbol) {
                    response
                        .locations
                        .push(location(&symbol.location, &target, "definition")?);
                } else {
                    partial(response, "unsupported-native-name");
                }
            }
            return Ok(());
        }
        Operation::Completion => {
            complete(
                project,
                index,
                files,
                request.position.as_ref().ok_or(Failure::Invalid)?,
                response,
            );
            return Ok(());
        }
        Operation::Schema => return Err(Failure::Unavailable),
        _ => {}
    }
    // A Function refers to a bound register by instance, which can differ
    // from the registry's project ID. Keep ordinary native identities intact.
    let identity = |symbol: &IndexedSymbol| {
        let mut id = project.identity(index, symbol)?;
        if request.operation == Operation::Definition
            && request
                .target
                .as_ref()
                .is_some_and(|t| t.kind == "register")
            && id.product == "breg"
            && id.kind == "registry"
            && symbol.location.path == Path::new(&project.entry)
        {
            id.key = id.instance.clone()?;
            id.kind = "register".into();
        }
        Some(id)
    };
    let candidates = if let Some(cursor) = &request.position {
        index.declarations_at(
            Path::new(&cursor.file),
            Position::new(cursor.line, cursor.character),
        )
    } else if let Some(target) = &request.target {
        index
            .symbols()
            .iter()
            .filter(|s| identity(s).as_ref() == Some(target))
            .collect()
    } else {
        return Err(Failure::Invalid);
    };
    let symbol = match candidates.as_slice() {
        [symbol] => *symbol,
        [] if request.target.is_some() => return Err(Failure::Unavailable),
        [] => {
            partial(response, "no-native-declaration");
            return Ok(());
        }
        _ => {
            ambiguous(response);
            return Ok(());
        }
    };
    if !files.sources.contains_key(&symbol.location.path) {
        return Err(Failure::Unavailable);
    }
    let target = identity(symbol).ok_or(Failure::Unavailable)?;
    response.target = Some(target.clone());
    match request.operation {
        Operation::Definition | Operation::Hover => {
            response
                .locations
                .push(location(&symbol.location, &target, "definition")?);
        }
        Operation::Impact if target.product == "breg" && target.kind == "module" => {
            module_impact(project, index, symbol, &target, response)?;
        }
        Operation::References | Operation::Impact => {
            for at in index.uses_of(symbol) {
                response
                    .locations
                    .push(location(&at, &target, "reference")?);
            }
            if request.operation == Operation::Impact {
                partial(response, "direct-native-references-only");
            }
        }
        // The service provider can add compatible access facts for this target.
        Operation::Access if project.product == "breg" => {}
        Operation::Access => return Err(Failure::Unavailable),
        _ => return Err(Failure::Invalid),
    }
    Ok(())
}

/// Follow a token resolved by another provider back into the native index.
/// The cursor belongs to the original provider. The native lookup must use
/// the complete identity, including any service instance and module.
pub(super) fn query_target(
    request: &Request,
    snapshot: &Snapshot,
    response: &mut Response,
    target: &Identity,
) -> Result<(), Failure> {
    query(
        &Request {
            position: None,
            target: Some(target.clone()),
            ..request.clone()
        },
        snapshot,
        response,
    )
}

pub(super) fn query(
    request: &Request,
    snapshot: &Snapshot,
    response: &mut Response,
) -> Result<(), Failure> {
    let files = inputs(snapshot)?;
    if let Some(cursor) = &request.position {
        check_cursor(cursor, snapshot, &files)?;
    }
    let candidates = projects(snapshot, &files)?;
    query_projects(request, &files, candidates, response)
}

fn query_projects(
    request: &Request,
    files: &NativeFiles,
    candidates: Vec<Project>,
    response: &mut Response,
) -> Result<(), Failure> {
    let mut matched = false;
    let started = std::time::Instant::now();
    for project in candidates.into_iter().filter(|p| p.selected(request)) {
        if started.elapsed() > std::time::Duration::from_secs(5) {
            return Err(Failure::Limit);
        }
        let entry = Path::new(&project.entry);
        if let Some(cursor) = &request.position {
            if !Path::new(&cursor.file).starts_with(entry.parent().ok_or(Failure::Invalid)?) {
                continue;
            }
        }
        if project.product == "flow" || !files.sources.contains_key(entry) {
            if request.position.is_none() && request.target.is_none() {
                partial(response, "native-project-not-indexed");
            }
            continue;
        }
        let index =
            ProjectIndex::from_snapshot(entry, &files.sources, &files.assets).map_err(failure)?;
        if let Some(cursor) = &request.position {
            if !index
                .document_paths()
                .any(|path| path == Path::new(&cursor.file))
            {
                continue;
            }
        }
        if matched && (request.position.is_some() || request.target.is_some()) {
            ambiguous(response);
            return Ok(());
        }
        answer(&project, &index, files, request, response)?;
        matched = true;
    }
    if !matched && response.locations.is_empty() {
        return Err(Failure::Unavailable);
    }
    let relationship = match request.operation {
        Operation::References | Operation::Impact => "reference",
        Operation::Completion => "completion",
        Operation::Diagnostics => "diagnostic",
        _ => "definition",
    };
    response.coverage.relationships.push(relationship.into());
    Ok(())
}

#[cfg(test)]
mod tests;
