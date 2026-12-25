// SPDX-License-Identifier: Apache-2.0
//! Writes `coverage.json` from the model types and the rehearsal requests.
//!
//! [`REQUESTS`] lists the projects and requests, and states the rules that
//! [`covered`] checks. The `member-coverage` example runs this module.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use registry_platform_yaml::Reader;
use serde::Deserialize;
use serde_json::Value;

#[cfg(feature = "schema")]
use super::Coverage;
use super::{Filters, ModelShape, Uses};
use crate::compiler::{compile_project_with_assets, CompileProfile};
use crate::contract::{parse_module_yaml, parse_project_yaml, ModuleAssetSource};
use crate::model::CompiledRegistry;

#[cfg(feature = "schema")]
mod shape;
#[cfg(feature = "schema")]
pub use shape::NotDescribed;

/// The projects of the upgrade rehearsal and the requests it sends to them.
pub const REQUESTS: &str = "products/breg/contracts/rebuild-requests.yaml";

/// The artifacts that the package holds as `effective-model.json` and
/// `inventories/access.json`.
pub(super) const EFFECTIVE_MODEL: &str = "compiled/effective-model.json";
pub(super) const ACCESS_INVENTORY: &str = "compiled/access.json";

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Rehearsal {
    pub(super) projects: Vec<Project>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Project {
    pub(super) id: String,
    pub(super) path: String,
    pub(super) requests: Vec<Request>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    pub(super) id: String,
    pub(super) outcome: Outcome,
    #[allow(
        dead_code,
        reason = "the rehearsal sends it, and here only a test reads it"
    )]
    pub(super) send: Send,
    pub(super) exercises: Vec<String>,
    #[serde(default)]
    pub(super) withholds: Vec<Withheld>,
}

/// Something that the answer to a request, or the event it causes, must lack.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Withheld {
    #[allow(dead_code, reason = "the rehearsal looks for it")]
    pub(super) missing: String,
    /// The request that proves that there is something to leave out.
    pub(super) shown_by: String,
    #[serde(default, rename = "in")]
    pub(super) filters: Filters,
    pub(super) entries: Vec<String>,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Outcome {
    Allowed,
    Refused,
}

/// What the rehearsal needs to send a request. It may add members.
#[allow(dead_code, reason = "decoding proves that each member is present")]
#[derive(Debug, Deserialize)]
pub(super) struct Send {
    pub(super) profile: String,
    pub(super) method: String,
    pub(super) path: String,
}

/// Why the generator does not take a line of a request.
const NOT_USED: &str = "which stands for nothing that the project uses";

impl Rehearsal {
    pub(super) fn read(repository: &Path) -> Result<Self, String> {
        Self::parse(&read(&repository.join(REQUESTS))?)
    }

    pub(super) fn parse(source: &[u8]) -> Result<Self, String> {
        serde_path_to_error::deserialize(yaml(REQUESTS, source)?)
            .map_err(|error| format!("{REQUESTS}: {error}"))
    }

    /// Refuse an entry that has no line in `committed` yet and that only a `/**`
    /// line covers. Otherwise nobody decides about a member that a release adds.
    pub(super) fn names_what_is_not_in(
        &self,
        committed: &BTreeMap<String, Vec<String>>,
        covered: &BTreeMap<String, Vec<String>>,
    ) -> Result<(), String> {
        let requests = self.projects.iter().flat_map(|project| &project.requests);
        let named = requests
            .flat_map(|request| {
                let withheld = request.withholds.iter().flat_map(|item| &item.entries);
                request.exercises.iter().chain(withheld)
            })
            .collect::<BTreeSet<_>>();
        // An entry that any allowed request exercises lists projects, not requests.
        let problems = covered
            .iter()
            .filter(|(entry, by)| {
                !committed.contains_key(*entry)
                    && !named.contains(entry)
                    && by.iter().any(|by| by.contains('/'))
            })
            .map(|(entry, by)| {
                format!(
                    "{entry} is not in coverage.json yet, and only a /** line of {} covers it. \
                     Name it at a request that shows it. If the member allows more when it is \
                     left out, add it to RESTRICTIONS in rules.rs",
                    by.join(", ")
                )
            })
            .collect::<Vec<_>>();
        if problems.is_empty() {
            Ok(())
        } else {
            Err(problems.join("\n"))
        }
    }
}

impl Project {
    /// The effective model of the package that an operator builds from this
    /// project.
    pub(super) fn effective_model(&self, repository: &Path) -> Result<Value, String> {
        artifact(&self.compile(repository)?, EFFECTIVE_MODEL)
    }

    pub(super) fn compile(&self, repository: &Path) -> Result<CompiledRegistry, String> {
        compile(&repository.join(&self.path), CompileProfile::Production)
    }
}

#[cfg(feature = "schema")]
fn coverage(repository: &Path) -> Result<Coverage, String> {
    let model = ModelShape::from_types()?;
    let rehearsal = Rehearsal::read(repository)?;
    let covered = covered(&rehearsal, &model, |project| {
        project.effective_model(repository)
    })?;
    rehearsal.names_what_is_not_in(&super::COVERAGE.covered, &covered)?;
    Ok(Coverage { covered, model })
}

/// The content of `coverage.json` for this repository.
#[cfg(feature = "schema")]
pub fn coverage_file(repository: &Path) -> Result<String, String> {
    let mut text =
        serde_json::to_string_pretty(&coverage(repository)?).map_err(|error| error.to_string())?;
    text.push('\n');
    Ok(text)
}

/// The entries of a listed project that a request must still exercise, in the
/// form that [`REQUESTS`] takes them.
#[cfg(feature = "schema")]
pub fn missing(repository: &Path, id: &str) -> Result<Vec<String>, String> {
    let model = ModelShape::from_types()?;
    let mut rehearsal = Rehearsal::read(repository)?;
    rehearsal.projects.retain(|project| project.id == id);
    let project = rehearsal
        .projects
        .first()
        .ok_or_else(|| format!("{REQUESTS} lists no project {id}"))?;
    let effective_model = project.effective_model(repository)?;
    let uses = model.uses(&effective_model);
    let covered = covered(&rehearsal, &model, |_| Ok(effective_model.clone()))?;
    Ok(uses
        .entries
        .iter()
        .filter(|(entry, used)| !used.implied && !covered.contains_key(*entry))
        .map(|(entry, used)| {
            let marks = match (used.filters, used.limits) {
                (Some(Filters::Answer), _) => vec!["withholds"],
                (Some(Filters::Event), _) => vec!["withholds in: event"],
                (None, limits) => [
                    used.access.then_some("access"),
                    limits.map(|_| "limit"),
                    used.unused.then_some("unused"),
                ]
                .into_iter()
                .flatten()
                .collect(),
            };
            let entry = Value::from(entry.as_str());
            if marks.is_empty() {
                format!("- {entry}")
            } else {
                format!("- {entry} # {}", marks.join(", "))
            }
        })
        .collect())
}

/// What a project uses and no request names, with the name of the feature.
/// The project may still lack what a production package needs.
#[cfg(feature = "schema")]
pub fn beyond_the_requests(repository: &Path, project: &Path) -> Result<Vec<String>, String> {
    let compiled = compile(project, CompileProfile::Authoring)?;
    let unproven = coverage(repository)?.unproven_package(
        &artifact(&compiled, EFFECTIVE_MODEL)?,
        &artifact(&compiled, ACCESS_INVENTORY)?,
    );
    Ok(unproven
        .iter()
        .map(|entry| format!("{entry} # {}", super::feature(entry)))
        .collect())
}

/// Each entry that the requests cover, with these requests. An entry that any
/// allowed request exercises names only the project.
pub(super) fn covered(
    rehearsal: &Rehearsal,
    model: &ModelShape,
    mut effective_model: impl FnMut(&Project) -> Result<Value, String>,
) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut covered = BTreeMap::<String, Vec<String>>::new();
    let mut problems = Vec::new();
    let mut projects = BTreeSet::new();
    for project in &rehearsal.projects {
        if !projects.insert(&project.id) {
            problems.push(format!("project {} is listed twice", project.id));
        }
        let uses = model.uses(&effective_model(project)?);
        problems.extend(uses.unknown.iter().map(|place| {
            format!(
                "project {}: the model types do not describe {place}",
                project.id
            )
        }));
        let mut requests = BTreeSet::new();
        let mut exercised = BTreeMap::<&str, Vec<&Request>>::new();
        for request in &project.requests {
            let mut problem = |text: String| {
                problems.push(format!(
                    "project {}: request {} {text}",
                    project.id, request.id
                ));
            };
            if !requests.insert(&request.id) {
                problem("is listed twice".to_owned());
            }
            for claim in &request.exercises {
                match uses.claimed_by(claim) {
                    Ok(entries) => {
                        for entry in entries {
                            exercised.entry(entry).or_default().push(request);
                        }
                    }
                    Err(reason) => problem(format!("exercises {claim}, {reason}")),
                }
            }
            if let Err(reason) = uses.one_limit(request) {
                problem(reason);
            }
            for withheld in &request.withholds {
                if let Err(reason) = project.shows(request, withheld) {
                    problem(reason);
                }
                for entry in &withheld.entries {
                    match uses.withheld_by(entry, withheld.filters) {
                        Ok(entry) => exercised.entry(entry).or_default().push(request),
                        Err(reason) => problem(format!("withholds {entry}, {reason}")),
                    }
                }
            }
        }
        let allowed = |request: &Request| request.outcome == Outcome::Allowed;
        if project.requests.iter().any(allowed) {
            for (entry, _) in uses.entries.iter().filter(|(_, used)| used.implied) {
                covered
                    .entry(entry.clone())
                    .or_default()
                    .push(project.id.clone());
            }
        }
        for (entry, requests) in exercised {
            let by = |outcome| requests.iter().any(|request| request.outcome == outcome);
            if !by(Outcome::Allowed) {
                problems.push(format!(
                    "project {}: only refused requests exercise {entry}",
                    project.id
                ));
            } else if by(Outcome::Refused)
                || !uses.entries[entry].access
                || uses.entries[entry].filters.is_some()
            {
                covered.entry(entry.to_owned()).or_default().extend(
                    requests
                        .iter()
                        .map(|request| format!("{}/{}", project.id, request.id)),
                );
            }
        }
    }
    for requests in covered.values_mut() {
        requests.sort();
        requests.dedup();
    }
    if problems.is_empty() {
        Ok(covered)
    } else {
        Err(problems.join("\n"))
    }
}

impl Project {
    /// Whether another request shows what `request` leaves out.
    fn shows(&self, request: &Request, withheld: &Withheld) -> Result<(), String> {
        if request.outcome != Outcome::Allowed {
            return Err("is refused and withholds something".to_owned());
        }
        let shown_by = &withheld.shown_by;
        if self.requests.iter().any(|other| {
            other.id == *shown_by && other.id != request.id && other.outcome == Outcome::Allowed
        }) {
            Ok(())
        } else {
            Err(format!(
                "withholds what {shown_by} shows, which is no other allowed request"
            ))
        }
    }
}

impl Uses {
    /// The first limit that fails ends the check, so a refused request can only
    /// exercise one.
    fn one_limit(&self, request: &Request) -> Result<(), String> {
        let limits = request
            .exercises
            .iter()
            .filter_map(|entry| self.entries.get(entry)?.limits)
            .collect::<BTreeSet<_>>();
        if request.outcome == Outcome::Refused && limits.len() > 1 {
            let limits = limits
                .iter()
                .map(|(holder, member)| format!("{holder}.{member}"))
                .collect::<Vec<_>>();
            return Err(format!(
                "is refused by {}, and only one limit can refuse it",
                limits.join(" and ")
            ));
        }
        Ok(())
    }

    /// The entry of `withholds` that filters what the request looks at.
    fn withheld_by(&self, entry: &str, filters: Filters) -> Result<&str, String> {
        match self.entries.get_key_value(entry) {
            Some((entry, used)) if used.filters == Some(filters) => Ok(entry),
            Some((_, used)) => Err(match used.filters {
                Some(Filters::Answer) => "which filters an answer and not an event",
                Some(Filters::Event) => "which filters an event and needs `in: event`",
                None => "which filters nothing and belongs into `exercises`",
            }
            .to_owned()),
            None => Err(NOT_USED.to_owned()),
        }
    }

    /// The entries that one line of `exercises` stands for.
    fn claimed_by(&self, claim: &str) -> Result<Vec<&str>, String> {
        let below = |place: &str| {
            let below = format!("{place}/");
            self.entries
                .iter()
                .filter(move |(entry, used)| entry.starts_with(&below) && !used.implied)
                .collect::<Vec<_>>()
        };
        let claimed = if let Some(place) = claim.strip_suffix("/**: unused") {
            let mut below = below(place);
            below.retain(|(_, used)| used.unused);
            below
        } else if let Some(place) = claim.strip_suffix("/**") {
            let below = below(place);
            if let Some((entry, _)) = below
                .iter()
                .find(|(_, used)| used.access || used.filters.is_some())
            {
                return Err(format!("but {entry} decides access and must be named"));
            }
            below
        } else {
            self.entries.get_key_value(claim).into_iter().collect()
        };
        if claimed.is_empty() {
            return Err(NOT_USED.to_owned());
        }
        if claimed.iter().any(|(_, used)| used.filters.is_some()) {
            return Err("which refuses nothing and belongs into `withholds`".to_owned());
        }
        Ok(claimed
            .into_iter()
            .map(|(entry, _)| entry.as_str())
            .collect())
    }
}

/// Compile the project in `directory`.
pub(super) fn compile(
    directory: &Path,
    profile: CompileProfile,
) -> Result<CompiledRegistry, String> {
    let at = |error: &dyn std::fmt::Display| format!("{}: {error}", directory.display());
    let source = read(&directory.join("registry.yaml"))?;
    let project = parse_project_yaml(&source).map_err(|error| at(&error))?;
    let mut assets = Vec::new();
    let source = yaml("registry.yaml", &source).map_err(|error| at(&error))?;
    collect_assets(directory, directory, None, &source, &mut assets)?;
    let mut modules = Vec::new();
    let module_root = directory.join("modules");
    if module_root.is_dir() {
        for directory in entries(&module_root)? {
            let source = read(&directory.join("module.yaml"))?;
            let module = parse_module_yaml(&source).map_err(|error| at(&error))?;
            let source = yaml("module.yaml", &source).map_err(|error| at(&error))?;
            collect_assets(
                &directory,
                &directory,
                Some(&module.id),
                &source,
                &mut assets,
            )?;
            modules.push(module);
        }
    }
    compile_project_with_assets(&project, &modules, &assets, profile).map_err(|error| at(&error))
}

/// The raw JSON of one compiled artifact.
pub(super) fn artifact(compiled: &CompiledRegistry, name: &str) -> Result<Value, String> {
    let artifact = compiled
        .artifacts()
        .get(name)
        .ok_or_else(|| format!("the compiler wrote no {name}"))?;
    serde_json::from_slice(&artifact.bytes).map_err(|error| format!("{name}: {error}"))
}

/// Add each file below `directory` whose path the source names.
fn collect_assets(
    root: &Path,
    directory: &Path,
    module: Option<&str>,
    source: &Value,
    assets: &mut Vec<ModuleAssetSource>,
) -> Result<(), String> {
    for path in entries(directory)? {
        if path.is_dir() {
            if module.is_some() || path != root.join("modules") {
                collect_assets(root, &path, module, source, assets)?;
            }
            continue;
        }
        let name = path
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(|| format!("{}: the path is not text", path.display()))?;
        if names(source, name) {
            assets.push(ModuleAssetSource {
                module: module.map(str::to_owned),
                path: name.to_owned(),
                bytes: read(&path)?,
            });
        }
    }
    Ok(())
}

fn names(source: &Value, path: &str) -> bool {
    match source {
        Value::String(text) => text == path,
        Value::Array(items) => items.iter().any(|item| names(item, path)),
        Value::Object(entries) => entries.values().any(|entry| names(entry, path)),
        _ => false,
    }
}

/// The YAML in `source`, which needs no `apiVersion` and `kind`.
fn yaml(file: &str, source: &[u8]) -> Result<Value, String> {
    Reader::new(file)
        .scan(source)
        .map_err(|report| report.render_human())?
        .map(|document| document.to_json_value())
        .ok_or_else(|| format!("{file}: the file is empty"))
}

fn entries(directory: &Path) -> Result<Vec<std::path::PathBuf>, String> {
    let at = |error: std::io::Error| format!("{}: {error}", directory.display());
    let mut paths = fs::read_dir(directory)
        .map_err(at)?
        .map(|entry| entry.map(|entry| entry.path()).map_err(at))
        .collect::<Result<Vec<_>, _>>()?;
    paths.sort();
    Ok(paths)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|error| format!("{}: {error}", path.display()))
}
