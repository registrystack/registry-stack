//! Optional local source exports, explicit three-way updates, and recoverable
//! authoring mutations. Export provenance never supplies runtime authority.

mod export;
mod files;
mod lookup_review;
mod resolution;

pub(crate) use lookup_review::{project_reviews, write_reviews};

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context as _, Result};
use clap::Args;
use registry_evidence_authoring::validate::valid_local_identifier;
use registry_platform_yaml::Reader;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) use export::DocumentRefused;
pub(crate) use export::EXPORT_FORMAT;
#[cfg(test)]
pub(crate) use export::{EXPORT_API_VERSION, EXPORT_KIND};
pub(crate) use files::ProjectLock;
use files::{
    artifact_path, authored_bound, digest, read, snapshot, write, Contents, JOURNAL_PATH,
    MAX_FILE_BYTES, MAX_JOURNAL_BYTES, MAX_STATE_BYTES, STATE_PATH,
};
use resolution::{decode_resolution_file, MAX_ARTIFACTS};
#[cfg(feature = "schema")]
pub(crate) use resolution::{
    resolution_schema, RESOLUTION_API_VERSION, RESOLUTION_KIND, RESOLUTION_SCHEMA_ID,
};
pub(crate) use resolution::{Resolution, RESOLUTION_FORMAT};

/// The largest file `evidencectl check --file` reads: the importer's own
/// largest file, the transaction journal.
pub(crate) const MAX_CHECKED_FILE_BYTES: u64 = MAX_JOURNAL_BYTES;

const MANIFEST_FILE: &str = "source-export.json";
const MAX_EXPORT_BYTES: usize = 16 * 1024 * 1024;

/// The same export set and explicit resolutions are usable for a read-only
/// comparison and for accepting the resulting candidate.
#[derive(Debug, Args)]
pub(crate) struct ImportArgs {
    /// Complete local export directories; pass shared owners together.
    #[arg(required = true, num_args = 1..)]
    pub exports: Vec<PathBuf>,
    /// Editable Evidence project directory.
    #[arg(long, default_value = ".")]
    pub project: PathBuf,
    /// Closed versioned file choosing keep, adopt, or an explicitly resolved file.
    #[arg(long)]
    pub resolutions: Option<PathBuf>,
    /// Complete target used by the compiler to compare actual question revisions.
    ///
    /// Comparing revisions compiles the exports named on the command line, so
    /// the adapter of an export that has not been accepted yet runs against its
    /// fixtures during the comparison.
    #[arg(long)]
    pub target: Option<PathBuf>,
    #[arg(long, requires = "target")]
    pub previous_target: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub(crate) struct DetachArgs {
    /// Installed source to fork into ordinary maintained authored files.
    pub source_id: String,
    #[arg(long, default_value = ".")]
    pub project: PathBuf,
}

/// The `apiVersion` and `kind` of the baseline `evidencectl source import`
/// keeps in `.evidence/source-imports/state.json`.
pub(crate) const STATE_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/source-import-state/v1alpha1";
pub(crate) const STATE_KIND: &str = "EvidenceSourceImportState";
/// The `apiVersion` and `kind` of the transaction journal kept in
/// `.evidence/source-imports/transaction.json` while an import is applied.
pub(crate) const JOURNAL_API_VERSION: &str =
    "id.registrystack.org/formats/evidence/source-import-journal/v1alpha1";
pub(crate) const JOURNAL_KIND: &str = "EvidenceSourceImportJournal";
/// Refusals for a file an earlier evidencectl wrote without the envelope. The
/// file is left as it is, so that evidencectl can still finish its work.
const STATE_EARLIER: &str = "the source-import baseline in .evidence/source-imports/state.json was written by an earlier evidencectl; keep it for inspection, delete .evidence/source-imports, and run evidencectl source import again";
const JOURNAL_EARLIER: &str = "the source-import transaction journal in .evidence/source-imports/transaction.json was written by an earlier evidencectl; run evidencectl source import with that evidencectl to finish or roll back the transaction, then rerun it";

/// Refuse a file that does not open with the expected `apiVersion` and
/// `kind`, naming the fix. Both files embed project content beyond the
/// shared reader's document bound, so the envelope is checked here.
pub(crate) fn require_envelope(
    text: &str,
    api_version: &str,
    kind: &str,
    earlier: &str,
) -> Result<()> {
    let document: serde_json::Value =
        serde_json::from_str(text).context("the file is not valid JSON")?;
    if document["apiVersion"] != api_version || document["kind"] != kind {
        bail!("{earlier}");
    }
    Ok(())
}

/// The manifest as the source-import baseline records it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ExportManifest {
    source_id: String,
    provenance: BTreeMap<String, String>,
    artifacts: Vec<ExportArtifact>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct ExportArtifact {
    path: String,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct InstalledExport {
    manifest: ExportManifest,
    /// The actual last upstream bytes, independent of accepted customization.
    upstream: BTreeMap<String, String>,
    /// Deleted upstream artifacts intentionally kept locally retain their last
    /// upstream bytes and origin in this source's record.
    #[serde(default)]
    retained: BTreeMap<String, RetainedArtifact>,
    #[serde(default)]
    detached: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
struct RetainedArtifact {
    upstream: String,
    provenance: BTreeMap<String, String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct State {
    api_version: String,
    kind: String,
    imports: BTreeMap<String, InstalledExport>,
    /// Exact accepted local content, including keep/resolved choices. Current
    /// authored bytes may subsequently differ and are read anew for every plan.
    accepted: BTreeMap<String, Option<String>>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            api_version: STATE_API_VERSION.to_owned(),
            kind: STATE_KIND.to_owned(),
            imports: BTreeMap::new(),
            accepted: BTreeMap::new(),
        }
    }
}

pub(crate) fn read_resolutions(path: Option<&Path>) -> Result<BTreeMap<String, Resolution>> {
    let Some(path) = path else {
        return Ok(BTreeMap::new());
    };
    let parent = files::plain_directory(
        path.parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("resolution file needs a UTF-8 name"))?;
    let content =
        read(&parent, name, MAX_FILE_BYTES)?.ok_or_else(|| anyhow!("resolution file is absent"))?;
    let mut resolutions =
        decode_resolution_file(&path.display().to_string(), content.text.as_bytes())?;
    for resolution in resolutions.artifacts.values_mut() {
        if let Resolution::File { path } = resolution {
            if !path.is_absolute() {
                *path = parent.join(&*path);
            }
        }
    }
    Ok(resolutions.artifacts)
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ImportReport {
    pub format_version: u32,
    pub sources: Vec<String>,
    pub changes: Vec<ArtifactChange>,
    pub conflicts: Vec<String>,
    pub affected_definitions: Vec<String>,
    pub provenance_changed: Vec<String>,
    pub no_op: bool,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ArtifactChange {
    pub path: String,
    /// add, change, delete, unchanged, customized, retained, or conflict.
    pub action: String,
    pub previous_sha256: Option<String>,
    pub current_sha256: Option<String>,
    pub next_sha256: Option<String>,
    pub accepted_sha256: Option<String>,
    pub previous_owners: Vec<String>,
    pub next_owners: Vec<String>,
    pub next_owner_sha256: BTreeMap<String, String>,
    pub resolution: Option<String>,
    pub reason: Option<String>,
}

/// A complete private candidate and the exact project snapshot it was based
/// on. Validation is supplied by the owning compiler, never by another digest
/// or evaluation implementation here.
pub(crate) struct Candidate {
    root: PathBuf,
    project: PathBuf,
    _temporary: tempfile::TempDir,
    before: BTreeMap<String, Contents>,
    after: BTreeMap<String, Contents>,
    state_before: Option<Contents>,
    state_after: Contents,
    report: ImportReport,
    validated: bool,
}

impl Candidate {
    pub(crate) fn project(&self) -> &Path {
        &self.project
    }
    pub(crate) fn report(&self) -> &ImportReport {
        &self.report
    }

    pub(crate) fn validate(&mut self, validate: impl FnOnce(&Path) -> Result<()>) -> Result<()> {
        if !self.report.conflicts.is_empty() {
            bail!("source candidate has unresolved conflicts; choose keep, adopt, or an explicit resolved file");
        }
        validate(self.project())?;
        // The validation hook must inspect this candidate, not quietly edit it.
        if snapshot(self.project())? != self.after {
            bail!("source candidate changed during validation; prepare and validate it again");
        }
        self.validated = true;
        Ok(())
    }

    pub(crate) fn apply(self, lock: &ProjectLock) -> Result<()> {
        if !self.validated {
            bail!("source candidate must pass complete compiler validation before application");
        }
        if self.root != lock.root
            || snapshot(&lock.root)? != self.before
            || read(&lock.root, STATE_PATH, MAX_STATE_BYTES)? != self.state_before
        {
            bail!("authored project changed since source comparison; prepare and validate a fresh candidate");
        }
        if self.report.no_op {
            return Ok(());
        }
        let mut operations = Vec::new();
        for path in self
            .before
            .keys()
            .chain(self.after.keys())
            .collect::<BTreeSet<_>>()
        {
            if self.before.get(path) != self.after.get(path) {
                transaction_artifact_path(path)?;
                operations.push(Operation {
                    path: path.clone(),
                    before: self.before.get(path).cloned(),
                    after: self.after.get(path).cloned(),
                });
            }
        }
        operations.push(Operation {
            path: STATE_PATH.to_owned(),
            before: self.state_before,
            after: Some(self.state_after),
        });
        transact(lock, operations)
    }
}

pub(crate) fn prepare(
    lock: &ProjectLock,
    exports: &[PathBuf],
    resolutions: &BTreeMap<String, Resolution>,
) -> Result<Candidate> {
    if exports.is_empty() || exports.len() > 64 {
        bail!("source import requires between 1 and 64 complete local export directories");
    }
    let state_before = read(&lock.root, STATE_PATH, MAX_STATE_BYTES)?;
    let previous = parse_state(state_before.as_ref())?;
    let mut next = previous.clone();
    let mut requested = BTreeSet::new();
    let mut provenance_changed = Vec::new();
    for directory in exports {
        let mut export = load_export(directory)?;
        let id = export.manifest.source_id.clone();
        if !requested.insert(id.clone()) {
            bail!("an export sourceId appears more than once in the candidate set");
        }
        if let Some(installed) = previous.imports.get(&id) {
            if installed.detached {
                bail!("source `{id}` is detached; retain its authored fork or use a distinct sourceId");
            }
            export.retained = installed.retained.clone();
        }
        if previous
            .imports
            .get(&id)
            .map(|record| &record.manifest.provenance)
            != Some(&export.manifest.provenance)
        {
            provenance_changed.push(id.clone());
        }
        next.imports.insert(id, export);
    }
    if next.imports.len() > 64 {
        bail!("a project may track at most 64 source exports");
    }
    let old_owners = owners(&previous);
    let next_owners = owners(&next);
    let before = snapshot(&lock.root)?;
    let mut after = before.clone();
    let paths: BTreeSet<String> = old_owners
        .keys()
        .chain(next_owners.keys())
        .cloned()
        .collect();
    if resolutions.keys().any(|path| !paths.contains(path)) {
        bail!("resolution names an artifact outside the installed and candidate export set");
    }
    let mut changes = Vec::new();
    let mut conflicts = Vec::new();
    for path in paths {
        let old_owner_ids = old_owners.get(&path).cloned().unwrap_or_default();
        let next_owner_ids = next_owners.get(&path).cloned().unwrap_or_default();
        let old = consistent_upstream(&previous, &path, &old_owner_ids)?;
        let upstreams = upstream_variants(&next, &path, &next_owner_ids);
        let next_owner_sha256 = next_owner_ids
            .iter()
            .map(|owner| {
                (
                    owner.clone(),
                    digest(next.imports[owner].upstream[&path].as_bytes()),
                )
            })
            .collect();
        let current = current_artifact(&before, &previous, &path)?;
        if upstreams.len() > 1 {
            conflicts.push(path.clone());
            changes.push(ArtifactChange {
                path,
                action: "conflict".to_owned(),
                previous_sha256: hash(&old),
                current_sha256: hash(&current),
                next_sha256: None,
                accepted_sha256: hash(&current),
                previous_owners: old_owner_ids.into_iter().collect(),
                next_owners: next_owner_ids.into_iter().collect(),
                next_owner_sha256,
                resolution: None,
                reason: Some(
                    "shared owners export different bytes; update every affected owner together"
                        .to_owned(),
                ),
            });
            continue;
        }
        let upstream = upstreams.into_iter().next();
        let collision =
            old.is_none() && current.is_some() && !previous.accepted.contains_key(&path);
        let retained_by_fork = previous.imports.values().any(|record| {
            (record.detached && record.upstream.contains_key(&path))
                || record.retained.contains_key(&path)
        });
        let conflicting = collision
            || (old != upstream && current != old && current != upstream)
            || (retained_by_fork && current != upstream && old != upstream);
        let resolution = resolutions.get(&path);
        let (accepted, resolution_name) = match resolution {
            Some(Resolution::Keep {}) => (current.clone(), Some("keep".to_owned())),
            Some(Resolution::Adopt {}) => (upstream.clone(), Some("adopt".to_owned())),
            Some(Resolution::File { path }) => {
                (Some(read_resolution(path)?), Some("file".to_owned()))
            }
            None if conflicting => {
                conflicts.push(path.clone());
                (current.clone(), None)
            }
            None if old == upstream => (current.clone(), None),
            None => (upstream.clone(), None),
        };
        if is_virtual_fragment(&path) {
            after.remove(&path);
        } else if let Some(text) = &accepted {
            after.insert(
                path.clone(),
                Contents {
                    text: text.clone(),
                    mode: before.get(&path).map_or(0o600, |content| content.mode),
                },
            );
        } else {
            after.remove(&path);
        }
        let action = if conflicting && resolution.is_none() {
            "conflict"
        } else if current == accepted && accepted != upstream {
            "customized"
        } else {
            change_kind(&current, &accepted)
        };
        changes.push(ArtifactChange {
            path: path.clone(), action: action.to_owned(), previous_sha256: hash(&old), current_sha256: hash(&current), next_sha256: hash(&upstream), accepted_sha256: hash(&accepted),
            previous_owners: old_owner_ids.iter().cloned().collect(), next_owners: next_owner_ids.iter().cloned().collect(), next_owner_sha256, resolution: resolution_name,
            reason: if collision { Some("destination already contains an authored artifact; explicitly keep or adopt ownership".to_owned()) }
                else if retained_by_fork && conflicting { Some("a detached source or retained authored artifact still uses this path; explicitly review its resolution".to_owned()) }
                else { None },
        });
        next.accepted.insert(path.clone(), accepted.clone());
        if collision && matches!(resolution, Some(Resolution::Keep {})) {
            for id in &next_owner_ids {
                if let Some(text) = &upstream {
                    let record = next.imports.get_mut(id).expect("candidate owner exists");
                    record.retained.insert(
                        path.clone(),
                        RetainedArtifact {
                            upstream: text.clone(),
                            provenance: record.manifest.provenance.clone(),
                        },
                    );
                }
            }
        }
        if matches!(resolution, Some(Resolution::Adopt {})) {
            for id in &next_owner_ids {
                next.imports
                    .get_mut(id)
                    .expect("candidate owner exists")
                    .retained
                    .remove(&path);
            }
        }
        for id in &old_owner_ids {
            let record = next
                .imports
                .get_mut(id)
                .expect("installed owners remain in state");
            if !record.upstream.contains_key(&path) && accepted.is_some() {
                if let Some(old) = &old {
                    record.retained.insert(
                        path.clone(),
                        RetainedArtifact {
                            upstream: old.clone(),
                            provenance: previous.imports[id].manifest.provenance.clone(),
                        },
                    );
                }
            }
        }
    }
    merge_normalized_fragments(&before, &mut after, &previous, &next)?;
    // Keep a formerly generated artifact if another ordinary authored document
    // still names it. This conservative check never rewrites that document.
    loop {
        let mut retained_any = false;
        for change in &mut changes {
            if change.action != "delete" || !has_reference(&after, &change.path)? {
                continue;
            }
            retained_any = true;
            let content = before
                .get(&change.path)
                .expect("a deletion had current content")
                .clone();
            next.accepted
                .insert(change.path.clone(), Some(content.text.clone()));
            after.insert(change.path.clone(), content);
            change.action = "retained".to_owned();
            change.accepted_sha256 = change.current_sha256.clone();
            change.reason = Some("an authored reference still needs this artifact".to_owned());
            for owner in &change.previous_owners {
                if let Some(old) = previous.imports[owner].upstream.get(&change.path) {
                    next.imports
                        .get_mut(owner)
                        .expect("owner remains recorded")
                        .retained
                        .insert(
                            change.path.clone(),
                            RetainedArtifact {
                                upstream: old.clone(),
                                provenance: previous.imports[owner].manifest.provenance.clone(),
                            },
                        );
                }
            }
        }
        if !retained_any {
            break;
        }
    }
    let state_after = encode_state(&next)?;
    let no_op = before == after
        && conflicts.is_empty()
        && provenance_changed.is_empty()
        && previous.imports.keys().eq(next.imports.keys())
        && changes.iter().all(|change| {
            change.previous_sha256 == change.next_sha256
                && change.current_sha256 == change.accepted_sha256
                && change.resolution.is_none()
        });
    let affected_definitions = affected_definitions(&before, &after)?;
    let temporary_root = fs::canonicalize(std::env::temp_dir())
        .context("resolving private source candidate temporary parent")?;
    let temporary = tempfile::Builder::new()
        .prefix("evidence-source-candidate-")
        .tempdir_in(&temporary_root)?;
    let project =
        fs::canonicalize(temporary.path()).context("resolving private source candidate project")?;
    for (path, content) in &after {
        write(&project, path, Some(content))?;
    }
    Ok(Candidate {
        root: lock.root.clone(),
        project,
        _temporary: temporary,
        before,
        after,
        state_before,
        state_after,
        report: ImportReport {
            format_version: 1,
            sources: requested.into_iter().collect(),
            changes,
            conflicts,
            affected_definitions,
            provenance_changed,
            no_op,
        },
        validated: false,
    })
}

fn current_artifact(
    snapshot: &BTreeMap<String, Contents>,
    previous: &State,
    path: &str,
) -> Result<Option<String>> {
    if !is_virtual_fragment(path) {
        return Ok(snapshot.get(path).map(|content| content.text.clone()));
    }
    let template = previous
        .imports
        .values()
        .find_map(|installed| installed.upstream.get(path));
    let Some(template) = template else {
        return Ok(None);
    };
    let Some(project) = snapshot.get(registry_evidence_authoring::project::PROJECT_FILE) else {
        return Ok(None);
    };
    let decoded = registry_evidence_authoring::project::read_project(
        registry_evidence_authoring::project::PROJECT_FILE,
        project.text.as_bytes(),
    )?;
    let template: Value = serde_json::from_str(template)?;
    if let Some(selector_id) = path
        .strip_prefix("selector-fragments/")
        .and_then(|name| name.strip_suffix(".json"))
    {
        return Ok(decoded
            .value
            .selector_profiles
            .iter()
            .find_map(|(id, profile)| (id.as_str() == selector_id).then_some(profile))
            .map(serde_json::to_value)
            .transpose()?
            .as_ref()
            .map(serde_json::to_string_pretty)
            .transpose()?);
    }
    let source_id = template["sourceId"]
        .as_str()
        .context("normalized source fragment sourceId")?;
    let Some(source) = decoded
        .value
        .sources
        .iter()
        .find_map(|(id, source)| (id.as_str() == source_id).then_some(source))
    else {
        return Ok(None);
    };
    // Virtual fragments in import state retain their existing key.
    let function_ids = template["functions"]
        .as_array()
        .context("normalized Derivations")?
        .iter()
        .filter_map(|function| function["id"].as_str())
        .collect::<BTreeSet<_>>();
    // A Source fragment lists its Derivations as declarations that carry their
    // id; the project keys the same declarations by that id.
    let functions = decoded
        .value
        .functions
        .iter()
        .filter(|(id, _)| function_ids.contains(id.as_str()))
        .map(|(id, function)| {
            let mut value = serde_json::to_value(function)?;
            value
                .as_object_mut()
                .context("a Derivation declaration is an object")?
                .insert("id".to_owned(), json!(id));
            Ok(value)
        })
        .collect::<Result<Vec<_>>>()?;
    let fragment = json!({
        "functions":functions,
        "sourceId":source_id,
        "source":source
    });
    Ok(Some(serde_json::to_string_pretty(&fragment)?))
}

fn is_virtual_fragment(path: &str) -> bool {
    path.starts_with("source-fragments/") || path.starts_with("selector-fragments/")
}

fn merge_normalized_fragments(
    before: &BTreeMap<String, Contents>,
    after: &mut BTreeMap<String, Contents>,
    previous: &State,
    next: &State,
) -> Result<()> {
    let file = registry_evidence_authoring::project::PROJECT_FILE;
    let current = after
        .get(file)
        .or_else(|| before.get(file))
        .context("source import requires evidence.yaml")?;
    let decoded =
        registry_evidence_authoring::project::read_project(file, current.text.as_bytes())?;
    let document = decoded.document;
    let value = serde_json::to_value(decoded.value)?;
    let mut selectors = value["lookups"]
        .as_object()
        .context("EvidenceProject lookups")?
        .clone();
    let mut functions = value["derivations"]
        .as_object()
        .context("EvidenceProject derivations")?
        .clone();
    let mut sources = value["sources"]
        .as_object()
        .context("EvidenceProject Sources")?
        .clone();
    for installed in previous
        .imports
        .values()
        .filter(|installed| !installed.detached)
    {
        for (path, text) in &installed.upstream {
            if let Some(id) = path
                .strip_prefix("selector-fragments/")
                .and_then(|name| name.strip_suffix(".json"))
            {
                selectors.remove(id);
                continue;
            }
            if path.starts_with("source-fragments/") {
                let fragment: Value = serde_json::from_str(text)?;
                let ids = fragment["functions"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|function| function["id"].as_str())
                    .collect::<BTreeSet<_>>();
                functions.retain(|id, _| !ids.contains(id.as_str()));
                if let Some(id) = fragment["sourceId"].as_str() {
                    sources.remove(id);
                }
            }
        }
    }
    for installed in next
        .imports
        .values()
        .filter(|installed| !installed.detached)
    {
        for path in installed
            .upstream
            .keys()
            .filter(|path| is_virtual_fragment(path))
        {
            let Some(text) = next.accepted.get(path).and_then(Option::as_ref) else {
                continue;
            };
            if let Some(id) = path
                .strip_prefix("selector-fragments/")
                .and_then(|name| name.strip_suffix(".json"))
            {
                selectors.insert(id.to_owned(), serde_json::from_str(text)?);
                continue;
            }
            let fragment: Value = serde_json::from_str(text)?;
            let source_id = fragment["sourceId"]
                .as_str()
                .context("normalized sourceId")?;
            for function in fragment["functions"]
                .as_array()
                .context("normalized Derivations")?
            {
                let mut function = function
                    .as_object()
                    .context("a fragment Derivation is an object")?
                    .clone();
                let id = function
                    .remove("id")
                    .and_then(|id| id.as_str().map(str::to_owned))
                    .context("a fragment Derivation names its id")?;
                // `derivations` holds the project's own Derivations and those of
                // the fragments merged so far; a repeated id would replace one.
                if functions.contains_key(&id) {
                    bail!(
                        "source `{source_id}` declares Derivation `{id}`, which the project or another imported source already declares; give each Derivation a distinct id"
                    );
                }
                functions.insert(id, Value::Object(function));
            }
            sources.insert(source_id.to_owned(), fragment["source"].clone());
        }
    }
    let replacements = [
        ("/lookups", Value::Object(selectors)),
        ("/derivations", Value::Object(functions)),
        ("/sources", Value::Object(sources)),
    ];
    if replacements
        .iter()
        .all(|(pointer, replacement)| value.pointer(pointer) == Some(replacement))
    {
        return Ok(());
    }
    let text = replace_project_sections(
        &current.text,
        &document,
        replacements
            .each_ref()
            .map(|(pointer, value)| (*pointer, value)),
    )?;
    registry_evidence_authoring::project::read_project(file, text.as_bytes())?;
    after.insert(
        file.to_owned(),
        Contents {
            text,
            mode: current.mode,
        },
    );
    Ok(())
}

/// Replace only the three collections owned by source import. The project
/// reader locates the collections, so AssertionDefinitions and their
/// surrounding comments remain byte-for-byte authored text. Comments inside
/// a changed import-owned collection are canonicalized with that collection.
fn replace_project_sections<const N: usize>(
    original: &str,
    document: &registry_platform_yaml::Document,
    replacements: [(&str, &Value); N],
) -> Result<String> {
    let root_start = byte_offset(original, document.root().span.start)?;
    let flow_project = original.as_bytes().get(root_start) == Some(&b'{');
    let mut edits = replacements
        .into_iter()
        .map(|(pointer, value)| {
            let value_span = document
                .span_of(pointer)
                .with_context(|| format!("EvidenceProject is missing {pointer}"))?;
            let value_start = byte_offset(original, value_span.start)?;
            let mut end = byte_offset(original, value_span.end)?;
            let flow_mapping = original.as_bytes().get(value_start) == Some(&b'{');
            if flow_mapping {
                end = flow_mapping_end(original, value_start, end, flow_project);
            }
            if flow_project {
                return Ok((value_start, end, serde_json::to_string(value)?));
            }

            let key_span = document
                .key_span_of(pointer)
                .with_context(|| format!("EvidenceProject is missing the key for {pointer}"))?;
            let start = byte_offset(original, key_span.start)?;
            let key_end = byte_offset(original, key_span.end)?;
            let key_indent = key_span.start.column.saturating_sub(1);
            if flow_mapping {
                if original[end..].starts_with("\r\n") {
                    end += 2;
                } else if original[end..].starts_with('\n') {
                    end += 1;
                }
            } else {
                end = trailing_boundary_start(original, start, end, key_indent);
            }

            let mut replacement = format!("{}:", &original[start..key_end]);
            if value.as_object().is_some_and(serde_json::Map::is_empty) {
                replacement.push_str(" {}\n");
            } else {
                replacement.push('\n');
                let indent = " ".repeat(key_indent + 2);
                for line in crate::authored::to_indented_yaml(value)?.split_inclusive('\n') {
                    replacement.push_str(&indent);
                    replacement.push_str(line);
                }
            }
            Ok((start, end, replacement))
        })
        .collect::<Result<Vec<_>>>()?;
    edits.sort_by_key(|(start, _, _)| std::cmp::Reverse(*start));
    let mut text = original.to_owned();
    for (start, end, replacement) in edits {
        text.replace_range(start..end, &replacement);
    }
    Ok(text)
}

/// A flow mapping with a trailing comma may have its reader span end at
/// that comma's token, including an inline comment. In a flow project an
/// adjoining brace can close either this mapping or its parent. Reuse the
/// reader to tell whether the span already holds a complete mapping.
fn flow_mapping_end(original: &str, start: usize, end: usize, flow_project: bool) -> usize {
    if flow_project
        && original[..end].ends_with('}')
        && registry_platform_yaml::Reader::new("evidence.yaml")
            .scan(&original.as_bytes()[start..end])
            .is_ok()
    {
        return end;
    }
    let mut rest = &original[end..];
    loop {
        rest = rest.trim_start_matches([' ', '\t', '\r', '\n']);
        if !rest.starts_with('#') {
            break;
        }
        let Some((_, following)) = rest.split_once('\n') else {
            return end;
        };
        rest = following;
    }
    if rest.starts_with('}') {
        original.len() - rest.len() + 1
    } else {
        end
    }
}

/// A collection span may include blank lines or comments before the next
/// mapping member. Keep those authored boundaries when replacing the owned
/// collection. Comments indented inside the collection remain owned by it.
fn trailing_boundary_start(text: &str, start: usize, end: usize, key_indent: usize) -> usize {
    let mut boundary = end;
    let mut offset = start;
    let mut lines = Vec::new();
    for line in text[start..end].split_inclusive('\n') {
        lines.push((offset, line));
        offset += line.len();
    }
    for (line_start, line) in lines.into_iter().rev() {
        let body = line.trim_end_matches(['\r', '\n']);
        if body.trim().is_empty() {
            boundary = line_start;
            continue;
        }
        let content = body.trim_start_matches(' ');
        let indent = body.len() - content.len();
        if indent <= key_indent && content.starts_with('#') {
            boundary = line_start;
            continue;
        }
        break;
    }
    boundary
}

fn byte_offset(text: &str, position: registry_platform_yaml::Position) -> Result<usize> {
    let line_start = if position.line == 1 {
        0
    } else {
        text.match_indices('\n')
            .nth(position.line - 2)
            .map(|(offset, _)| offset + 1)
            .context("EvidenceProject source span line is outside the document")?
    };
    let rest = &text[line_start..];
    let line = rest.split_once('\n').map_or(rest, |(line, _)| line);
    let column = position.column.saturating_sub(1);
    let byte_in_line = line
        .char_indices()
        .nth(column)
        .map_or(line.len(), |(offset, _)| offset);
    Ok(line_start + byte_in_line)
}

/// Forking changes only ownership state. Files and their import provenance are
/// retained, and future source updates explicitly refuse this source identity.
pub(crate) fn detach(lock: &ProjectLock, source_id: &str) -> Result<()> {
    let before = read(&lock.root, STATE_PATH, MAX_STATE_BYTES)?;
    let mut state = parse_state(before.as_ref())?;
    let installed = state
        .imports
        .get_mut(source_id)
        .ok_or_else(|| anyhow!("source `{source_id}` has no imported baseline"))?;
    if installed.detached {
        return Ok(());
    }
    installed.detached = true;
    for path in installed.upstream.keys().chain(installed.retained.keys()) {
        state.accepted.insert(
            path.clone(),
            read(&lock.root, path, MAX_FILE_BYTES)?.map(|content| content.text),
        );
    }
    transact(
        lock,
        vec![Operation {
            path: STATE_PATH.to_owned(),
            before,
            after: Some(encode_state(&state)?),
        }],
    )
}

fn load_export(directory: &Path) -> Result<InstalledExport> {
    let root = files::plain_directory(directory)?;
    let content = read(&root, MANIFEST_FILE, MAX_FILE_BYTES)?
        .ok_or_else(|| anyhow!("local export is missing source-export.json"))?;
    let document = export::read_export_manifest(
        &directory.join(MANIFEST_FILE).display().to_string(),
        content.text.as_bytes(),
    )?;
    let mut manifest = ExportManifest {
        source_id: document.source_id,
        provenance: document.provenance,
        artifacts: document
            .artifacts
            .into_iter()
            .map(|artifact| ExportArtifact {
                path: artifact.path,
                sha256: artifact.digest.hex().to_owned(),
            })
            .collect(),
    };
    if !valid_local_identifier(&manifest.source_id) {
        bail!("source export requires a stable lowercase sourceId");
    }
    if manifest.provenance.is_empty()
        || manifest.provenance.len() > 32
        || manifest.provenance.iter().any(|(key, value)| {
            key.is_empty()
                || key.len() > 64
                || value.is_empty()
                || value.len() > 2048
                || key.chars().chain(value.chars()).any(char::is_control)
        })
    {
        bail!("export provenance must be a bounded map of nonempty printable strings");
    }
    if manifest.artifacts.is_empty() || manifest.artifacts.len() > MAX_ARTIFACTS {
        bail!("a source export must inventory between 1 and 256 artifacts");
    }
    manifest
        .artifacts
        .sort_by(|left, right| left.path.cmp(&right.path));
    let mut upstream = BTreeMap::new();
    let mut bytes = 0;
    for artifact in &manifest.artifacts {
        artifact_path(&artifact.path)?;
        let content = read(&root, &artifact.path, MAX_FILE_BYTES)?
            .ok_or_else(|| anyhow!("export inventory artifact is absent: {}", artifact.path))?;
        bytes += content.text.len();
        if bytes > MAX_EXPORT_BYTES {
            bail!("source export exceeds its 16 MiB artifact bound");
        }
        if digest(content.text.as_bytes()) != artifact.sha256 {
            bail!(
                "export artifact checksum does not match its inventory: {}",
                artifact.path
            );
        }
        if artifact.path.ends_with(".yaml") {
            let value = yaml_artifact(&artifact.path, &content.text)
                .context("export artifact is not YAML or JSON")?;
            if !value.is_object() {
                bail!("export source, selector, and schema artifacts must be objects");
            }
        }
        if upstream
            .insert(artifact.path.clone(), content.text)
            .is_some()
        {
            bail!("export inventory contains a duplicate artifact path");
        }
    }
    if !upstream.contains_key(&format!("sources/{}.yaml", manifest.source_id))
        || upstream
            .keys()
            .filter(|path| path.starts_with("sources/"))
            .count()
            != 1
    {
        bail!(
            "one export must inventory exactly sources/<sourceId>.yaml and its auxiliary artifacts"
        );
    }
    upstream = export::normalize_artifacts(&manifest.source_id, &upstream)?;
    manifest.artifacts = upstream
        .iter()
        .map(|(path, text)| ExportArtifact {
            path: path.clone(),
            sha256: digest(text.as_bytes()),
        })
        .collect();
    Ok(InstalledExport {
        manifest,
        upstream,
        retained: BTreeMap::new(),
        detached: false,
    })
}

fn parse_state(content: Option<&Contents>) -> Result<State> {
    let Some(content) = content else {
        return Ok(State::default());
    };
    require_envelope(&content.text, STATE_API_VERSION, STATE_KIND, STATE_EARLIER)?;
    let state: State =
        serde_json::from_str(&content.text).context("parsing the source-import baseline")?;
    if state.imports.len() > 64 {
        bail!("source-import baseline exceeds its bound");
    }
    for (id, installed) in &state.imports {
        if id != &installed.manifest.source_id || !valid_local_identifier(id) {
            bail!("source-import baseline has inconsistent source identity");
        }
        for path in installed.upstream.keys().chain(installed.retained.keys()) {
            artifact_path(path)?;
        }
        for artifact in &installed.manifest.artifacts {
            let text = installed
                .upstream
                .get(&artifact.path)
                .ok_or_else(|| anyhow!("source-import baseline is missing upstream content"))?;
            if digest(text.as_bytes()) != artifact.sha256 {
                bail!("source-import baseline upstream checksum is inconsistent");
            }
        }
    }
    for path in state.accepted.keys() {
        artifact_path(path)?;
    }
    Ok(state)
}

fn encode_state(state: &State) -> Result<Contents> {
    let text = serde_json::to_string_pretty(state)? + "\n";
    if text.len() as u64 > MAX_STATE_BYTES {
        bail!("source-import baseline exceeds its byte bound");
    }
    Ok(Contents { text, mode: 0o600 })
}

fn owners(state: &State) -> BTreeMap<String, BTreeSet<String>> {
    let mut owners: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for (id, installed) in &state.imports {
        if !installed.detached {
            for path in installed.upstream.keys() {
                owners.entry(path.clone()).or_default().insert(id.clone());
            }
        }
    }
    owners
}

fn upstream_variants(state: &State, path: &str, owners: &BTreeSet<String>) -> BTreeSet<String> {
    owners
        .iter()
        .map(|owner| state.imports[owner].upstream[path].clone())
        .collect()
}

fn consistent_upstream(
    state: &State,
    path: &str,
    owners: &BTreeSet<String>,
) -> Result<Option<String>> {
    let variants = upstream_variants(state, path, owners);
    if variants.len() > 1 {
        bail!("installed shared source artifact baseline is inconsistent");
    }
    Ok(variants.into_iter().next())
}

fn read_resolution(path: &Path) -> Result<String> {
    let parent = files::plain_directory(
        path.parent()
            .filter(|path| !path.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new(".")),
    )?;
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| anyhow!("resolved file needs a UTF-8 name"))?;
    Ok(read(&parent, name, MAX_FILE_BYTES)?
        .ok_or_else(|| anyhow!("explicitly resolved file is absent"))?
        .text)
}

fn hash(text: &Option<String>) -> Option<String> {
    text.as_ref().map(|text| digest(text.as_bytes()))
}
fn change_kind(before: &Option<String>, after: &Option<String>) -> &'static str {
    if before == after {
        "unchanged"
    } else if before.is_none() {
        "add"
    } else if after.is_none() {
        "delete"
    } else {
        "change"
    }
}

/// One exported YAML artifact as a JSON value, read through the shared
/// reader's YAML subset. The Evidence authoring checks own the artifact's
/// format; this reads only its tree, to follow references.
fn yaml_artifact(path: &str, text: &str) -> Result<Value> {
    match Reader::new(path).scan(text.as_bytes()) {
        Ok(Some(node)) => Ok(node.to_json_value()),
        Ok(None) => Ok(Value::Null),
        Err(report) => bail!(
            "{path} is outside the YAML subset; correct it as the diagnostics say:\n{}",
            report.render_human()
        ),
    }
}

fn references(value: &Value, path: &str, stem: &str) -> bool {
    match value {
        Value::String(value) => value == path || value == stem,
        Value::Array(values) => values.iter().any(|value| references(value, path, stem)),
        Value::Object(values) => values.values().any(|value| references(value, path, stem)),
        _ => false,
    }
}

fn has_reference(artifacts: &BTreeMap<String, Contents>, path: &str) -> Result<bool> {
    let stem = Path::new(path)
        .file_stem()
        .and_then(|stem| stem.to_str())
        .unwrap_or(path);
    for (name, content) in artifacts {
        if name != path && name.ends_with(".yaml") {
            let value = yaml_artifact(name, &content.text)
                .with_context(|| format!("reading authored references in {name}"))?;
            if references(&value, path, stem) {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

fn affected_definitions(
    before: &BTreeMap<String, Contents>,
    after: &BTreeMap<String, Contents>,
) -> Result<Vec<String>> {
    let read = |snapshot: &BTreeMap<String, Contents>| -> Result<_> {
        let text = snapshot
            .get(registry_evidence_authoring::project::PROJECT_FILE)
            .context("source import requires evidence.yaml")?;
        Ok(registry_evidence_authoring::project::read_project(
            registry_evidence_authoring::project::PROJECT_FILE,
            text.text.as_bytes(),
        )?
        .value)
    };
    let before_project = read(before)?;
    let after_project = read(after)?;
    let ids = before_project
        .assertion_definitions
        .keys()
        .chain(after_project.assertion_definitions.keys())
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    let signature = |project: &registry_evidence_authoring::project::EvidenceProject,
                     snapshot: &BTreeMap<String, Contents>,
                     id: &str|
     -> Result<Option<Value>> {
        let Some(dependency) =
            registry_evidence_authoring::compile::definition_dependencies(project, id)
        else {
            return Ok(None);
        };
        let assets = dependency["functions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|function| function["source"].as_str())
            .filter_map(|path| snapshot.get(path).map(|contents| (path, &contents.text)))
            .collect::<BTreeMap<_, _>>();
        let mut pack_assets = BTreeMap::new();
        for source in dependency["sources"]
            .as_object()
            .into_iter()
            .flat_map(|sources| sources.values())
        {
            let pack_id = source["pack"]["id"]
                .as_str()
                .context("definition dependency Source requires a pack id")?;
            let pack_version = source["pack"]["version"]
                .as_str()
                .context("definition dependency Source requires a pack version")?;
            let pack_root = format!("adapter-packs/{pack_id}");
            let pack_path = format!("{pack_root}/pack.yaml");
            let pack_text = snapshot
                .get(&pack_path)
                .with_context(|| format!("definition dependency is missing {pack_path}"))?;
            let pack = export::decode_adapter_pack(&pack_path, &pack_text.text)?;
            if pack.id.as_str() != pack_id || pack.version != pack_version {
                bail!("definition dependency Source and Adapter pack identity must agree");
            }
            pack_assets.insert(pack_path, &pack_text.text);
            let mut pins = BTreeMap::new();
            for reference in pack.pinned_files() {
                if let Some(existing) =
                    pins.insert(reference.path.as_str(), reference.digest.as_str())
                {
                    if existing != reference.digest.as_str() {
                        bail!("definition dependency Adapter pack has conflicting artifact pins");
                    }
                }
                let path = format!("{pack_root}/{}", reference.path);
                let contents = snapshot
                    .get(&path)
                    .with_context(|| format!("definition dependency is missing {path}"))?;
                if digest(contents.text.as_bytes()) != reference.digest.hex() {
                    bail!(
                        "definition dependency pack artifact does not match its digest pin: {path}"
                    );
                }
                pack_assets.insert(path, &contents.text);
            }
        }
        Ok(Some(
            json!({"dependency":dependency,"functionAssets":assets,"packAssets":pack_assets}),
        ))
    };
    ids.into_iter()
        .filter_map(|id| {
            match (
                signature(&before_project, before, &id),
                signature(&after_project, after, &id),
            ) {
                (Ok(before), Ok(after)) => (before != after).then_some(Ok(id)),
                // A repaired pack may have no usable prior signature.
                // Conservatively include every such definition. The new
                // dependency closure must always be readable and pinned.
                (Err(_), Ok(_)) => Some(Ok(id)),
                (_, Err(error)) => Some(Err(error)),
            }
        })
        .collect()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Operation {
    path: String,
    before: Option<Contents>,
    after: Option<Contents>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Journal {
    api_version: String,
    kind: String,
    operations: Vec<Operation>,
}

fn transact(lock: &ProjectLock, operations: Vec<Operation>) -> Result<()> {
    for operation in &operations {
        if read(&lock.root, &operation.path, authored_bound(&operation.path))? != operation.before {
            bail!("source-import content precondition changed immediately before application");
        }
    }
    files::ensure_state_directory(&lock.root)?;
    let journal = Journal {
        api_version: JOURNAL_API_VERSION.to_owned(),
        kind: JOURNAL_KIND.to_owned(),
        operations,
    };
    let text = serde_json::to_string(&journal)?;
    if text.len() as u64 > MAX_JOURNAL_BYTES {
        bail!("source-import transaction exceeds its byte bound");
    }
    write(
        &lock.root,
        JOURNAL_PATH,
        Some(&Contents { text, mode: 0o600 }),
    )?;
    let result = (|| {
        for operation in &journal.operations {
            if read(&lock.root, &operation.path, authored_bound(&operation.path))?
                != operation.before
            {
                bail!("authored artifact changed during source application; recovery preserves the independent edit");
            }
            write(&lock.root, &operation.path, operation.after.as_ref())?;
        }
        for operation in &journal.operations {
            if read(&lock.root, &operation.path, authored_bound(&operation.path))?
                != operation.after
            {
                bail!("authored artifact changed before source application committed");
            }
        }
        // Imports can create the first sources/selectors/schemas/adapters
        // directory. Persist those root entries before committing their state.
        files::sync_directory(&lock.root)?;
        // Unlinking the durable journal is the commit point. Before it, recovery
        // rolls back every complete file replacement, including the baseline.
        fs::remove_file(lock.root.join(JOURNAL_PATH))?;
        files::sync_directory(&lock.root.join(".evidence/source-imports"))
    })();
    if let Err(error) = result {
        recover(lock).context("recovering an interrupted source-import transaction")?;
        return Err(error);
    }
    Ok(())
}

/// Read a transaction journal: its envelope, its shape and the paths it
/// names, without touching the project.
fn parse_journal(text: &str) -> Result<Journal> {
    require_envelope(text, JOURNAL_API_VERSION, JOURNAL_KIND, JOURNAL_EARLIER)?;
    let journal: Journal =
        serde_json::from_str(text).context("reading source-import recovery journal")?;
    if journal.operations.len() > files::MAX_PROJECT_FILES + 1 {
        bail!("source-import recovery journal exceeds its bound");
    }
    let mut paths = BTreeSet::new();
    for operation in &journal.operations {
        if operation.path != STATE_PATH {
            transaction_artifact_path(&operation.path)?;
        }
        if !paths.insert(&operation.path) {
            bail!("source-import recovery journal repeats an artifact");
        }
    }
    Ok(journal)
}

fn transaction_artifact_path(path: &str) -> Result<()> {
    if path == registry_evidence_authoring::project::PROJECT_FILE {
        return Ok(());
    }
    artifact_path(path)
}

/// Check a baseline file on its own. The error is static text.
pub(crate) fn check_state_file(text: &str) -> Result<()> {
    parse_state(Some(&Contents {
        text: text.to_owned(),
        mode: 0o600,
    }))
    .map(drop)
}

/// Check a transaction journal file on its own. The error is static text.
pub(crate) fn check_journal_file(text: &str) -> Result<()> {
    parse_journal(text).map(drop)
}

/// Check an export manifest on its own.
pub(crate) fn check_export_manifest(file: &str, bytes: &[u8]) -> Result<(), DocumentRefused> {
    export::read_export_manifest(file, bytes).map(drop)
}

/// Check a resolution file on its own.
pub(crate) fn check_resolution_file(file: &str, bytes: &[u8]) -> Result<(), DocumentRefused> {
    decode_resolution_file(file, bytes).map(drop)
}

fn recover(lock: &ProjectLock) -> Result<()> {
    if !files::validate_recovery_state(&lock.root)? {
        return Ok(());
    }
    let Some(content) = read(&lock.root, JOURNAL_PATH, MAX_JOURNAL_BYTES)? else {
        return Ok(());
    };
    let journal = parse_journal(&content.text)?;
    for operation in &journal.operations {
        let current = read(&lock.root, &operation.path, authored_bound(&operation.path))?;
        if current != operation.before && current != operation.after {
            bail!("source-import recovery found an independent edit to {}; preserve it, restore the recorded before or after content, and retry", operation.path);
        }
    }
    // Check the entire journal first. A conflict never causes partial rollback.
    for operation in journal.operations.iter().rev() {
        write(&lock.root, &operation.path, operation.before.as_ref())?;
    }
    fs::remove_file(lock.root.join(JOURNAL_PATH))?;
    files::sync_directory(&lock.root.join(".evidence/source-imports"))
}

#[cfg(test)]
mod tests;
