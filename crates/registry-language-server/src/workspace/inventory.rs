// SPDX-License-Identifier: Apache-2.0
//! The only view of project assets available to a reference walker.
//!
//! A capture owns its names. It cannot obtain a directory listing, marker,
//! file existence or source bytes from a similarly named checkout.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
};

use super::{
    project_ceiling_path, ParsedSources, ProjectFamily, MAX_DOCUMENT_BYTES,
    MAX_INDEXED_PROJECT_BYTES, MAX_INDEXED_PROJECT_DOCUMENTS,
};
use crate::{
    evidence, products,
    refs::ProjectIndex,
    safety::{plain_directory, secure_directory, secure_regular_file, SecureFileRead},
    ProductKind,
};

pub(crate) struct Inventory<'a> {
    pub(crate) entry: Option<PathBuf>,
    pub(crate) names: BTreeMap<PathBuf, bool>,
    pub(crate) exceeded: bool,
    pub(crate) unreadable: bool,
    /// A reference names a file that no capture may carry.
    pub(crate) withheld: bool,
    source: Source<'a>,
}

enum Source<'a> {
    Disk {
        root: &'a Path,
        directories: BTreeMap<PathBuf, Vec<PathBuf>>,
    },
    Snapshot,
    /// The names of an authoring capture, which admits only safe names.
    Capture,
}

impl<'a> Inventory<'a> {
    pub(crate) fn disk(root: &'a Path, entry: Option<PathBuf>) -> Self {
        Self {
            entry,
            names: BTreeMap::new(),
            exceeded: false,
            unreadable: false,
            withheld: false,
            source: Source::Disk {
                root,
                directories: BTreeMap::new(),
            },
        }
    }

    pub(crate) fn snapshot(entry: PathBuf, names: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            entry: Some(entry),
            names: names.into_iter().map(|path| (path, true)).collect(),
            exceeded: false,
            unreadable: false,
            withheld: false,
            source: Source::Snapshot,
        }
    }

    fn capture(entry: PathBuf, names: impl IntoIterator<Item = PathBuf>) -> Self {
        Self {
            source: Source::Capture,
            ..Self::snapshot(entry, names)
        }
    }

    pub(crate) fn contains(&mut self, path: &Path) -> bool {
        if let Some(present) = self.names.get(path) {
            return *present;
        }
        let root = match self.source {
            Source::Disk { root, .. } => root,
            Source::Snapshot | Source::Capture => return false,
        };
        if !visible(root, path) {
            return false;
        }
        if self.names.len() >= MAX_INDEXED_PROJECT_DOCUMENTS * 16 {
            self.exceeded = true;
            return false;
        }
        let present = match secure_regular_file(root, path) {
            Ok(file) => file.is_some(),
            Err(_private_source_path) => {
                self.unreadable = true;
                false
            }
        };
        self.names.insert(path.to_owned(), present);
        present
    }

    /// Whether a reference names a file that this capture may not carry. Nobody
    /// can say if that file exists, so a walker must not call it missing.
    pub(crate) fn withholds(&mut self, path: &Path) -> bool {
        let withheld =
            matches!(self.source, Source::Capture) && !path.to_str().is_some_and(path_is_safe);
        self.withheld |= withheld;
        withheld
    }

    /// Offer only siblings compatible with the reference's extension. Refuse
    /// the entire listing if the directory exceeded its enumeration budget.
    pub(crate) fn siblings(&mut self, target: &Path) -> Vec<PathBuf> {
        let Some(directory) = target.parent() else {
            return Vec::new();
        };
        let compatible = |path: &Path| path.extension() == target.extension();
        match &mut self.source {
            Source::Snapshot | Source::Capture => self
                .names
                .iter()
                .filter(|(path, present)| {
                    **present && path.parent() == Some(directory) && compatible(path)
                })
                .map(|(path, _)| path.clone())
                .collect(),
            Source::Disk { root, directories } => {
                if !visible(root, target) {
                    return Vec::new();
                }
                let entries =
                    directories.entry(directory.to_owned()).or_insert_with(|| {
                        match list(root, directory) {
                            Ok(names) if names.len() <= MAX_INDEXED_PROJECT_DOCUMENTS => names,
                            Ok(_) => {
                                self.exceeded = true;
                                Vec::new()
                            }
                            Err(_private_directory) => {
                                self.unreadable = true;
                                Vec::new()
                            }
                        }
                    });
                let candidates = entries
                    .iter()
                    .filter(|path| compatible(path))
                    .cloned()
                    .collect::<Vec<_>>();
                candidates
                    .into_iter()
                    .filter(|path| self.contains(path))
                    .collect()
            }
        }
    }
}

/// The names a reference walker and the editor may look at. A build folder
/// name is no reason to hide a file: a product can declare it, such as the
/// module `target`.
pub(crate) fn visible(root: &Path, path: &Path) -> bool {
    path.strip_prefix(root).is_ok_and(|relative| {
        !relative.as_os_str().is_empty()
            && relative.components().all(|component| {
                let Component::Normal(name) = component else {
                    return false;
                };
                name.to_str().is_some_and(|name| {
                    !name.starts_with('.')
                        && !name.contains(['\\', ':'])
                        && !name.chars().any(char::is_control)
                        && !matches!(name, "secrets" | "node_modules")
                })
            })
    })
}

fn list(root: &Path, directory: &Path) -> anyhow::Result<Vec<PathBuf>> {
    if !secure_directory(root, directory)? {
        return Ok(Vec::new());
    }
    let mut paths = fs::read_dir(directory)?
        .take(MAX_INDEXED_PROJECT_DOCUMENTS + 1)
        .map(|entry| entry.map(|item| item.path()))
        .collect::<std::io::Result<Vec<_>>>()?;
    paths.sort();
    Ok(paths)
}

/// The selected project's input closure, with all names relative to the
/// original host-granted directory. Absent and opaque entries carry no bytes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct NativeFiles {
    pub sources: BTreeMap<PathBuf, String>,
    pub assets: BTreeSet<PathBuf>,
    pub absent: BTreeSet<PathBuf>,
    /// A document of the project is left out because of its name.
    pub withheld: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CaptureError {
    Invalid,
    Limit,
    Unavailable,
    Stale,
}

pub(crate) fn relative(path: &Path) -> bool {
    path.to_str().is_some_and(|name| {
        name.len() <= 4096
            && name.split('/').count() <= 32
            && !name
                .split('/')
                .any(|part| part.is_empty() || matches!(part, "." | ".."))
    }) && visible(Path::new(""), path)
}

/// The names an authoring capture may carry, from disk or from a host. Private
/// key files stay out even as a name without contents.
pub(crate) fn path_is_safe(path: &str) -> bool {
    relative(Path::new(path))
        && path.split('/').all(|segment| {
            segment.trim() == segment
                && !segment.eq_ignore_ascii_case("secrets")
                && !segment.eq_ignore_ascii_case("node_modules")
                && !matches!(
                    segment
                        .rsplit('.')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .as_str(),
                    "pem" | "key" | "p12" | "pfx"
                )
        })
}

fn project_family(entry: &Path) -> Result<ProjectFamily, CaptureError> {
    if !relative(entry) {
        return Err(CaptureError::Invalid);
    }
    if entry
        .file_name()
        .is_some_and(|file| file == evidence::PROJECT_FILE)
    {
        return Ok(ProjectFamily::Evidence);
    }
    products::product_for_entry(entry)
        .map(ProjectFamily::Product)
        .ok_or(CaptureError::Unavailable)
}

fn check_size(path: &Path, length: usize) -> Result<(), CaptureError> {
    let limit = if path.extension().is_some_and(|ext| ext == "rhai") {
        65_536
    } else {
        MAX_DOCUMENT_BYTES as usize
    };
    if length > limit {
        return Err(CaptureError::Limit);
    }
    Ok(())
}

impl NativeFiles {
    fn check_budget(&self) -> Result<(), CaptureError> {
        if self.sources.len() + self.assets.len() + self.absent.len()
            > MAX_INDEXED_PROJECT_DOCUMENTS
            || project_ceiling_path(&self.sources).is_some()
        {
            return Err(CaptureError::Limit);
        }
        Ok(())
    }

    /// Called only for source roles established by the selected product or service.
    pub(crate) fn read_source(
        &mut self,
        authority: &Path,
        path: &Path,
    ) -> Result<(), CaptureError> {
        self.add_source(authority, path)?;
        self.check_budget()
    }

    /// Read one source and return its size. The caller keeps the count and the
    /// total, which differ for one project and for a service of many functions.
    pub(crate) fn add_source(
        &mut self,
        authority: &Path,
        path: &Path,
    ) -> Result<usize, CaptureError> {
        use CaptureError::{Invalid, Limit, Unavailable};
        if !relative(path) {
            return Err(Invalid);
        }
        let Some(file) = secure_regular_file(authority, &authority.join(path))
            .map_err(|_private_source_path| Unavailable)?
        else {
            self.absent.insert(path.to_owned());
            return Ok(0);
        };
        let limit = if path.extension().is_some_and(|ext| ext == "rhai") {
            65_536
        } else {
            MAX_DOCUMENT_BYTES
        };
        let SecureFileRead::Bytes(bytes) = file
            .read_bounded(limit)
            .map_err(|_private_source_read| Unavailable)?
        else {
            return Err(Limit);
        };
        let length = bytes.len();
        self.sources.insert(
            path.to_owned(),
            String::from_utf8(bytes).map_err(|_private_source_bytes| Unavailable)?,
        );
        Ok(length)
    }

    /// Flow owns the interpretation of these four source roles. Project examples
    /// and run results are deliberately outside this discovery pass.
    fn flow(authority: &Path, entry: &Path) -> Result<Self, CaptureError> {
        use CaptureError::{Invalid, Limit, Unavailable};
        let root = entry.parent().ok_or(Invalid)?;
        let mut files = Self::default();
        files.read_source(authority, entry)?;
        if !files.sources.contains_key(entry) {
            return Err(Unavailable);
        }
        let mut visited = 1;
        for (folder, suffix) in [
            ("processes", ".bpmn"),
            ("decisions", ".dmn"),
            ("contracts/providers", ".json"),
            ("contracts/requests", ".schema.json"),
        ] {
            let directory = authority.join(root).join(folder);
            for candidate in
                list(authority, &directory).map_err(|_private_directory| Unavailable)?
            {
                visited += 1;
                if visited > MAX_INDEXED_PROJECT_DOCUMENTS {
                    return Err(Limit);
                }
                let path = candidate
                    .strip_prefix(authority)
                    .map_err(|_outside_authority| Invalid)?;
                // Flow reads only files named by a plain ID.
                if !path.to_str().is_some_and(path_is_safe)
                    || !path
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(suffix))
                {
                    continue;
                }
                if path
                    .strip_prefix(root)
                    .map_err(|_outside_project| Invalid)?
                    .as_os_str()
                    .len()
                    > 256
                {
                    return Err(Limit);
                }
                files.read_source(authority, path)?;
            }
        }
        Ok(files)
    }
}

impl ProjectIndex {
    /// Discover the sources and name-only assets of a single native project.
    /// Every protected open, including one in a nested project, begins at
    /// the original authorized root. No declaration widens that root.
    pub fn capture(authority: &Path, entry: &Path) -> Result<NativeFiles, CaptureError> {
        Self::capture_again(authority, entry, &mut ParsedSources::new())
    }

    /// Capture the project from disk in full, reusing the syntax of any
    /// document whose text is unchanged since an earlier capture.
    pub(crate) fn capture_again(
        authority: &Path,
        entry: &Path,
        known: &mut ParsedSources,
    ) -> Result<NativeFiles, CaptureError> {
        use CaptureError::{Invalid, Limit, Stale, Unavailable};
        if !relative(entry) {
            return Err(Invalid);
        }
        let manifest = authority.join(entry);
        let root = manifest.parent().ok_or(Invalid)?;
        if !plain_directory(authority)
            || !secure_directory(authority, root).map_err(|_private_root| Unavailable)?
        {
            return Err(Unavailable);
        }
        if entry.file_name().is_some_and(|name| name == "flow.yaml") {
            return NativeFiles::flow(authority, entry);
        }
        let family = project_family(entry)?;
        let mut loaded = match family {
            ProjectFamily::Product(kind) => products::load_selected(
                authority,
                root,
                kind,
                Some(manifest.clone()),
                &BTreeMap::new(),
                known,
            ),
            ProjectFamily::Evidence => evidence::load_selected(authority, root),
        }
        .map_err(|_private_document_error| Unavailable)?;
        if loaded.indexing_ceiling_path.is_some()
            || loaded.diagnostics.iter().any(|d| {
                d.code
                    .as_deref()
                    .is_some_and(|code| code.ends_with("ceiling"))
            })
        {
            return Err(Limit);
        }
        if !loaded.diagnostics.is_empty()
            || !loaded.documents.contains_key(&manifest)
            || (family == ProjectFamily::Evidence
                && evidence::is_bundle(&loaded.documents[&manifest]))
        {
            return Err(Unavailable);
        }

        // Use the same file rules for disk discovery and snapshot navigation.
        // Retain only the paths the walkers actually consulted.
        let mut inventory = Inventory::disk(authority, Some(manifest.clone()));
        let mut plans = BTreeSet::new();
        let mut parsed = BTreeMap::new();
        for (path, source) in &loaded.documents {
            check_size(path, source.len())?;
            if family.parses_as_yaml(path) {
                let document = match loaded.parsed.remove(path) {
                    Some(document) => document,
                    None => {
                        crate::yaml::parse_yaml(source).map_err(|_may_quote_source| Unavailable)?
                    }
                };
                if family == ProjectFamily::Product(ProductKind::Breg) {
                    plans.extend(products::plan_sources(root, &manifest, path, &document));
                }
                parsed.insert(path.clone(), document);
            }
        }
        family.build_index(
            root,
            &loaded.documents,
            &parsed,
            &BTreeSet::new(),
            &mut inventory,
        );
        if inventory.exceeded {
            return Err(Limit);
        }
        if inventory.unreadable {
            return Err(Unavailable);
        }
        // One name a capture may not carry must not refuse the whole project.
        // A walker of the capture reports the gap where a reference names it.
        let name = |path: &Path| -> Result<Option<PathBuf>, CaptureError> {
            let path = path
                .strip_prefix(authority)
                .map_err(|_outside_authority| Invalid)?;
            let safe = path.to_str().is_some_and(path_is_safe);
            Ok(safe.then(|| path.to_owned()))
        };
        let mut capture = NativeFiles::default();
        for (path, source) in loaded.documents {
            if let Some(document) = parsed.remove(&path) {
                known.insert(path.clone(), (source.clone(), document));
            }
            if let Some(key) = name(&path)? {
                capture.sources.insert(key, source);
            } else {
                capture.withheld = true;
            }
        }
        for (path, present) in inventory.names {
            let Some(key) = name(&path)? else {
                continue;
            };
            if !present {
                if capture.sources.contains_key(&key) {
                    return Err(Stale);
                }
                capture.absent.insert(key);
            } else if plans.contains(&path) {
                capture.read_source(authority, &key)?;
                if !capture.sources.contains_key(&key) {
                    return Err(Stale);
                }
            } else if !capture.sources.contains_key(&key) {
                capture.assets.insert(key);
            }
        }
        capture.check_budget()?;
        Ok(capture)
    }

    /// Index a selected native project entirely from the supplied capture.
    /// Entry selection and file roles are independent of the process cwd.
    pub fn from_snapshot(
        entry: &Path,
        sources: &BTreeMap<PathBuf, String>,
        assets: &BTreeSet<PathBuf>,
    ) -> Result<Self, CaptureError> {
        use CaptureError::{Invalid, Limit, Unavailable};
        let family = project_family(entry)?;
        let root = entry.parent().ok_or(Invalid)?;
        if !sources.contains_key(entry)
            || (family == ProjectFamily::Evidence && evidence::is_bundle(&sources[entry]))
        {
            return Err(Unavailable);
        }
        if assets
            .iter()
            .any(|path| !relative(path) || sources.contains_key(path))
        {
            return Err(Invalid);
        }
        let mut documents = BTreeMap::new();
        for (path, source) in sources {
            if !relative(path) {
                return Err(Invalid);
            }
            check_size(path, source.len())?;
            if !path.starts_with(root) {
                continue;
            }
            let indexed = match family {
                ProjectFamily::Evidence => {
                    evidence::is_project_document(root, path)
                        && evidence::accepts_source(path, source)
                }
                ProjectFamily::Product(product) => products::holds_source(entry, path, product),
            };
            if indexed {
                documents.insert(path.clone(), source.clone());
            }
        }
        // Only this project's own documents and names use its budget. The same
        // capture can hold other projects and the functions of a whole service.
        if documents.len() + assets.iter().filter(|path| path.starts_with(root)).count()
            > MAX_INDEXED_PROJECT_DOCUMENTS
            || documents.values().map(String::len).sum::<usize>() > MAX_INDEXED_PROJECT_BYTES
        {
            return Err(Limit);
        }
        let mut inventory = Inventory::capture(
            entry.to_owned(),
            sources
                .keys()
                .chain(assets)
                .filter(|path| path.starts_with(root))
                .cloned(),
        );
        Ok(Self::from_inventory(
            family,
            root,
            &documents,
            Vec::new(),
            &mut inventory,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_second_capture_follows_changed_text_and_changed_names() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let entry = Path::new("registry.yaml");
        let text = "kind: BRegProject\nactionPlans: {p: {source: plans/one.rhai}}\n";
        fs::write(root.join(entry), text).unwrap();
        fs::create_dir(root.join("plans")).unwrap();
        fs::write(root.join("plans/one.rhai"), "1").unwrap();
        let mut known = ParsedSources::new();
        let mut again = || ProjectIndex::capture_again(&root, entry, &mut known).unwrap();
        let first = again();
        assert_eq!(first, again());
        fs::write(root.join("plans/one.rhai"), "3").unwrap();
        assert_ne!(first, again(), "a changed script");
        fs::write(root.join("plans/two.rhai"), "2").unwrap();
        fs::write(root.join(entry), text.replace("one", "two")).unwrap();
        let moved = again();
        assert_eq!(moved, ProjectIndex::capture(&root, entry).unwrap());
        assert!(moved.sources.contains_key(Path::new("plans/two.rhai")));
        fs::remove_file(root.join("plans/two.rhai")).unwrap();
        assert!(again().absent.contains(Path::new("plans/two.rhai")));
    }
}
