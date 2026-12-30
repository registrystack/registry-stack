// SPDX-License-Identifier: Apache-2.0
//! Protected discovery for the host-selected entry. Query evaluation never
//! calls this module, including for unknown or omitted snapshot paths.

use super::*;
use crate::safety::secure_regular_file;
use std::time::{Duration, Instant};

fn combine(files: &mut NativeFiles, project: NativeFiles) -> Result<(), Failure> {
    files.withheld |= project.withheld;
    for (path, text) in project.sources {
        if files.absent.contains(&path) {
            return Err(Failure::Stale);
        }
        files.assets.remove(&path);
        if files
            .sources
            .get(&path)
            .is_some_and(|existing| existing != &text)
        {
            return Err(Failure::Stale);
        }
        files.sources.insert(path, text);
    }
    for path in project.assets {
        if files.absent.contains(&path) {
            return Err(Failure::Stale);
        }
        if !files.sources.contains_key(&path) {
            files.assets.insert(path);
        }
    }
    for path in project.absent {
        if files.sources.contains_key(&path) || files.assets.contains(&path) {
            return Err(Failure::Stale);
        }
        files.absent.insert(path);
    }
    if files.sources.len() + files.assets.len() + files.absent.len() > MAX_FILES
        || files.sources.values().map(String::len).sum::<usize>() > MAX_BYTES
    {
        return Err(Failure::Limit);
    }
    Ok(())
}

pub(super) fn read(
    root: &Path,
    selection: &str,
    known: &mut ParsedSources,
) -> Result<(Snapshot, bool), Failure> {
    let started = Instant::now();
    let entry = Path::new(selection);
    let mut files = NativeFiles::default();
    if is_module(selection) {
        // Without the declaring registry, a module offers local schema help only.
        files.read_source(root, entry).map_err(failure)?;
    } else if is_service(entry) {
        files.read_source(root, entry).map_err(failure)?;
        let declaration = files.sources.get(entry).ok_or(Failure::Unavailable)?;
        let declaration = service::read(selection, declaration)?;
        let bindings = service::projects(selection, &declaration)?;
        let functions = service::functions(selection, &declaration)?;
        // Projects need no count of their own. The budgets for files, bytes and
        // time below cover however many the service declares.
        if functions.len() > MAX_FILES {
            return Err(Failure::Limit);
        }
        let mut visited = BTreeSet::new();
        for binding in bindings {
            let path = PathBuf::from(binding.project);
            if !relative(&path) {
                return Err(Failure::Invalid);
            }
            if product(&path) != Some(binding.product.as_str()) || !visited.insert(path.clone()) {
                continue;
            }
            if started.elapsed() > Duration::from_secs(5) {
                return Err(Failure::Limit);
            }
            if secure_regular_file(root, &root.join(&path))
                .map_err(|_private_source_path| Failure::Unavailable)?
                .is_none()
            {
                files.absent.insert(path);
                continue;
            }
            combine(
                &mut files,
                ProjectIndex::capture_again(root, &path, known).map_err(failure)?,
            )?;
        }
        let base = entry.parent().ok_or(Failure::Invalid)?.join("functions");
        let mut bytes = files.sources.values().map(String::len).sum::<usize>();
        for function in functions {
            let path = Path::new(&function);
            if path.file_name().is_none_or(|file| file != "index.ts")
                || path.parent().and_then(Path::parent) != Some(base.as_path())
            {
                return Err(Failure::Invalid);
            }
            bytes += files.add_source(root, path).map_err(failure)?;
            if bytes > MAX_BYTES {
                return Err(Failure::Limit);
            }
        }
    } else {
        files = ProjectIndex::capture_again(root, entry, known).map_err(failure)?;
    }
    if started.elapsed() > Duration::from_secs(5) {
        return Err(Failure::Limit);
    }
    let mut captured = Vec::new();
    for (path, text) in files.sources {
        captured.push(File::source(file_name(&path)?, &text, 0));
    }
    for (paths, role) in [(files.assets, Role::Asset), (files.absent, Role::Absent)] {
        for path in paths {
            captured.push(File {
                path: file_name(&path)?,
                role,
                version: None,
                content_base64: None,
                sha256: None,
            });
        }
    }
    captured.sort_by(|a, b| a.path.cmp(&b.path));
    let snapshot = Snapshot {
        selection: selection.to_owned(),
        basis: Basis::Saved,
        files: captured,
    };
    Ok((snapshot, files.withheld))
}
