// SPDX-License-Identifier: Apache-2.0
//! Write a set of authored files so that all of them change or none does.
//! Every open, link and rename is relative to an open directory and follows no
//! symbolic link, so a file never lands outside the chosen directory. A run
//! that is stopped from outside cannot clean up. The next one names what it left.
use crate::{CoordinatorError, Result};
use rustix::{
    fd::{AsFd, OwnedFd},
    fs::{fchmod, fstat, linkat, mkdirat, open, openat, renameat, unlinkat, AtFlags, Mode, OFlags},
    io::Errno,
};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{Read, Write},
    os::unix::fs::MetadataExt,
    path::Path,
};

/// What may already stand where a file is written.
pub(in crate::authoring) enum Existing {
    /// Nothing, or the same bytes.
    Same,
    /// Exactly the bytes that this change started from.
    Original(Vec<u8>),
    /// Any regular file.
    Any,
}

pub(in crate::authoring) struct Output {
    /// Relative path with ordinary names only.
    pub path: String,
    pub bytes: Vec<u8>,
    pub existing: Existing,
}

pub(super) const DIRECTORY: OFlags = OFlags::RDONLY
    .union(OFlags::DIRECTORY)
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC);

pub(super) fn failed(root: &Path, path: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.write",
        "The files could not be written. No file changed.",
    )
    .at(root.join(path), "")
    .suggest("Use a directory you may write to, with ordinary files and directories and no links. Check the free space, then try again.")
    .with_exit(3)
}

/// Every working file starts with this, then has the process and its target.
const WORKING: &str = ".coordinatorctl-";

/// The directories that a checked procedure fills alone. It cannot be opened
/// again when one of them holds another file.
pub(super) const CHECKED: [&str; 2] = ["generated", "fixtures"];

pub(super) fn names(directory: &OwnedFd) -> rustix::io::Result<Vec<String>> {
    let mut found = Vec::new();
    for entry in rustix::fs::Dir::read_from(directory)? {
        let name = entry?.file_name().to_string_lossy().into_owned();
        if !matches!(name.as_str(), "." | "..") {
            found.push(name);
        }
    }
    found.sort_unstable();
    Ok(found)
}

/// Refuse to go on beside the working files of another run. Its author has to
/// compare them first, because one may hold the only copy of the original.
pub(in crate::authoring) fn check_interrupted(path: &Path, directory: &OwnedFd) -> Result<()> {
    let mut left = names(directory).map_err(|_| failed(path, ""))?;
    left.retain(|name| name.starts_with(WORKING));
    let Some(first) = left.first() else {
        return Ok(());
    };
    Err(CoordinatorError::new(
        "coordinator.output.interrupted",
        format!(
            "An earlier run was interrupted here, or another run is still active. It left {}.",
            left.join(", ")
        ),
    )
    .at(path.join(first), "")
    .suggest("Wait for any other run to end. A working file carries the name of the file it belongs to. The one ending in .old is that file before the run, and the one ending in .new is what the run wanted to write. Compare them, keep the content you want under the ordinary name, then remove both and run the command again.")
    .with_exit(3))
}

/// One file on its way to its place.
struct Staged<'a> {
    output: &'a Output,
    parent: OwnedFd,
    name: &'a str,
    /// The complete file beside its place.
    ready: String,
    /// A second name of the file it replaces.
    kept: Option<String>,
    /// What that file held when it was compared.
    seen: Option<Vec<u8>>,
    placed: bool,
}

struct Change<'a> {
    staged: Vec<Staged<'a>>,
    /// Directories that this change created, outermost first.
    made: Vec<(OwnedFd, String)>,
    done: bool,
}

impl Drop for Change<'_> {
    /// Remove the working names. Unless every file is in place, also return
    /// each place to what it held before.
    fn drop(&mut self) {
        for file in self.staged.iter().rev() {
            if !self.done && file.placed {
                // The rename puts the original back in one step.
                let _ = match &file.kept {
                    Some(kept) => renameat(&file.parent, kept.as_str(), &file.parent, file.name),
                    None => unlinkat(&file.parent, file.name, AtFlags::empty()),
                };
            }
            let _ = unlinkat(&file.parent, file.ready.as_str(), AtFlags::empty());
            if let Some(kept) = &file.kept {
                let _ = unlinkat(&file.parent, kept.as_str(), AtFlags::empty());
            }
        }
        if !self.done {
            for (parent, name) in self.made.iter().rev() {
                let _ = unlinkat(parent, name.as_str(), AtFlags::REMOVEDIR);
            }
        }
    }
}

/// The bytes and mode of an ordinary file with this many names, or nothing if
/// there is none.
fn current(
    parent: &OwnedFd,
    name: &str,
    links: u64,
) -> rustix::io::Result<Option<(Vec<u8>, Mode)>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(parent, name, flags, Mode::empty()) {
        Ok(file) => file,
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error),
    };
    let mode = Mode::from_raw_mode(fstat(&file)?.st_mode);
    let mut file = File::from(file);
    let metadata = file.metadata().map_err(|_| Errno::IO)?;
    if !metadata.is_file() || metadata.nlink() != links {
        return Err(Errno::MLINK);
    }
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).map_err(|_| Errno::IO)?;
    Ok(Some((bytes, mode)))
}

/// Open the directory of a file. Nothing is created unless `made` is given.
fn parent_of<'p>(
    root: &OwnedFd,
    path: &'p str,
    mut made: Option<&mut Vec<(OwnedFd, String)>>,
) -> rustix::io::Result<Option<(OwnedFd, &'p str)>> {
    let mut parts = path.split('/').collect::<Vec<_>>();
    if parts.iter().any(|part| matches!(*part, "" | "." | "..")) {
        return Err(Errno::INVAL);
    }
    let name = parts.pop().ok_or(Errno::INVAL)?;
    let mut parent = root.try_clone().map_err(|_| Errno::IO)?;
    for part in parts {
        let child = match openat(&parent, part, DIRECTORY, Mode::empty()) {
            Err(Errno::NOENT) => {
                let Some(made) = made.as_deref_mut() else {
                    return Ok(None);
                };
                mkdirat(&parent, part, Mode::from_raw_mode(0o777))?;
                made.push((parent.try_clone().map_err(|_| Errno::IO)?, part.to_owned()));
                openat(&parent, part, DIRECTORY, Mode::empty())?
            }
            opened => opened?,
        };
        parent = child;
    }
    Ok(Some((parent, name)))
}

fn changed(root: &Path, path: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.changed",
        "Another change reached this file first. No file changed.",
    )
    .at(root.join(path), "")
    .suggest("Run the command again to work from the current files.")
}

fn differs(root: &Path, output: &Output) -> CoordinatorError {
    if matches!(output.existing, Existing::Original(_)) {
        changed(root, &output.path)
    } else {
        let path = root.join(&output.path);
        CoordinatorError::new(
            "coordinator.output.exists",
            "A file with other content is already here. No file changed.",
        )
        .at(path, "")
        .suggest("Choose another directory, or compare the files and add --force to replace them.")
    }
}

/// Whether the file has to be written, given what stands in its place.
fn needed(root: &Path, output: &Output, found: Option<&[u8]>) -> Result<bool> {
    if found == Some(output.bytes.as_slice()) {
        return Ok(false);
    }
    let allowed = match (&output.existing, found) {
        (Existing::Same, found) => found.is_none(),
        (Existing::Original(bytes), found) => found == Some(bytes.as_slice()),
        (Existing::Any, _) => true,
    };
    allowed.then_some(true).ok_or_else(|| differs(root, output))
}

/// Write the files below `root` and return the paths that changed. The last
/// part of `root` is created if it is missing. A directory in `owned` may hold
/// nothing but these files.
pub(in crate::authoring) fn write(
    root: &Path,
    files: &[Output],
    owned: &[&str],
) -> Result<Vec<String>> {
    apply(root, files, owned, |_| {})
}

/// The draft that a checked procedure in this directory would replace, fill
/// with another entry or part from its base. A draft is always the directory
/// named draft in a project.
fn draft_at(root: &Path) -> Option<std::path::PathBuf> {
    let is_draft = |path: &Path| {
        let target = path.canonicalize();
        let target = target.unwrap_or_else(|_| path.components().collect());
        target.file_name().is_some_and(|name| name == "draft")
    };
    let above = match root.parent() {
        Some(path) if path.as_os_str().is_empty() => Path::new("."),
        path => path.unwrap_or(root),
    };
    let inside = root.join("draft");
    if is_draft(root) {
        Some(root.into())
    } else if is_draft(above) && above.join("procedure.bpmn").symlink_metadata().is_ok() {
        Some(above.into())
    } else {
        inside.symlink_metadata().is_ok().then_some(inside)
    }
}

/// Whether this directory is the project itself, under any name.
pub(crate) fn is_project(project: &Path, directory: &Path) -> bool {
    // The directory above a plain name is the current one.
    let directory = match directory {
        path if path.as_os_str().is_empty() => Path::new("."),
        path => path,
    };
    let project = project.canonicalize();
    project.is_ok_and(|project| directory.canonicalize().is_ok_and(|path| path == project))
}

/// Write the `files` of a report, a map from relative path to text. A file with
/// other content stays unless `force` is given. The project that the report is
/// about keeps its own files: its draft belongs to the procedure in its root.
pub(crate) fn save(
    project: &Path,
    root: &Path,
    report: &serde_json::Value,
    force: bool,
) -> Result<Vec<String>> {
    let checked = report["capability"] == "procedure-checked/v1";
    if is_project(project, root) {
        let action = if report["capability"] == "procedure-draft/v1" {
            "Write the draft to the directory named draft inside the project."
        } else {
            "Write the result to a new directory."
        };
        return Err(CoordinatorError::new(
            "coordinator.output.project",
            "This directory is the project itself, which keeps the procedure that its draft is based on. No file changed.",
        )
        .at(root, "")
        .suggest(action));
    }
    if let Some(draft) = checked.then(|| draft_at(root)).flatten() {
        return Err(CoordinatorError::new(
            "coordinator.output.draft",
            "A working draft has its place here, and a checked procedure would replace it or the procedure that it is based on. No file changed.",
        )
        .at(draft, "")
        .suggest("Write the result to a new directory outside a directory named draft."));
    }
    let owned = if checked { &CHECKED[..] } else { &[] };
    let files = &report["files"];
    let files = files.as_object().ok_or_else(|| failed(root, ""))?;
    let files = files
        .iter()
        .map(|(path, text)| {
            Ok(Output {
                path: path.clone(),
                bytes: text.as_str().ok_or_else(|| failed(root, path))?.into(),
                existing: if force { Existing::Any } else { Existing::Same },
            })
        })
        .collect::<Result<Vec<_>>>()?;
    write(root, &files, owned)
}

fn apply(
    root: &Path,
    files: &[Output],
    owned: &[&str],
    mut before: impl FnMut(&str),
) -> Result<Vec<String>> {
    // A trailing separator would make the system follow a link here.
    let root = &root.components().collect::<std::path::PathBuf>();
    let refused = |_| failed(root, "");
    let mut change = Change {
        staged: Vec::new(),
        made: Vec::new(),
        done: false,
    };
    let directory = match open(root, DIRECTORY, Mode::empty()) {
        Err(Errno::NOENT) => {
            let name = root.file_name().and_then(|name| name.to_str());
            let name = name.ok_or_else(|| failed(root, ""))?;
            let above = match root.parent() {
                Some(path) if !path.as_os_str().is_empty() => path,
                _ => Path::new("."),
            };
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC;
            let above = open(above, flags, Mode::empty()).map_err(|_| {
                failed(root, "").suggest("Create the directory that should contain it first.")
            })?;
            mkdirat(&above, name, Mode::from_raw_mode(0o777)).map_err(refused)?;
            let made = openat(&above, name, DIRECTORY, Mode::empty());
            change.made.push((above, name.to_owned()));
            made.map_err(refused)?
        }
        opened => opened.map_err(refused)?,
    };
    // Look at every place first. A person sees all conflicts at once.
    let mut conflicts = Vec::new();
    let mut looked = BTreeSet::new();
    for output in files {
        let folder = Path::new(&output.path).parent().unwrap_or(Path::new(""));
        let parent = parent_of(&directory, &output.path, None);
        let parent = parent.map_err(|_| failed(root, &output.path))?;
        if let Some((parent, _)) = parent.filter(|_| looked.insert(folder)) {
            if let Err(error) = check_interrupted(&root.join(folder), &parent) {
                conflicts.extend(error.report().into_diagnostics());
            }
        }
    }
    if !conflicts.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&conflicts));
    }
    for folder in owned {
        let place = match openat(&directory, *folder, DIRECTORY, Mode::empty()) {
            Err(Errno::NOENT) => continue,
            opened => opened.map_err(|_| failed(root, folder))?,
        };
        for name in names(&place).map_err(|_| failed(root, folder))? {
            let path = format!("{folder}/{name}");
            if !files.iter().any(|output| output.path == path) {
                let error = CoordinatorError::new(
                    "coordinator.output.unused",
                    "The checked procedure does not use this file and could not be opened again beside it. No file changed.",
                )
                .at(root.join(path), "")
                .suggest("Write to a new directory instead. If this directory is not the project you promote, you can also look at the file and move it away. --force does not remove files.");
                conflicts.extend(error.report().into_diagnostics());
            }
        }
    }
    let mut open = Vec::new();
    for output in files {
        let refused = |_| failed(root, &output.path);
        let found = match parent_of(&directory, &output.path, None).map_err(refused)? {
            Some((parent, name)) => current(&parent, name, 1).map_err(refused)?,
            None => None,
        };
        match needed(
            root,
            output,
            found.as_ref().map(|(bytes, _)| bytes.as_slice()),
        ) {
            Ok(true) => open.push(output),
            Ok(false) => {}
            Err(error) => conflicts.extend(error.report().into_diagnostics()),
        }
    }
    if !conflicts.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&conflicts));
    }
    for output in open.iter() {
        let refused = |_| failed(root, &output.path);
        let (parent, name) = parent_of(&directory, &output.path, Some(&mut change.made))
            .map_err(refused)?
            .ok_or_else(|| failed(root, &output.path))?;
        let found = current(&parent, name, 1).map_err(refused)?;
        needed(
            root,
            output,
            found.as_ref().map(|(bytes, _)| bytes.as_slice()),
        )?;
        let working = |use_: &str| format!("{WORKING}{}-{name}.{use_}", std::process::id());
        let flags =
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let ready = working("new");
        let file =
            openat(&parent, ready.as_str(), flags, Mode::from_raw_mode(0o666)).map_err(refused)?;
        change.staged.push(Staged {
            output,
            parent,
            name,
            ready,
            kept: None,
            seen: None,
            placed: false,
        });
        let staged = change.staged.last_mut().ok_or_else(|| failed(root, ""))?;
        if let Some((_, mode)) = &found {
            fchmod(file.as_fd(), *mode).map_err(refused)?;
        }
        let mut file = File::from(file);
        file.write_all(&output.bytes)
            .and_then(|()| file.sync_all())
            .map_err(|_| failed(root, &output.path))?;
        if let Some((bytes, _)) = found {
            staged.seen = Some(bytes);
            let kept = working("old");
            let (from, to) = (&staged.parent, &staged.parent);
            linkat(from, name, to, kept.as_str(), AtFlags::empty()).map_err(refused)?;
            staged.kept = Some(kept);
        }
    }
    for index in 0..change.staged.len() {
        let staged = &mut change.staged[index];
        let path = &staged.output.path;
        before(path);
        if staged.seen.is_some() {
            // The file still has the second name that this run gave it, unless
            // an editor put another one in its place.
            let now = current(&staged.parent, staged.name, 2);
            if !matches!(now, Ok(Some((bytes, _))) if Some(&bytes) == staged.seen.as_ref()) {
                return Err(changed(root, path));
            }
        }
        // A new file never replaces one that appeared in the meantime.
        let placed = if staged.kept.is_some() {
            renameat(
                &staged.parent,
                staged.ready.as_str(),
                &staged.parent,
                staged.name,
            )
        } else {
            linkat(
                &staged.parent,
                staged.ready.as_str(),
                &staged.parent,
                staged.name,
                AtFlags::empty(),
            )
        };
        placed.map_err(|_| failed(root, path))?;
        staged.placed = true;
    }
    change.done = true;
    Ok(open.iter().map(|output| output.path.clone()).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn output(path: &str, text: &str, existing: Existing) -> Output {
        Output {
            path: path.into(),
            bytes: text.into(),
            existing,
        }
    }

    fn names(root: &Path) -> Vec<String> {
        let mut found = fs::read_dir(root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect::<Vec<_>>();
        found.sort();
        found
    }

    #[test]
    fn a_failure_at_the_last_file_returns_every_file() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("project");
        fs::create_dir(&root).unwrap();
        fs::write(root.join("a.yaml"), "before").unwrap();
        let files = [
            output("a.yaml", "after", Existing::Original(b"before".to_vec())),
            output("made/b.yaml", "after", Existing::Same),
            output("z.yaml", "after", Existing::Same),
        ];
        let error = apply(&root, &files, &[], |path| {
            if path == "z.yaml" {
                assert_eq!(fs::read(root.join("a.yaml")).unwrap(), b"after");
                fs::write(root.join("z.yaml"), "another writer").unwrap();
            }
        })
        .unwrap_err();
        assert!(error.file.unwrap().ends_with("z.yaml"));
        assert_eq!(fs::read(root.join("a.yaml")).unwrap(), b"before");
        assert_eq!(fs::read(root.join("z.yaml")).unwrap(), b"another writer");
        assert_eq!(names(&root), ["a.yaml", "z.yaml"]);
    }

    #[test]
    fn a_change_made_during_the_run_is_kept() {
        // An editor writes into the file or puts another one in its place.
        for replaces in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path().to_owned();
            for name in ["a.yaml", "b.yaml"] {
                fs::write(root.join(name), "before").unwrap();
            }
            let files = [
                output("a.yaml", "after", Existing::Any),
                output("b.yaml", "after", Existing::Any),
            ];
            let error = apply(&root, &files, &[], |path| {
                if path == "b.yaml" && replaces {
                    fs::write(root.join("c"), "my change").unwrap();
                    fs::rename(root.join("c"), root.join("b.yaml")).unwrap();
                } else if path == "b.yaml" {
                    fs::write(root.join("b.yaml"), "my change").unwrap();
                }
            })
            .unwrap_err();
            assert_eq!(error.code, "coordinator.output.changed");
            assert!(error.file.unwrap().ends_with("b.yaml"));
            assert_eq!(fs::read(root.join("a.yaml")).unwrap(), b"before");
            assert_eq!(fs::read(root.join("b.yaml")).unwrap(), b"my change");
            assert_eq!(names(&root), ["a.yaml", "b.yaml"]);
        }
    }

    #[test]
    fn what_an_interrupted_run_left_is_named_before_anything_is_written() {
        // Stopped after the first of two files was in place.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().to_owned();
        fs::create_dir(root.join("fixtures")).unwrap();
        fs::write(root.join("a.yaml"), "after").unwrap();
        fs::write(root.join(".coordinatorctl-7-a.yaml.old"), "before").unwrap();
        fs::write(root.join("fixtures/b.yaml"), "before").unwrap();
        let old = root.join("fixtures/.coordinatorctl-7-b.yaml.old");
        fs::hard_link(root.join("fixtures/b.yaml"), old).unwrap();
        let files = [
            output("a.yaml", "after", Existing::Any),
            output("fixtures/b.yaml", "after", Existing::Any),
        ];
        let error = write(&root, &files, &[]).unwrap_err();
        let report = error.report();
        let findings = report.diagnostics();
        assert_eq!(findings.len(), 2);
        for (finding, left) in findings.iter().zip(["7-a.yaml.old", "7-b.yaml.old"]) {
            assert_eq!(finding.code, "coordinator.output.interrupted");
            assert!(finding.message.contains(left), "{}", finding.message);
        }
        assert_eq!(fs::read(root.join("fixtures/b.yaml")).unwrap(), b"before");
    }

    #[test]
    fn every_file_is_written_and_no_working_file_stays() {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("output");
        let files = |text, force: bool| {
            let existing = || if force { Existing::Any } else { Existing::Same };
            [
                output("a.yaml", text, existing()),
                output("fixtures/b.yaml", text, existing()),
            ]
        };
        assert_eq!(
            write(&root, &files("one", false), &[]).unwrap(),
            ["a.yaml", "fixtures/b.yaml"]
        );
        // The same files again change nothing. Other content needs a decision.
        assert!(write(&root, &files("one", false), &[]).unwrap().is_empty());
        let error = write(&root, &files("two", false), &[]).unwrap_err();
        assert_eq!(error.report().diagnostics().len(), 2);
        assert_eq!(fs::read(root.join("a.yaml")).unwrap(), b"one");
        assert_eq!(write(&root, &files("two", true), &[]).unwrap().len(), 2);
        assert_eq!(fs::read(root.join("fixtures/b.yaml")).unwrap(), b"two");
        assert_eq!(names(&root), ["a.yaml", "fixtures"]);
        assert_eq!(names(&root.join("fixtures")), ["b.yaml"]);
    }

    #[test]
    fn a_link_never_leads_outside_the_directory() {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().unwrap();
        let outside = temp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("a.yaml"), "kept").unwrap();
        let root = temp.path().join("root");
        fs::create_dir(&root).unwrap();
        symlink(&outside, root.join("fixtures")).unwrap();
        symlink(outside.join("a.yaml"), root.join("a.yaml")).unwrap();
        symlink(&outside, temp.path().join("linked")).unwrap();
        let force = |path| [output(path, "changed", Existing::Any)];
        for (root, path) in [
            (&root, "fixtures/a.yaml"),
            (&root, "fixtures/c.yaml"),
            (&root, "a.yaml"),
            (&root, "../outside/a.yaml"),
            (&temp.path().join("linked"), "a.yaml"),
            (&temp.path().join("linked/"), "a.yaml"),
        ] {
            assert!(write(root, &force(path), &[]).is_err(), "{path}");
        }
        assert_eq!(fs::read(outside.join("a.yaml")).unwrap(), b"kept");
        assert_eq!(names(&outside), ["a.yaml"]);
        assert_eq!(names(&root), ["a.yaml", "fixtures"]);
    }
}
