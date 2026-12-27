// SPDX-License-Identifier: Apache-2.0
//! Save a checked version into its own project and use up the draft.
//!
//! The new files wait complete in a directory of their own. One rename then
//! publishes that directory under the name that every reader refuses. From
//! there the save goes forward, also in a later run, until the last rename
//! takes the name away again. It goes back only when a file is not the one that
//! was reviewed, or when a move fails. The record says which way.
use super::output::{failed, names, CHECKED, DIRECTORY};
use crate::{project_read, CoordinatorError, Result};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{Report, Severity};
use rustix::{
    fd::OwnedFd,
    fs::{
        fchmod, flock, fstat, fsync, mkdirat, open, openat, renameat, renameat_with, statat,
        unlinkat, AtFlags, FlockOperation, Mode, OFlags, RenameFlags, Stat,
    },
    io::Errno,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// A save that has not started to replace anything.
const STAGED: &str = ".coordinator-promotion";
/// A save that replaces files. Readers refuse the project beside it.
const RECOVERY: &str = project_read::RECOVERY;
/// A save that is over. Only its working files are left.
const DONE: &str = ".coordinator-promoted";
const RECORD: &str = "record.json";
/// Present once a save goes back.
const BACK: &str = "back";
const FORMAT: &str = "registry-coordinator/promotion/v1";
/// Everything that a save moves. A directory moves as a whole.
const PLACES: [&str; 6] = [
    "draft",
    "workflow.yaml",
    "procedure.bpmn",
    "functions.rhai",
    CHECKED[0],
    CHECKED[1],
];

/// The digest of each file, by its path in the project.
type Digests = BTreeMap<String, String>;

/// Called before each step on disk. A test stops the run there.
type Step<'a> = &'a mut dyn FnMut(&str);

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    format: String,
    version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    replaces: Option<String>,
    old: Digests,
    new: Digests,
}

/// The version of an unfinished save in this project, and whether it goes back.
/// Nothing if another program wrote the marker.
pub(crate) fn interrupted(root: &Path) -> Option<(String, bool)> {
    let root = open(root, DIRECTORY, Mode::empty()).ok()?;
    let directory = openat(&root, RECOVERY, DIRECTORY, Mode::empty()).ok()?;
    let record = read_record(&directory)?;
    Some((record.version, exists(&directory, BACK).ok()?))
}

fn read_record(directory: &OwnedFd) -> Option<Record> {
    let (bytes, _) = regular(directory, RECORD).ok()??;
    let record: Record = serde_json::from_slice(&bytes).ok()?;
    let number = |text: &str| text.parse::<u32>().is_ok();
    let known = record.format == FORMAT
        && !holds(&record.new, "draft")
        && number(&record.version)
        && record.replaces.as_deref().is_none_or(number)
        && record.old.keys().chain(record.new.keys()).all(|path| {
            let (place, name) = path.split_once('/').unwrap_or((path, "file"));
            PLACES.contains(&place) && !name.contains('/') && !matches!(name, "" | "." | "..")
        });
    known.then_some(record)
}

/// Holds the project for one run. The system lets go of it when the run ends.
///
/// Closing the directory is not enough to let go of it earlier: a child that
/// this process is starting holds a copy of every open descriptor until it runs
/// its own program. An explicit unlock lets go of every copy.
pub(crate) struct Lock {
    path: PathBuf,
    root: OwnedFd,
    /// Whether this file system can hold a project for one run.
    held: bool,
}

impl Lock {
    pub fn project(path: &Path) -> Result<Self> {
        // A trailing separator would make the system follow a link here.
        let path = path.components().collect::<PathBuf>();
        let root = open(&path, DIRECTORY, Mode::empty()).map_err(|_| failed(&path, ""))?;
        let held = match flock(&root, FlockOperation::NonBlockingLockExclusive) {
            Ok(()) => true,
            Err(Errno::WOULDBLOCK) => return Err(project_read::busy()),
            // A draft can be saved without it: a promotion refuses this place.
            Err(_) => false,
        };
        Ok(Self { path, root, held })
    }
}

impl Drop for Lock {
    fn drop(&mut self) {
        if self.held {
            // Closing the directory right after this is the only other way.
            let _ = flock(&self.root, FlockOperation::Unlock);
        }
    }
}

fn exists(directory: &OwnedFd, name: &str) -> rustix::io::Result<bool> {
    match statat(directory, name, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(Errno::NOENT) => Ok(false),
        Err(error) => Err(error),
    }
}

/// The bytes of an ordinary file with one name, or nothing if there is none.
fn regular(directory: &OwnedFd, name: &str) -> rustix::io::Result<Option<(Vec<u8>, Stat)>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(directory, name, flags, Mode::empty()) {
        Ok(file) => File::from(file),
        Err(Errno::NOENT) => return Ok(None),
        Err(error) => return Err(error),
    };
    let stat = fstat(&file)?;
    let metadata = file.metadata().map_err(|_| Errno::IO)?;
    if !metadata.is_file() || std::os::unix::fs::MetadataExt::nlink(&metadata) != 1 {
        return Err(Errno::MLINK);
    }
    let mut bytes = Vec::new();
    (&file).read_to_end(&mut bytes).map_err(|_| Errno::IO)?;
    Ok(Some((bytes, stat)))
}

/// Every file in these places below `directory`, with its digest. `look` sees
/// each file and directory. A link or a directory inside a place is an error.
fn scan(
    directory: &OwnedFd,
    places: &[&str],
    mut look: impl FnMut(&str, &Stat),
) -> std::result::Result<Digests, String> {
    let mut found = Digests::new();
    for place in places.iter().copied() {
        let at = |_| place.to_owned();
        let folder = match openat(directory, place, DIRECTORY, Mode::empty()) {
            Ok(folder) => folder,
            Err(Errno::NOENT) => continue,
            Err(_) if place.contains('.') => {
                if let Some((bytes, stat)) = regular(directory, place).map_err(at)? {
                    look(place, &stat);
                    found.insert(place.into(), sha256_uri(&bytes));
                }
                continue;
            }
            Err(error) => return Err(at(error)),
        };
        if place.contains('.') {
            return Err(place.into());
        }
        look(place, &fstat(&folder).map_err(at)?);
        for name in names(&folder).map_err(at)? {
            let path = format!("{place}/{name}");
            match regular(&folder, &name) {
                Ok(Some((bytes, stat))) => {
                    look(&path, &stat);
                    found.insert(path, sha256_uri(&bytes));
                }
                _ => return Err(path),
            }
        }
    }
    Ok(found)
}

fn holds(files: &Digests, place: &str) -> bool {
    files
        .keys()
        .any(|path| path.split('/').next() == Some(place))
}

/// The first path that differs between two sets of files.
fn different(left: &Digests, right: &Digests) -> Option<String> {
    let paths = left.keys().chain(right.keys()).collect::<BTreeSet<_>>();
    let mut paths = paths.into_iter();
    paths
        .find(|path| left.get(*path) != right.get(*path))
        .cloned()
}

/// The first of these files that is not as the record says. A place is looked
/// for in `waiting` first, and in the project if it does not wait there.
fn altered(root: &OwnedFd, waiting: &OwnedFd, files: &Digests) -> Option<String> {
    let mut found = Digests::new();
    for place in PLACES.into_iter().filter(|place| holds(files, place)) {
        let folder = match exists(waiting, place) {
            Ok(true) => waiting,
            Ok(false) => root,
            Err(_) => return Some(place.into()),
        };
        match scan(folder, &[place], |_, _| {}) {
            Ok(part) => found.extend(part),
            Err(path) => return Some(path),
        }
    }
    different(&found, files)
}

fn changed(root: &Path, path: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.changed",
        "This is not what was reviewed: someone changed it meanwhile. The version was not saved. The draft and the procedure are still here, and this change is kept.",
    )
    .at(root.join(path), "")
    .suggest("Look at the change. Then review the version again before you save it.")
}

/// Something stands where the save has to put a file.
fn occupied(root: &Path, path: &str, version: &str, back: bool) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.occupied",
        "Something was put here while a version was being saved. The save is not finished, and nothing was removed.",
    )
    .at(root.join(path), "")
    .suggest("Move it out of the project, then run the same command again to finish.")
    .with_members(project_read::unfinished(version, back))
}

/// Something that a save could not remove, or must not.
fn left(lock: &Lock, name: &str, path: &str) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.left",
        "A save left this and it could not be removed. It may hold a change that no version has.",
    )
    .at(lock.path.join(name).join(path), "")
    .suggest(
        "Move it out of the project if you need it, or remove it. The next save needs this place.",
    )
}

/// The same as a warning beside the answer that it must not hide.
fn warning(leftover: &CoordinatorError) -> Report {
    let mut report = leftover.report();
    for finding in report.diagnostics_mut() {
        finding.severity = Severity::Warning;
    }
    report
}

/// The reason first, and then what is left.
fn beside(reason: CoordinatorError, leftover: Option<&CoordinatorError>) -> CoordinatorError {
    let Some(leftover) = leftover else {
        return reason;
    };
    let mut report = reason.report();
    report.extend(warning(leftover));
    CoordinatorError {
        diagnostics: report.diagnostics().into(),
        ..reason
    }
}

/// The answer of a save that put its version into the project.
fn saved(mut report: Value, record: &Record, leftover: Option<&CoordinatorError>) -> Value {
    report["written"] = json!(record.new.keys().collect::<Vec<_>>());
    report["save"] = project_read::ended(&record.version, "saved")["save"].take();
    if let (Some(leftover), Some(findings)) = (leftover, report["diagnostics"].as_array_mut()) {
        let warning = warning(leftover).to_json_value();
        findings.extend(warning.as_array().into_iter().flatten().cloned());
    }
    report
}

/// The project as it was found, held until its new version is saved.
pub(crate) struct Promotion {
    lock: Lock,
    before: Digests,
    modes: BTreeMap<String, Mode>,
}

impl Promotion {
    /// Look at every file before the version is checked, so that a change after
    /// this point is found when the files are moved.
    pub fn start(lock: Lock) -> Result<Self> {
        if !lock.held {
            return Err(unsupported(&lock.path));
        }
        discard(&lock, STAGED)?;
        discard(&lock, DONE)?;
        let owner = rustix::process::geteuid().as_raw();
        let device = fstat(&lock.root)
            .map_err(|_| failed(&lock.path, ""))?
            .st_dev;
        let mut fixed = None;
        let mut elsewhere = false;
        let mut modes = BTreeMap::new();
        let before = scan(&lock.root, &PLACES, |path, stat| {
            let mode = Mode::from_raw_mode(stat.st_mode);
            if stat.st_uid != owner || !mode.contains(Mode::WUSR) {
                fixed.get_or_insert_with(|| path.to_owned());
            }
            elsewhere |= stat.st_dev != device;
            modes.insert(path.to_owned(), mode);
        })
        .map_err(|path| failed(&lock.path, &path))?;
        if let Some(path) = fixed {
            return Err(CoordinatorError::new(
                "coordinator.output.write",
                "This file or folder is read-only or belongs to another user. No file changed.",
            )
            .at(lock.path.join(path), "")
            .suggest("Give yourself permission to change it, or ask its owner to save the version.")
            .with_exit(3));
        }
        // A folder on another disk cannot be moved in one step.
        if elsewhere {
            return Err(unsupported(&lock.path));
        }
        Ok(Self {
            lock,
            before,
            modes,
        })
    }

    /// Save the version in this report, which the person reviewed.
    fn save(self, report: Value, reviewed: &str, step: Step) -> Result<Value> {
        let root = &self.lock.path;
        if report["review"] != reviewed {
            return Err(CoordinatorError::new(
                "coordinator.output.reviewed",
                "The draft or the checked procedure changed after this review. No file changed.",
            )
            .suggest("Show the version again with --promote alone and review it. Then save it with the review value of that report."));
        }
        let text = |value: &Value| value.as_str().map(str::to_owned);
        let version = text(&report["procedure"]["version"]).ok_or_else(|| failed(root, ""))?;
        let old = Digests::deserialize(&report["reviewedFiles"]).map_err(|_| failed(root, ""))?;
        let files = report["files"].as_object();
        let files = files.ok_or_else(|| failed(root, ""))?;
        let mut before = self.before.clone();
        // The procedure leaves a directory alone that no version uses.
        if !old
            .keys()
            .chain(files.keys())
            .any(|path| path.starts_with("generated/"))
        {
            before.retain(|path, _| !path.starts_with("generated/"));
        }
        if let Some(path) = before.keys().find(|path| !old.contains_key(*path)) {
            return Err(CoordinatorError::new(
                "coordinator.output.unused",
                "The checked procedure does not use this file, and the new version needs its place. No file changed.",
            )
            .at(root.join(path), "")
            .suggest("Look at the file and move it out of this directory, then try again."));
        }
        // The version was made from these files and no others.
        if let Some(path) = different(&before, &old) {
            return Err(changed(root, &path));
        }
        // An empty folder holds no work, but a new one could not take its place.
        for place in CHECKED {
            let empty = !holds(&before, place) && files.keys().any(|path| path.starts_with(place));
            if empty && self.modes.contains_key(place) {
                unlinkat(&self.lock.root, place, AtFlags::REMOVEDIR)
                    .map_err(|_| failed(root, place))?;
            }
        }
        let record = Record {
            format: FORMAT.into(),
            version,
            replaces: text(&report["replaces"]["version"]),
            old: before,
            new: files
                .iter()
                .map(|(path, body)| {
                    (
                        path.clone(),
                        sha256_uri(body.as_str().unwrap_or("").as_bytes()),
                    )
                })
                .collect(),
        };
        let staged = self.stage(&record, files, step);
        let staged = staged.and_then(|()| {
            step("publish the save");
            renameat_with(
                &self.lock.root,
                STAGED,
                &self.lock.root,
                RECOVERY,
                RenameFlags::NOREPLACE,
            )
            .map_err(|_| failed(root, ""))
        });
        if let Err(error) = staged {
            return Err(beside(error, discard(&self.lock, STAGED).err().as_ref()));
        }
        // Nothing may move before the marker is sure to outlast a power cut.
        step("keep the marker");
        fsync(&self.lock.root)
            .map_err(|_| project_read::interrupted_save(&record.version, false))?;
        let leftover = settle(&self.lock, &record, false, step)?;
        Ok(saved(report, &record, leftover.as_ref()))
    }

    /// Write the complete version beside the project files, and prove that this
    /// file system can do every step that follows.
    fn stage(
        &self,
        record: &Record,
        files: &serde_json::Map<String, Value>,
        step: Step,
    ) -> Result<()> {
        let refused = |_| failed(&self.lock.path, "");
        let private = Mode::from_raw_mode(0o700);
        let folder = |parent: &OwnedFd, name: &str, mode| {
            mkdirat(parent, name, mode)
                .and_then(|()| openat(parent, name, DIRECTORY, Mode::empty()))
        };
        step("make the working directory");
        let staged = folder(&self.lock.root, STAGED, private).map_err(refused)?;
        folder(&staged, "old", private).map_err(refused)?;
        let new = folder(&staged, "new", private).map_err(refused)?;
        let mut folders = BTreeMap::new();
        for (path, body) in files {
            let refused = |_| failed(&self.lock.path, path);
            let body = body.as_str().ok_or_else(|| failed(&self.lock.path, path))?;
            let (parent, name) = match path.split_once('/') {
                None => (&new, path.as_str()),
                Some((place, name)) => {
                    if !folders.contains_key(place) {
                        let made = folder(&new, place, Mode::from_raw_mode(0o777));
                        let made = made.map_err(refused)?;
                        if let Some(mode) = self.modes.get(place) {
                            fchmod(&made, *mode).map_err(refused)?;
                        }
                        folders.insert(place, made);
                    }
                    (&folders[place], name)
                }
            };
            step("create a new file");
            let mode = self.modes.get(path).copied();
            write(parent, name, body.as_bytes(), mode, step).map_err(refused)?;
        }
        let sync = |folder: &OwnedFd| fsync(folder).map_err(|_| unsupported(&self.lock.path));
        folders.values().try_for_each(sync)?;
        sync(&new)?;
        let bytes = serde_json::to_vec_pretty(record).map_err(|_| failed(&self.lock.path, ""))?;
        step("write the record");
        write(&staged, RECORD, &bytes, None, step).map_err(refused)?;
        // A rename must never replace anything. Not every file system can do so.
        write(&staged, "probe", b"", None, step).map_err(refused)?;
        let to = |name| renameat_with(&staged, "probe", &staged, name, RenameFlags::NOREPLACE);
        if to(RECORD) != Err(Errno::EXIST) || to("proved").is_err() {
            return Err(unsupported(&self.lock.path));
        }
        unlinkat(&staged, "proved", AtFlags::empty()).map_err(refused)?;
        sync(&staged)?;
        sync(&self.lock.root)
    }
}

/// Create one complete file.
fn write(
    parent: &OwnedFd,
    name: &str,
    bytes: &[u8],
    mode: Option<Mode>,
    step: Step,
) -> rustix::io::Result<()> {
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let file = openat(parent, name, flags, Mode::from_raw_mode(0o666))?;
    if let Some(mode) = mode {
        fchmod(&file, mode)?;
    }
    step("fill a new file");
    let mut file = File::from(file);
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|_| Errno::IO)
}

fn unsupported(root: &Path) -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.file-system",
        "This folder is on storage that cannot replace the files of a version in one safe step. No file changed.",
    )
    .at(root, "")
    .suggest("Use a copy of the project on a local disk, or save the version to a new directory.")
    .with_exit(3)
}

/// Save the version that `describe` shows into the project, if it is the one
/// that the person reviewed. A save that an earlier run left is finished
/// instead. That needs no review value, because the record has the files.
pub(crate) fn promote(
    project: &Path,
    reviewed: Option<&str>,
    describe: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    let lock = Lock::project(project)?;
    if let Some(report) = resume(&lock, &mut |_| {})? {
        return Ok(report);
    }
    let reviewed = reviewed.ok_or_else(|| {
        CoordinatorError::new(
            "coordinator.output.reviewed",
            "No interrupted save is waiting here, and a new version needs a review first. No file changed.",
        )
        .suggest("Show the version with --promote alone and review it. Then add --reviewed with the review value of that report.")
    })?;
    let promotion = Promotion::start(lock)?;
    promotion.save(describe()?, reviewed, &mut |_| {})
}

/// Finish the save that an earlier run left, if there is one. The answer names
/// the version that is now saved.
fn resume(lock: &Lock, step: Step) -> Result<Option<Value>> {
    let refused = |_| failed(&lock.path, "");
    if !exists(&lock.root, RECOVERY).map_err(refused)? {
        return Ok(None);
    }
    let directory = openat(&lock.root, RECOVERY, DIRECTORY, Mode::empty());
    let found = directory.ok().and_then(|directory| {
        let record = read_record(&directory)?;
        Some((record, exists(&directory, BACK).ok()?))
    });
    // Another program wrote it. Only a person can say what it means.
    let (record, back) = found.ok_or_else(project_read::recovery)?;
    let leftover = settle(lock, &record, back, step)?;
    let mut report = json!({"capability":"procedure-checked/v1","procedure":{"version":record.version},
        "resumed":true,"diagnostics":[]});
    if let Some(version) = &record.replaces {
        report["replaces"] = json!({"version":version});
    }
    Ok(Some(saved(report, &record, leftover.as_ref())))
}

/// Bring a published save to its end, from any point where it stopped. The
/// version is saved then, and the answer is what could not be removed. An error
/// says that the version is not saved, or not yet.
fn settle(
    lock: &Lock,
    record: &Record,
    back: bool,
    step: Step,
) -> Result<Option<CoordinatorError>> {
    let refused = |_| project_read::interrupted_save(&record.version, back);
    let directory = openat(&lock.root, RECOVERY, DIRECTORY, Mode::empty()).map_err(refused)?;
    // An empty folder can be missing in a copy, for example from Git.
    let folder = |name: &str| match mkdirat(&directory, name, Mode::from_raw_mode(0o700)) {
        Ok(()) | Err(Errno::EXIST) => {
            openat(&directory, name, DIRECTORY, Mode::empty()).map_err(refused)
        }
        Err(error) => Err(refused(error)),
    };
    let old = folder("old")?;
    let new = folder("new")?;
    let moves = Moves {
        lock,
        record,
        directory: &directory,
        old: &old,
        new: &new,
    };
    let reason = if back {
        Some(moves.first_change())
    } else {
        moves.forward(step)?
    };
    let Some(reason) = reason else {
        return moves.finish(false, step);
    };
    moves.back(step)?;
    let leftover = moves.finish(true, step)?;
    let reason = moves.placed(reason);
    let reason = reason.with_members(project_read::ended(&record.version, "not-saved"));
    Err(beside(reason, leftover.as_ref()))
}

struct Moves<'a> {
    lock: &'a Lock,
    record: &'a Record,
    directory: &'a OwnedFd,
    old: &'a OwnedFd,
    new: &'a OwnedFd,
}

impl Moves<'_> {
    fn stopped(&self, back: bool) -> CoordinatorError {
        project_read::interrupted_save(&self.record.version, back)
    }

    fn occupied(&self, place: &str, back: bool) -> CoordinatorError {
        occupied(&self.lock.path, place, &self.record.version, back)
    }

    /// Whether this place still waits in one of the two working directories.
    fn waits(&self, folder: &OwnedFd, place: &str, back: bool) -> Result<bool> {
        exists(folder, place).map_err(|_| self.stopped(back))
    }

    fn sync(&self, back: bool) -> Result<()> {
        for folder in [self.old, self.new, self.directory, &self.lock.root] {
            fsync(folder).map_err(|_| self.stopped(back))?;
        }
        Ok(())
    }

    /// Put the new version in place, or answer why the save has to go back.
    fn forward(&self, step: Step) -> Result<Option<CoordinatorError>> {
        let root = &self.lock.root;
        let placing = PLACES
            .iter()
            .filter(|place| holds(&self.record.new, place))
            .try_fold(false, |begun, place| {
                Ok::<_, CoordinatorError>(begun || !self.waits(self.new, place, false)?)
            })?;
        for place in PLACES {
            // Once a new file is in place, every old one was moved and compared.
            if placing || !holds(&self.record.old, place) || self.waits(self.old, place, false)? {
                continue;
            }
            step("move an old file away");
            match renameat_with(root, place, self.old, place, RenameFlags::NOREPLACE) {
                Ok(()) => {}
                Err(Errno::NOENT) => return Ok(Some(changed(&self.lock.path, place))),
                Err(_) => return Ok(Some(failed(&self.lock.path, place))),
            }
        }
        // Compared after the move, so no change can slip in between.
        if let Some(path) = altered(root, self.old, &self.record.old) {
            return Ok(Some(changed(&self.lock.path, &path)));
        }
        step("keep the moves");
        self.sync(false)?;
        for place in PLACES {
            if !holds(&self.record.new, place) || !self.waits(self.new, place, false)? {
                continue;
            }
            step("put a new file in place");
            match renameat_with(self.new, place, root, place, RenameFlags::NOREPLACE) {
                Ok(()) => {}
                Err(Errno::EXIST) => return Err(self.occupied(place, false)),
                Err(_) => return Ok(Some(failed(&self.lock.path, place))),
            }
        }
        // An earlier run may have put them there, and a person works here too.
        // Only what stands in the project now makes the version a saved one.
        if let Some(path) = altered(root, self.new, &self.record.new) {
            return Ok(Some(changed(&self.lock.path, &path)));
        }
        step("keep the new version");
        self.sync(false)?;
        Ok(None)
    }

    /// Why an earlier run went back: a file that is not the one from before, or
    /// not the one of the new version.
    fn first_change(&self) -> CoordinatorError {
        let root = &self.lock.root;
        altered(root, self.old, &self.record.old)
            .or_else(|| altered(root, self.new, &self.record.new))
            .map_or_else(
                || failed(&self.lock.path, ""),
                |path| changed(&self.lock.path, &path),
            )
    }

    /// Say where a change is that went away with the file of the new version.
    fn placed(&self, mut reason: CoordinatorError) -> CoordinatorError {
        let file = reason.file.as_deref();
        let path = file.and_then(|file| file.strip_prefix(&self.lock.path).ok()?.to_str());
        let found = scan(self.new, &PLACES, |_, _| {}).unwrap_or_default();
        if let Some(path) = path {
            let theirs = found.get(path);
            if theirs.is_some() && theirs != self.record.new.get(path) {
                reason.message = format!("{} It is now in {DONE}/new/{path}.", reason.message);
            }
        }
        reason
    }

    /// Return every old file to its place, and take the new ones away.
    fn back(&self, step: Step) -> Result<()> {
        let root = &self.lock.root;
        if !exists(self.directory, BACK).map_err(|_| self.stopped(false))? {
            step("turn back");
            write(self.directory, BACK, b"", None, step)
                .map_err(|_| self.stopped(exists(self.directory, BACK).unwrap_or(false)))?;
        }
        // Also for a mark that an earlier run left without this.
        fsync(self.directory).map_err(|_| self.stopped(true))?;
        for place in PLACES {
            // An earlier run may have returned the old file already.
            let returned = holds(&self.record.old, place) && !self.waits(self.old, place, true)?;
            let placed = holds(&self.record.new, place) && !self.waits(self.new, place, true)?;
            if placed && !returned {
                step("take a new file away");
                match renameat_with(root, place, self.new, place, RenameFlags::NOREPLACE) {
                    Ok(()) | Err(Errno::NOENT) => {}
                    Err(_) => return Err(self.stopped(true)),
                }
            }
        }
        for place in PLACES {
            if self.waits(self.old, place, true)? {
                step("return an old file");
                match renameat_with(self.old, place, root, place, RenameFlags::NOREPLACE) {
                    Ok(()) => {}
                    Err(Errno::EXIST) => return Err(self.occupied(place, true)),
                    Err(_) => return Err(self.stopped(true)),
                }
            }
        }
        step("keep the old version");
        self.sync(true)
    }

    /// Let readers in again, then remove what only this save used. The answer
    /// is what could not be removed.
    fn finish(&self, back: bool, step: Step) -> Result<Option<CoordinatorError>> {
        let root = &self.lock.root;
        step("end the save");
        renameat(root, RECOVERY, root, DONE).map_err(|_| self.stopped(back))?;
        // A power cut could still undo that rename, and then a later run needs
        // the working files.
        if fsync(root).is_err() {
            return Ok(Some(left(self.lock, DONE, "")));
        }
        step("remove the working files");
        Ok(remove(self.lock, DONE, step).err())
    }
}

/// Remove the working directory of a save that is over or never began.
fn discard(lock: &Lock, name: &str) -> Result<()> {
    remove(lock, name, &mut |_| {})
}

fn remove(lock: &Lock, name: &str, step: Step) -> Result<()> {
    let left = |path: String| left(lock, name, &path);
    let directory = match openat(&lock.root, name, DIRECTORY, Mode::empty()) {
        Ok(directory) => directory,
        Err(Errno::NOENT) => return Ok(()),
        Err(_) => return Err(left(String::new())),
    };
    let record = read_record(&directory);
    // Only a file that the save knows is ours to remove. One that changed after
    // it was compared is not, and before the save began no old file was moved.
    for part in ["old", "new"] {
        if (name, part) == (STAGED, "new") {
            continue;
        }
        let folder = match openat(&directory, part, DIRECTORY, Mode::empty()) {
            Ok(folder) => folder,
            Err(Errno::NOENT) => continue,
            Err(_) => return Err(left(part.into())),
        };
        let found = scan(&folder, &PLACES, |_, _| {});
        let found = found.map_err(|path| left(format!("{part}/{path}")))?;
        if found.is_empty() {
            continue;
        }
        let record = record.as_ref().filter(|_| name == DONE);
        let record = record.ok_or_else(|| left(part.into()))?;
        // The old files go only while the project holds the new version, and
        // the new ones only while the draft can make them again. A person may
        // have put the version from before in their place.
        let whole = |files: &Digests| altered(&lock.root, &lock.root, files).is_none();
        let (known, replaced) = if part == "old" {
            (vec![&record.old], whole(&record.new))
        } else {
            let mut known = vec![&record.new];
            known.extend(Some(&record.old).filter(|old| whole(old)));
            (known, exists(&lock.root, "draft").unwrap_or(false))
        };
        if !replaced {
            return Err(left(part.into()));
        }
        let ours = |path: &String, digest| known.iter().any(|all| all.get(path) == Some(digest));
        if let Some((path, _)) = found.iter().find(|(path, digest)| !ours(path, digest)) {
            return Err(left(format!("{part}/{path}")));
        }
    }
    for part in ["old", "new"] {
        step("remove a part of the working files");
        clear(&directory, part, step).map_err(|_| left(part.into()))?;
    }
    for part in [BACK, RECORD, "probe", "proved"] {
        match unlinkat(&directory, part, AtFlags::empty()) {
            Ok(()) | Err(Errno::NOENT) => {}
            Err(_) => return Err(left(part.into())),
        }
    }
    step("remove the working directory");
    unlinkat(&lock.root, name, AtFlags::REMOVEDIR).map_err(|_| left(String::new()))
}

/// Remove one working directory with the files that a save puts there. Any
/// other entry stays, and is an error.
fn clear(directory: &OwnedFd, part: &str, step: Step) -> rustix::io::Result<()> {
    let folder = match openat(directory, part, DIRECTORY, Mode::empty()) {
        Err(Errno::NOENT) => return Ok(()),
        opened => opened?,
    };
    for place in PLACES {
        step("remove a working file");
        match openat(&folder, place, DIRECTORY, Mode::empty()) {
            Ok(inside) => {
                for name in names(&inside)? {
                    unlinkat(&inside, name.as_str(), AtFlags::empty())?;
                }
                unlinkat(&folder, place, AtFlags::REMOVEDIR)?;
            }
            Err(Errno::NOENT) => {}
            Err(_) => unlinkat(&folder, place, AtFlags::empty())?,
        }
    }
    unlinkat(directory, part, AtFlags::REMOVEDIR)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        authoring::planner, definition::Definition, error::RefusalDetail, project_read::ProjectRead,
    };
    use std::{
        fs,
        os::unix::fs::{symlink, PermissionsExt},
        panic::{catch_unwind, resume_unwind, AssertUnwindSafe},
    };

    type Tree = BTreeMap<String, Vec<u8>>;

    fn tree(root: &Path) -> Tree {
        let mut found = Tree::new();
        let mut open = vec![root.to_path_buf()];
        while let Some(directory) = open.pop() {
            for entry in fs::read_dir(directory).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    open.push(path);
                } else {
                    let name = path.strip_prefix(root).unwrap().to_str().unwrap();
                    found.insert(name.into(), fs::read(&path).unwrap());
                }
            }
        }
        found
    }

    fn put(root: &Path, files: &Tree) {
        for (name, bytes) in files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
    }

    fn describe(root: &Path, mode: planner::Mode) -> Result<Value> {
        planner::describe(root, None, &[], false, mode, planner::Identifiers::Beside)
    }

    fn draft(root: &Path, mode: planner::Mode) {
        let report = describe(root, mode).unwrap();
        crate::authoring::save(root, &root.join("draft"), &report, true).unwrap();
    }

    /// A project with a draft and no checked version.
    fn first() -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        let starter = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/starters/laboratory-order");
        put(temp.path(), &tree(&starter));
        draft(temp.path(), planner::Mode::Plan);
        temp
    }

    /// The project after its first version, with a draft for the second one.
    fn second(first: &Path) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        put(temp.path(), &tree(first));
        let shown = describe(first, planner::Mode::Promote).unwrap();
        promote(temp.path(), shown["review"].as_str(), || {
            describe(temp.path(), planner::Mode::Promote)
        })
        .unwrap();
        draft(temp.path(), planner::Mode::Draft);
        temp
    }

    struct Stopped;

    /// Run until this many steps are done, then stop as a crash does.
    fn until<T>(stop: usize, run: impl FnOnce(Step) -> T) -> Option<T> {
        let mut count = 0;
        let mut step = |_: &str| {
            if count == stop {
                // Unlike a panic, this prints nothing.
                resume_unwind(Box::new(Stopped));
            }
            count += 1;
        };
        catch_unwind(AssertUnwindSafe(|| run(&mut step))).map_or_else(
            |payload| {
                assert!(payload.is::<Stopped>(), "the save itself failed");
                None
            },
            Some,
        )
    }

    /// What a person does by hand once the save is about to replace files.
    #[derive(Clone, Copy, Debug)]
    enum Meanwhile {
        Nothing,
        Edits(&'static str),
        Adds(&'static str),
        Removes(&'static str),
    }

    impl Meanwhile {
        fn apply(self, root: &Path) {
            match self {
                Self::Nothing => {}
                Self::Edits(path) | Self::Adds(path) => {
                    fs::write(root.join(path), "my own change").unwrap();
                }
                Self::Removes(path) => fs::remove_file(root.join(path)).unwrap(),
            }
        }
    }

    fn save(root: &Path, report: &Value, meanwhile: Meanwhile, step: Step) -> Result<Value> {
        let promotion = Promotion::start(Lock::project(root)?)?;
        let review = report["review"].as_str().unwrap();
        promotion.save(report.clone(), review, &mut |name| {
            if name == "publish the save" {
                meanwhile.apply(root);
            }
            step(name);
        })
    }

    /// Whether the version is saved, as an answer says it.
    fn told(answer: &Result<Value>) -> Value {
        match answer {
            Ok(report) => report["save"].clone(),
            Err(error) => match error.refusal_detail.as_deref() {
                Some(RefusalDetail::Members(members)) => members["save"].clone(),
                _ => Value::Null,
            },
        }
    }

    /// Everything but the working files of a save.
    fn own(root: &Path) -> Tree {
        let mut files = tree(root);
        files.retain(|path, _| !path.starts_with(".coordinator-"));
        files
    }

    /// A copy of this project where a save stops when it reaches the step for
    /// the `nth` time.
    fn stopped(
        start: &Tree,
        report: &Value,
        meanwhile: Meanwhile,
        (name, nth): (&str, usize),
    ) -> tempfile::TempDir {
        let temp = tempfile::tempdir().unwrap();
        put(temp.path(), start);
        let mut seen = 0;
        let ran = catch_unwind(AssertUnwindSafe(|| {
            save(temp.path(), report, meanwhile, &mut |step| {
                if step == name {
                    if seen == nth {
                        resume_unwind(Box::new(Stopped));
                    }
                    seen += 1;
                }
            })
        }));
        assert!(ran.is_err(), "never reached {name} {nth}");
        temp
    }

    /// Every command that reads the project answers `expected`.
    fn readers(root: &Path, expected: &std::result::Result<Option<&str>, bool>) {
        let checked = Definition::load(root).map(|_| ());
        let editor = describe(root, planner::Mode::Draft);
        let package = tempfile::tempdir().unwrap();
        let packaged = crate::deployment::package(root, &package.path().join("new")).map(|_| ());
        match expected {
            Ok(version) => {
                let editor = editor.unwrap();
                assert_eq!(editor["checkedBase"]["version"].as_str(), *version);
                assert_eq!(checked.is_ok(), version.is_some());
                assert_eq!(packaged.is_ok(), version.is_some());
            }
            Err(back) => {
                let message = if *back {
                    "back in its place"
                } else {
                    "before its end"
                };
                for error in [
                    checked.unwrap_err(),
                    packaged.unwrap_err(),
                    editor.unwrap_err(),
                ] {
                    assert_eq!(error.code, "coordinator.output.unfinished");
                    assert!(error.message.contains(message), "{}", error.message);
                }
            }
        }
    }

    /// Stop at every step of one kind of save, look at the disk and finish.
    fn stop_everywhere(start: &Path, versions: (Option<&str>, &str), meanwhile: Meanwhile) {
        let report = describe(start, planner::Mode::Promote).unwrap();
        let before = tree(start);
        let scene = || {
            let temp = tempfile::tempdir().unwrap();
            put(temp.path(), &before);
            temp
        };
        let mut old = before.clone();
        let mut new = before.clone();
        new.retain(|path, _| !PLACES.contains(&path.split('/').next().unwrap()));
        for (path, text) in report["files"].as_object().unwrap() {
            new.insert(path.clone(), text.as_str().unwrap().into());
        }
        match meanwhile {
            Meanwhile::Nothing => {}
            Meanwhile::Edits(path) | Meanwhile::Adds(path) => {
                old.insert(path.into(), b"my own change".to_vec());
            }
            Meanwhile::Removes(path) => {
                old.remove(path);
            }
        }
        let goes_back = !matches!(meanwhile, Meanwhile::Nothing);
        let end = if goes_back { &old } else { &new };
        let (mut unfinished, mut undone, mut over) = (0, 0, 0);
        for stop in 0.. {
            let temp = scene();
            let root = temp.path();
            let done = until(stop, |step| save(root, &report, meanwhile, step));
            if let Some(result) = done {
                assert_eq!(result.is_ok(), !goes_back, "{meanwhile:?}");
                let state = if goes_back { "not-saved" } else { "saved" };
                assert_eq!(told(&result), json!({"version":versions.1,"state":state}));
                if let Err(error) = result {
                    assert_eq!(error.code, "coordinator.output.changed");
                }
                assert_eq!(&tree(root), end, "{meanwhile:?}");
                break;
            }
            let place = format!("{meanwhile:?}, stopped after {stop} steps");
            if root.join(RECOVERY).exists() {
                let back = root.join(RECOVERY).join(BACK).exists();
                unfinished += 1;
                undone += usize::from(back);
                readers(root, &Err(back));
                // The run that finishes can stop at every step too.
                let halfway = tree(root);
                for again in 0.. {
                    let temp = tempfile::tempdir().unwrap();
                    let root = temp.path();
                    // Without its empty folders, as Git would keep it.
                    put(root, &halfway);
                    let finish = |step: Step| resume(&Lock::project(root)?, step);
                    let whole = until(again, finish);
                    let last = whole.is_some();
                    let result = whole.unwrap_or_else(|| finish(&mut |_| {}));
                    match result {
                        Ok(report) => assert!(!goes_back || report.is_none(), "{place}"),
                        Err(error) => {
                            assert!(goes_back, "{place}: {error}");
                            assert_eq!(error.code, "coordinator.output.changed", "{place}");
                        }
                    }
                    // What is left after the last rename goes with the next run.
                    let lock = Lock::project(root).unwrap();
                    discard(&lock, DONE).unwrap();
                    assert_eq!(&tree(root), end, "{place}, then {again}");
                    if last {
                        break;
                    }
                }
            } else {
                // Before the save began, or after it was over.
                let finished = root.join(DONE).exists();
                over += usize::from(finished);
                let mut state = tree(root);
                state.retain(|path, _| !path.starts_with(".coordinator-"));
                // The person acts at the last step before the save begins.
                let expected = if finished {
                    end
                } else if state == old {
                    &old
                } else {
                    &before
                };
                assert_eq!(&state, expected, "{place}");
                if state == before {
                    readers(root, &Ok(versions.0));
                } else if finished && !goes_back {
                    readers(root, &Ok(Some(versions.1)));
                }
                let lock = Lock::project(root).unwrap();
                assert!(resume(&lock, &mut |_| {}).unwrap().is_none(), "{place}");
                drop(lock);
                if state == before {
                    save(root, &report, Meanwhile::Nothing, &mut |_| {}).unwrap();
                    assert_eq!(tree(root), new, "{place}");
                } else {
                    let lock = Lock::project(root).unwrap();
                    Promotion::start(lock).unwrap();
                    assert_eq!(tree(root), state, "{place}");
                }
            }
        }
        assert!(unfinished > 3 && over > 1, "{meanwhile:?}");
        assert_eq!(undone > 1, goes_back, "{meanwhile:?}");
    }

    #[test]
    fn a_first_save_that_stops_anywhere_leaves_one_version() {
        stop_everywhere(first().path(), (None, "1"), Meanwhile::Nothing);
    }

    #[test]
    fn a_later_save_that_stops_anywhere_leaves_one_version() {
        let project = second(first().path());
        stop_everywhere(project.path(), (Some("1"), "2"), Meanwhile::Nothing);
    }

    #[test]
    fn a_change_by_hand_is_kept_wherever_the_way_back_stops() {
        let first = first();
        let project = second(first.path());
        let runs = [
            Meanwhile::Edits("draft/workflow.yaml"),
            Meanwhile::Adds("draft/notes.txt"),
            Meanwhile::Edits("procedure.bpmn"),
            Meanwhile::Removes("functions.rhai"),
        ];
        std::thread::scope(|scope| {
            for meanwhile in runs {
                let start = project.path();
                scope.spawn(move || stop_everywhere(start, (Some("1"), "2"), meanwhile));
            }
        });
    }

    #[test]
    fn a_reader_that_began_before_the_save_refuses_at_its_end() {
        let first = first();
        let project = second(first.path());
        let root = project.path();
        let report = describe(root, planner::Mode::Promote).unwrap();
        // Held between two files, until the save is over or in the middle of it.
        for halfway in [false, true] {
            let temp = tempfile::tempdir().unwrap();
            put(temp.path(), &tree(root));
            let root = temp.path();
            let read = ProjectRead::start(root, false).unwrap();
            fs::read(root.join("workflow.yaml")).unwrap();
            let mut held = Some(read);
            save(root, &report, Meanwhile::Nothing, &mut |name| {
                if halfway && name == "put a new file in place" {
                    if let Some(read) = held.take() {
                        let error = read.finish().unwrap_err();
                        assert_eq!(error.code, "coordinator.output.unfinished");
                    }
                }
            })
            .unwrap();
            fs::read(root.join("procedure.bpmn")).unwrap();
            if let Some(read) = held {
                assert!(read.finish().is_err());
            }
        }
    }

    #[test]
    fn two_runs_never_save_at_the_same_time() {
        let project = first();
        let root = project.path();
        let report = describe(root, planner::Mode::Promote).unwrap();
        let mut asked = 0;
        save(root, &report, Meanwhile::Nothing, &mut |_| {
            asked += 1;
            let second = promote(root, Some("any"), || unreachable!()).unwrap_err();
            assert_eq!(second.code, "coordinator.output.busy");
        })
        .unwrap();
        assert!(asked > 10);
    }

    #[test]
    fn something_in_the_way_is_named_and_never_replaced() {
        let project = first();
        let root = project.path();
        let report = describe(root, planner::Mode::Promote).unwrap();
        let place = root.join("workflow.yaml");
        let error = save(root, &report, Meanwhile::Nothing, &mut |name| {
            if name == "put a new file in place" && !place.exists() {
                fs::write(&place, "my own file").unwrap();
            }
        })
        .unwrap_err();
        assert_eq!(error.code, "coordinator.output.occupied");
        assert_eq!(error.file.as_deref(), Some(&place));
        let state = json!({"version":"1","state":"unfinished","finishedBy":"promote",
            "result":"saved"});
        assert_eq!(told(&Err(error)), state);
        assert_eq!(fs::read(&place).unwrap(), b"my own file");
        // The same place still stops the next run. Then the save is finished.
        let finish = || promote(root, None, || unreachable!());
        assert_eq!(finish().unwrap_err().code, "coordinator.output.occupied");
        fs::remove_file(&place).unwrap();
        let saved = finish().unwrap();
        assert_eq!(saved["procedure"]["version"], "1");
        assert_eq!(saved["resumed"], true);
        readers(root, &Ok(Some("1")));
        // Nothing is left to finish, so the same command starts no new save.
        assert_eq!(finish().unwrap_err().code, "coordinator.output.reviewed");
    }

    /// A person works in the project between the stop and the late finish.
    #[test]
    fn a_late_finish_answers_what_is_in_the_project() {
        type Act = fn(&Path, &Tree);
        let acts: [(&str, Act); 4] = [
            ("restores the version before", |root, before| {
                let mut restored = before.clone();
                restored.retain(|path, _| !path.starts_with("draft/"));
                put(root, &restored);
            }),
            ("changes a file that waits to return", |root, _| {
                fs::write(root.join(RECOVERY).join("old/functions.rhai"), "mine").unwrap();
            }),
            ("changes a file of the new version", |root, _| {
                fs::write(root.join("workflow.yaml"), "mine").unwrap();
            }),
            ("removes a file of the new version", |root, _| {
                fs::remove_file(root.join("workflow.yaml")).unwrap();
            }),
        ];
        let first = first();
        let project = second(first.path());
        let report = describe(project.path(), planner::Mode::Promote).unwrap();
        let before = tree(project.path());
        let late = |what: &str, act: Act| {
            // The first new file is in place at each of these stops.
            let placing = (1..4).map(|nth| ("put a new file in place", nth));
            for (name, nth) in placing.chain([("keep the new version", 0), ("end the save", 0)]) {
                let place = format!("a person {what} after a stop at {name} {nth}");
                let halfway = stopped(&before, &report, Meanwhile::Nothing, (name, nth));
                act(halfway.path(), &before);
                let mut end = before.clone();
                if what.contains("waits") {
                    end.insert("functions.rhai".into(), b"mine".to_vec());
                }
                late_finish(&tree(halfway.path()), &end, &place);
            }
        };
        std::thread::scope(|scope| {
            for (what, act) in acts {
                scope.spawn(move || late(what, act));
            }
        });
    }

    /// Finish a stopped save, and stop that run at every step too. The version
    /// is not saved, and the project ends as `end`.
    fn late_finish(halfway: &Tree, end: &Tree, place: &str) {
        for again in 0.. {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            put(root, halfway);
            let finish = |step: Step| resume(&Lock::project(root)?, step);
            let whole = until(again, finish);
            let last = whole.is_some();
            let mut answer = whole.unwrap_or_else(|| finish(&mut |_| {}));
            // The person moves away what the tool names, as it asks.
            let aside = tempfile::tempdir().unwrap();
            for turn in 0.. {
                match &answer {
                    Err(error) if error.code == "coordinator.output.occupied" => {
                        let file = error.file.as_deref().unwrap();
                        fs::rename(file, aside.path().join(turn.to_string())).unwrap();
                    }
                    _ => break,
                }
                answer = finish(&mut |_| {});
            }
            let place = format!("{place}, then {again}");
            let found = own(root);
            let mut paths = found.keys().chain(end.keys());
            let other = paths.find(|path| found.get(*path) != end.get(*path));
            assert_eq!(other, None, "{place}: {answer:?}");
            let mine = |files: &Tree| files.values().any(|bytes| bytes == b"mine");
            assert_eq!(mine(&tree(root)), mine(halfway), "{place}");
            match answer {
                // The run before this one had ended the save already.
                Ok(report) => assert!(report.is_none() && !last, "{place}: {report:?}"),
                Err(error) => {
                    assert_eq!(error.code, "coordinator.output.changed", "{place}");
                    let state = json!({"version":"2","state":"not-saved"});
                    assert_eq!(told(&Err(error)), state, "{place}");
                }
            }
            if last {
                break;
            }
        }
    }

    #[test]
    fn a_leftover_never_hides_whether_the_version_is_saved() {
        let first = first();
        let project = second(first.path());
        let start = tree(project.path());
        let report = describe(project.path(), planner::Mode::Promote).unwrap();
        let warned = |diagnostics: &Value, file: &Path| {
            let last = diagnostics.as_array().unwrap().last().unwrap().clone();
            assert_eq!(last["code"], "coordinator.output.left", "{last}");
            assert_eq!(last["severity"], "warning");
            assert_eq!(last["source"]["file"], file.to_str().unwrap());
        };

        // An editor holds the draft open and writes after it was compared.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        put(root, &start);
        let mut held = fs::OpenOptions::new()
            .append(true)
            .open(root.join("draft/workflow.yaml"))
            .unwrap();
        let answer = save(root, &report, Meanwhile::Nothing, &mut |name| {
            if name == "keep the moves" {
                held.write_all(b"# typed late\n").unwrap();
            }
        });
        assert_eq!(told(&answer), json!({"version":"2","state":"saved"}));
        let kept = root.join(DONE).join("old/draft/workflow.yaml");
        warned(&answer.unwrap()["diagnostics"], &kept);
        assert!(fs::read_to_string(&kept)
            .unwrap()
            .ends_with("# typed late\n"));
        readers(root, &Ok(Some("2")));
        // The next save does not begin beside it, and says nothing of a version.
        draft(root, planner::Mode::Draft);
        let next = promote(root, Some("any"), || unreachable!());
        assert_eq!(told(&next), Value::Null);
        assert_eq!(next.unwrap_err().code, "coordinator.output.left");

        // Somebody writes into the new version, so the save goes back.
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        put(root, &start);
        let file = root.join("workflow.yaml");
        let mut once = true;
        let answer = save(root, &report, Meanwhile::Nothing, &mut |name| {
            if name == "put a new file in place" && file.exists() && once {
                once = false;
                fs::write(&file, "mine").unwrap();
            }
        });
        assert_eq!(told(&answer), json!({"version":"2","state":"not-saved"}));
        let error = answer.unwrap_err();
        assert_eq!(error.code, "coordinator.output.changed");
        assert_eq!(error.file.as_deref(), Some(&file));
        // That file is the version before again, so the text says where to look.
        let place = "It is now in .coordinator-promoted/new/workflow.yaml.";
        assert!(error.message.ends_with(place), "{}", error.message);
        let kept = root.join(DONE).join("new/workflow.yaml");
        warned(&error.report().to_json_value(), &kept);
        assert_eq!(fs::read(&kept).unwrap(), b"mine");
        assert_eq!(own(root), start);
    }

    #[test]
    fn a_draft_that_was_not_described_is_never_used_up() {
        let first = first();
        let project = second(first.path());
        let root = project.path();
        let report = describe(root, planner::Mode::Promote).unwrap();
        let file = root.join("draft/workflow.yaml");
        let reviewed = fs::read(&file).unwrap();
        // The reviewed draft is there only while the version is described.
        fs::write(&file, "mine").unwrap();
        let before = tree(root);
        let answer = promote(root, report["review"].as_str(), || {
            fs::write(&file, &reviewed).unwrap();
            let shown = describe(root, planner::Mode::Promote);
            fs::write(&file, "mine").unwrap();
            shown
        });
        assert_eq!(told(&answer), Value::Null);
        let error = answer.unwrap_err();
        assert_eq!(error.code, "coordinator.output.changed");
        assert_eq!(error.file.as_deref(), Some(&file));
        assert_eq!(tree(root), before);
    }

    #[test]
    fn a_move_that_fails_brings_the_version_before_back() {
        let first = first();
        let project = second(first.path());
        let start = tree(project.path());
        let report = describe(project.path(), planner::Mode::Promote).unwrap();
        let mode = |root: &Path, bits| {
            fs::set_permissions(root, fs::Permissions::from_mode(bits)).unwrap();
        };
        for name in ["move an old file away", "put a new file in place"] {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            put(root, &start);
            let mut seen = 0;
            let answer = save(root, &report, Meanwhile::Nothing, &mut |step| {
                seen += usize::from(step == name);
                if seen == 2 {
                    // Nothing can be moved in or out of the project now.
                    mode(root, 0o555);
                }
            });
            mode(root, 0o755);
            let state = json!({"version":"2","state":"unfinished","finishedBy":"promote",
                "result":"not-saved"});
            assert_eq!(told(&answer), state, "{name}");
            readers(root, &Err(true));
            let answer = promote(root, None, || unreachable!());
            let state = json!({"version":"2","state":"not-saved"});
            assert_eq!(told(&answer), state, "{name}");
            assert_eq!(answer.unwrap_err().code, "coordinator.output.write");
            assert_eq!(tree(root), start, "{name}");
        }
    }

    #[test]
    fn storage_that_cannot_hold_a_project_is_refused() {
        let project = first();
        let root = project.path();
        let before = tree(root);
        let mut lock = Lock::project(root).unwrap();
        lock.held = false;
        let error = Promotion::start(lock).map(|_| ()).unwrap_err();
        assert_eq!(error.code, "coordinator.output.file-system");
        assert_eq!(tree(root), before);
    }

    /// The duplicate stands in for a child that this process is starting.
    #[test]
    fn a_dropped_lock_lets_go_of_the_project_a_starting_child_still_copies() {
        let directory = tempfile::tempdir().unwrap();
        let first = Lock::project(directory.path()).unwrap();
        assert!(first.held);
        let copied = first.root.try_clone().unwrap();
        drop(first);
        Lock::project(directory.path()).map(drop).unwrap();
        drop(copied);
    }

    #[test]
    fn places_that_cannot_be_replaced_are_refused_before_anything_moves() {
        let first = first();
        let project = second(first.path());
        let start = tree(project.path());
        let report = describe(project.path(), planner::Mode::Promote).unwrap();
        type Prepare = fn(&Path);
        let cases: [(Prepare, &str, &str); 5] = [
            (
                |root| {
                    let file = root.join("functions.rhai");
                    fs::set_permissions(file, fs::Permissions::from_mode(0o444)).unwrap();
                },
                "coordinator.output.write",
                "functions.rhai",
            ),
            (
                |root| {
                    let folder = root.join("fixtures");
                    fs::set_permissions(folder, fs::Permissions::from_mode(0o555)).unwrap();
                },
                "coordinator.output.write",
                "fixtures",
            ),
            (
                |root| {
                    fs::rename(root.join("fixtures"), root.join("kept")).unwrap();
                    symlink(root.join("kept"), root.join("fixtures")).unwrap();
                },
                "coordinator.output.write",
                "fixtures",
            ),
            (
                |root| {
                    fs::rename(root.join("workflow.yaml"), root.join("kept")).unwrap();
                    symlink(root.join("kept"), root.join("workflow.yaml")).unwrap();
                },
                "coordinator.output.write",
                "workflow.yaml",
            ),
            (
                |root| fs::write(root.join("fixtures/notes.txt"), "mine").unwrap(),
                "coordinator.output.unused",
                "fixtures/notes.txt",
            ),
        ];
        for (prepare, code, path) in cases {
            let temp = tempfile::tempdir().unwrap();
            let root = temp.path();
            put(root, &start);
            prepare(root);
            let before = tree(root);
            let error = save(root, &report, Meanwhile::Nothing, &mut |_| {}).unwrap_err();
            assert_eq!(error.code, code, "{path}");
            assert_eq!(error.file.as_deref(), Some(&root.join(path)));
            assert_eq!(tree(root), before, "{path}");
            if path == "fixtures" && !root.join(path).is_symlink() {
                // The folder itself has to go with the test.
                fs::set_permissions(root.join(path), fs::Permissions::from_mode(0o755)).unwrap();
            }
        }
    }

    #[test]
    fn the_new_files_keep_the_modes_of_the_old_ones() {
        let first = first();
        let project = second(first.path());
        let root = project.path();
        let mode = |path: &str| fs::metadata(root.join(path)).unwrap().permissions().mode() & 0o777;
        for (path, bits) in [("workflow.yaml", 0o640), ("fixtures", 0o750)] {
            fs::set_permissions(root.join(path), fs::Permissions::from_mode(bits)).unwrap();
        }
        let report = describe(root, planner::Mode::Promote).unwrap();
        save(root, &report, Meanwhile::Nothing, &mut |_| {}).unwrap();
        assert_eq!((mode("workflow.yaml"), mode("fixtures")), (0o640, 0o750));
    }

    #[test]
    fn a_marker_of_another_program_is_never_repaired() {
        let project = first();
        let root = project.path();
        fs::create_dir(root.join(RECOVERY)).unwrap();
        for record in [
            "",
            r#"{"format":"another/v1","version":"4","old":{},"new":{}}"#,
        ] {
            fs::write(root.join(RECOVERY).join(RECORD), record).unwrap();
            let before = tree(root);
            let read = describe(root, planner::Mode::Draft).unwrap_err();
            let save = promote(root, Some("any"), || unreachable!()).unwrap_err();
            for error in [read, save] {
                assert_eq!(error.code, "procedure.draft");
            }
            assert_eq!(tree(root), before);
        }
    }

    #[test]
    fn a_leftover_that_may_hold_work_is_named_and_never_removed() {
        // Files of the project without the record that says what they were, and
        // files of the project before the save could have moved them.
        for (name, kept) in [(DONE, "old/workflow.yaml"), (STAGED, "old/workflow.yaml")] {
            let project = first();
            let root = project.path();
            fs::create_dir_all(root.join(name).join("old")).unwrap();
            fs::write(root.join(name).join(kept), "my work").unwrap();
            let before = tree(root);
            let error = promote(root, Some("any"), || unreachable!()).unwrap_err();
            assert_eq!(error.code, "coordinator.output.left", "{name}");
            assert_eq!(tree(root), before, "{name}");
        }
    }

    #[test]
    fn the_draft_goes_only_while_the_project_holds_its_version() {
        let first = first();
        let project = second(first.path());
        let before = tree(project.path());
        let report = describe(project.path(), planner::Mode::Promote).unwrap();
        // The save is over, but a person puts the version from before back.
        let over = ("remove the working files", 0);
        let halfway = stopped(&before, &report, Meanwhile::Nothing, over);
        let root = halfway.path();
        let mut restored = before.clone();
        restored.retain(|path, _| !path.starts_with("draft/"));
        put(root, &restored);
        let error = promote(root, Some("any"), || unreachable!()).unwrap_err();
        assert_eq!(error.code, "coordinator.output.left");
        // The whole folder stays, so it is named and not each file in it.
        assert_eq!(error.file.as_deref(), Some(&root.join(DONE).join("old")));
        let kept = tree(&root.join(DONE).join("old/draft"));
        assert_eq!(kept["workflow.yaml"], before["draft/workflow.yaml"]);
        assert_eq!(kept["procedure.bpmn"], before["draft/procedure.bpmn"]);

        // The save went back, and then the draft that could make the new files
        // again is removed.
        let edits = Meanwhile::Edits("procedure.bpmn");
        let halfway = stopped(&before, &report, edits, over);
        let root = halfway.path();
        fs::remove_dir_all(root.join("draft")).unwrap();
        let error = promote(root, Some("any"), || unreachable!()).unwrap_err();
        assert_eq!(error.code, "coordinator.output.left");
        assert_eq!(error.file.as_deref(), Some(&root.join(DONE).join("new")));
        let kept = tree(&root.join(DONE).join("new"));
        for (path, text) in report["files"].as_object().unwrap() {
            assert_eq!(kept[path], text.as_str().unwrap().as_bytes(), "{path}");
        }
    }

    /// Random stops, and a person who works in between. Each run of the test
    /// makes the same choices.
    #[test]
    fn random_stops_and_changes_lose_nothing() {
        std::thread::scope(|scope| {
            for part in 0..8 {
                scope.spawn(move || (part..800).step_by(8).for_each(random_save));
            }
        });
    }

    fn random_save(seed: usize) {
        let mut state = (seed as u64 + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut roll = |sides: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 11) as usize % sides
        };
        let place = |path: &str| path.split('/').next().unwrap().to_owned();
        let version = |name: &str, paths: &[&str]| -> Tree {
            let file = |path: &&str| ((*path).to_owned(), format!("{name} {path}").into());
            paths.iter().map(file).collect()
        };
        let paths = ["workflow.yaml", "fixtures/a", "draft/a", "generated/a"];
        // Now and then a first version, which replaces only the draft.
        let old = version("old", &paths[2 * usize::from(roll(4) == 0)..3 + roll(2)]);
        let new = version("new", &paths[..2]);
        let digests = old.iter().map(|(path, bytes)| (path, sha256_uri(bytes)));
        let texts = new.keys().map(|path| (path, format!("new {path}")));
        let report = json!({"review":"r","procedure":{"version":"2"},"diagnostics":[],
            "reviewedFiles":digests.collect::<BTreeMap<_, _>>(),
            "files":texts.collect::<BTreeMap<_, _>>()});
        let (temp, aside) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
        let root = temp.path();
        put(root, &old);
        let mut touched = BTreeSet::new();
        let mut log = vec![format!("seed {seed}")];
        for round in 0.. {
            assert!(round < 40, "no run ends it: {log:#?}");
            // Later runs are left alone, so that one of them ends the save.
            let limit = if round < 5 { 50 } else { usize::MAX };
            let (stop, act) = (roll(limit), roll(limit));
            let (path, moved, what) = (paths[roll(4)], ["", "old", "new"][roll(3)], roll(3));
            let mut before = tree(root);
            let marker = root.join(RECOVERY).exists();
            let (mut count, mut proved) = (0, false);
            let answer = until(stop, |stop| {
                let step: Step = &mut |name| {
                    // Nobody can find a change that comes after the last look.
                    proved |= matches!(name, "keep the new version" | "end the save");
                    if count == act && !proved {
                        // An editor can still have a file open that was moved.
                        let moved = root.join(RECOVERY).join(moved).join(path);
                        let file = if moved.exists() {
                            moved
                        } else {
                            root.join(path)
                        };
                        log.push(format!("{name}: a person does {what} to {file:?}"));
                        touched.insert(place(path));
                        if what == 0 {
                            drop(fs::remove_file(file));
                        } else {
                            fs::create_dir_all(file.parent().unwrap()).unwrap();
                            fs::write(file, format!("mine {round}")).unwrap();
                        }
                        before = tree(root);
                    }
                    count += 1;
                    stop(name);
                };
                let lock = Lock::project(root)?;
                match (round, marker) {
                    (0, _) => Promotion::start(lock)?.save(report.clone(), "r", step),
                    (_, true) => resume(&lock, step).map(Option::unwrap),
                    (_, false) => Promotion::start(lock).map(|_| Value::Null),
                }
            });
            log.push(format!("round {round}: {answer:?}"));
            let after = tree(root);
            let whole = new.keys().all(|path| after.get(path) == new.get(path));
            for (path, bytes) in &before {
                let kept = after.values().any(|other| other == bytes);
                let mine = bytes.starts_with(b"mine");
                let lost = !kept && (mine || (bytes.starts_with(b"old") && !whole));
                assert!(!lost, "{path} is lost: {log:#?}");
                // On the way back, a place whose old file has returned is over.
                let waits = format!("{RECOVERY}/old/{}", place(path));
                let over = before.contains_key(&format!("{RECOVERY}/{BACK}"))
                    && old.contains_key(path)
                    && !before.keys().any(|other| other.starts_with(&waits));
                assert!(!over || after.get(path) == Some(bytes), "{path}: {log:#?}");
            }
            let open = root.join(RECOVERY).exists();
            if let Some(answer) = answer {
                let told = told(&answer)["state"].clone();
                assert_eq!(told == "unfinished", open, "{log:#?}");
                assert!(told != "saved" || whole, "{log:#?}");
                for path in paths.iter().filter(|path| !touched.contains(&place(path))) {
                    let back = after.get(*path) == old.get(*path);
                    assert!(told != "not-saved" || back, "{path}: {log:#?}");
                }
                if let Some(file) = answer.err().filter(|_| open).and_then(|error| error.file) {
                    fs::rename(&*file, aside.path().join(round.to_string())).unwrap();
                }
            }
            if round > 0 && !marker && !open {
                break;
            }
        }
    }

    #[test]
    fn a_record_never_leads_outside_the_places_of_a_version() {
        let project = first();
        let root = project.path();
        fs::create_dir(root.join(RECOVERY)).unwrap();
        for path in ["../a", "packs", "fixtures/../a", "fixtures/a/b", "draft/a"] {
            let record = json!({"format":FORMAT,"version":"1","old":{},"new":{path:"x"}});
            fs::write(root.join(RECOVERY).join(RECORD), record.to_string()).unwrap();
            assert!(interrupted(root).is_none(), "{path}");
        }
    }
}
