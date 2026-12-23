// SPDX-License-Identifier: Apache-2.0
//! The authoring writer publishes a private recovery record before the
//! first replacement and removes it only after the last directory sync.
//! Readers take only the version from it and never try to restore its contents.
use crate::{CoordinatorError, Result};
use serde_json::json;
use std::{io::ErrorKind, path::Path, time::SystemTime};

/// The name of the record while a save replaces files.
pub(crate) const RECOVERY: &str = ".coordinator-recovery";

pub(crate) struct ProjectRead<'a> {
    root: &'a Path,
    authoring: bool,
    modified: Option<SystemTime>,
}

/// The refusal of a project where the save of a version did not reach its end.
/// `back` tells that the save found a change and was returning the old files.
pub(crate) fn interrupted_save(version: &str, back: bool) -> CoordinatorError {
    let message = if back {
        format!("Saving version {version} stopped before every file was back in its place, or it is still running.")
    } else {
        format!("Saving version {version} stopped before its end, or it is still running.")
    };
    CoordinatorError::new("coordinator.output.unfinished", message)
        .suggest("Wait for a save that is still running. Otherwise run author with --promote and --output for this project again. It finishes this save and needs no new review. Change no file before that.")
        .with_members(unfinished(version, back))
}

/// The member that every answer has once a save began to replace files. It
/// says whether the version is in the project.
pub(crate) fn ended(version: &str, state: &str) -> serde_json::Value {
    json!({"save":{"version":version,"state":state}})
}

/// The same member while only the command that finishes the save can tell.
pub(crate) fn unfinished(version: &str, back: bool) -> serde_json::Value {
    let mut members = ended(version, "unfinished");
    members["save"]["finishedBy"] = json!("promote");
    members["save"]["result"] = json!(if back { "not-saved" } else { "saved" });
    members
}

/// The refusal of a second run beside a save.
pub(crate) fn busy() -> CoordinatorError {
    CoordinatorError::new(
        "coordinator.output.busy",
        "Another run is saving files in this project. No file changed.",
    )
    .suggest("Wait until it ends, then try again.")
}

pub(crate) fn recovery() -> CoordinatorError {
    CoordinatorError::new(
        "procedure.draft",
        "A procedure save is in progress or needs recovery.",
    ).suggest("Wait for the save to finish. If it was interrupted, keep the project intact and compare the saved versions before continuing.")
}

impl<'a> ProjectRead<'a> {
    pub fn start(root: &'a Path, authoring: bool) -> Result<Self> {
        let modified = root.metadata().and_then(|m| m.modified()).ok();
        let guard = Self {
            root,
            authoring,
            modified,
        };
        guard.unlocked()?;
        Ok(guard)
    }

    fn unlocked(&self) -> Result<()> {
        for name in [RECOVERY, ".coordinator-draft-recovery"]
            .into_iter()
            .take(if self.authoring { 2 } else { 1 })
        {
            match self.root.join(name).symlink_metadata() {
                Err(error)
                    if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
                _ if name == RECOVERY => {
                    let save = crate::authoring::interrupted(self.root);
                    return Err(save.map_or_else(recovery, |(version, back)| {
                        interrupted_save(&version, back)
                    }));
                }
                _ => return Err(recovery()),
            }
        }
        Ok(())
    }

    pub fn finish(self) -> Result<()> {
        // Also catch a save that began and finished between file reads.
        // A rollback can restore the exact old workflow, so comparing only
        // the manifest's bytes here would miss an intervening replacement.
        self.unlocked()?;
        if self.modified.is_some()
            && self.modified != self.root.metadata().and_then(|m| m.modified()).ok()
        {
            return Err(CoordinatorError::new(
                "procedure.draft",
                "The project changed while it was read.",
            )
            .suggest("Run the command again."));
        }
        Ok(())
    }
}
