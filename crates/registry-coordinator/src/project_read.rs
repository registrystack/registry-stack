// SPDX-License-Identifier: Apache-2.0
//! The authoring writer publishes a private recovery record before the
//! first replacement and removes it only after the last directory sync.
//! Readers never open the record or try to restore its contents.
use crate::{CoordinatorError, Result};
use std::{io::ErrorKind, path::Path, time::SystemTime};

pub(crate) struct ProjectRead<'a> {
    root: &'a Path,
    authoring: bool,
    modified: Option<SystemTime>,
}

fn recovery() -> CoordinatorError {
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
        for name in [".coordinator-recovery", ".coordinator-draft-recovery"]
            .into_iter()
            .take(if self.authoring { 2 } else { 1 })
        {
            match self.root.join(name).symlink_metadata() {
                Err(error)
                    if matches!(error.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {}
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
            return Err(recovery());
        }
        Ok(())
    }
}
