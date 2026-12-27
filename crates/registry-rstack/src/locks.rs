// SPDX-License-Identifier: Apache-2.0
//! Advisory locks on the files of an installation.

use fs2::FileExt;
use std::fs::File;
use std::io::{ErrorKind, Result};

/// A file with an advisory lock that its owner releases explicitly.
///
/// The lock belongs to the open file, and a process that another thread starts
/// at the same moment holds a copy of that file until its exec. Closing the
/// file would leave the lock with the copy, so the next owner would still find
/// it taken. The explicit release also ends the lock for every copy.
#[derive(Debug)]
pub(crate) struct FileLock(File);

impl FileLock {
    /// Wait until no other process holds the lock, then take it.
    pub(crate) fn exclusive(file: File) -> Result<Self> {
        FileExt::lock_exclusive(&file)?;
        Ok(Self(file))
    }

    /// Wait until no process holds the lock exclusively, then take it beside
    /// other shared holders.
    pub(crate) fn shared(file: File) -> Result<Self> {
        FileExt::lock_shared(&file)?;
        Ok(Self(file))
    }

    /// Take the lock, or answer `None` when another process holds it.
    pub(crate) fn try_exclusive(file: File) -> Result<Option<Self>> {
        match FileExt::try_lock_exclusive(&file) {
            Ok(()) => Ok(Some(Self(file))),
            Err(error) if error.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(error) => Err(error),
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file is the fallback, and there is nobody to tell.
        let _ = FileExt::unlock(&self.0);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_released_lock_is_free_while_a_starting_process_holds_a_copy_of_its_file() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("test.lock");
        File::create(&path).unwrap();
        let open = || File::open(&path).unwrap();

        for take in [FileLock::exclusive, FileLock::shared] {
            let owner = take(open()).unwrap();
            // What a child has between its fork and its exec.
            let copy = owner.0.try_clone().unwrap();
            assert!(FileLock::try_exclusive(open()).unwrap().is_none());
            drop(owner);
            assert!(FileLock::try_exclusive(open()).unwrap().is_some());
            drop(copy);
        }
    }
}
