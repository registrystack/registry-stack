// SPDX-License-Identifier: Apache-2.0
//! Advisory locks on the files of a run and its project.

use std::{
    fs::{File, TryLockError},
    io,
    ops::Deref,
};

/// A file with an advisory lock that its owner releases explicitly.
///
/// The lock belongs to the open file, and a process that another thread starts
/// at the same moment holds a copy of that file until its exec. Closing the
/// file would leave the lock with the copy, so the next owner would still find
/// it taken. The explicit release also ends the lock for every copy.
#[derive(Debug)]
pub(super) struct FileLock(File);

impl FileLock {
    /// Wait until no other process holds the lock, then take it.
    pub(super) fn exclusive(file: File) -> io::Result<Self> {
        file.lock()?;
        Ok(Self(file))
    }

    /// Take the lock, or answer `None` when another process holds it.
    pub(super) fn try_exclusive(file: File) -> io::Result<Option<Self>> {
        let taken = file.try_lock();
        Self::taken(file, taken)
    }

    /// Take the lock beside other shared holders, or answer `None` when a
    /// process holds it exclusively. Two of these never refuse each other, so
    /// a check that only looks for an exclusive holder uses this.
    pub(super) fn try_shared(file: File) -> io::Result<Option<Self>> {
        let taken = file.try_lock_shared();
        Self::taken(file, taken)
    }

    fn taken(file: File, taken: Result<(), TryLockError>) -> io::Result<Option<Self>> {
        match taken {
            Ok(()) => Ok(Some(Self(file))),
            Err(TryLockError::WouldBlock) => Ok(None),
            Err(TryLockError::Error(error)) => Err(error),
        }
    }
}

impl Deref for FileLock {
    type Target = File;

    fn deref(&self) -> &File {
        &self.0
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the file is the fallback, and there is nobody to tell.
        let _ = self.0.unlock();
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

        let owner = FileLock::try_exclusive(open()).unwrap().unwrap();
        // What a child has between its fork and its exec.
        let copy = owner.try_clone().unwrap();
        assert!(FileLock::try_exclusive(open()).unwrap().is_none());
        assert!(FileLock::try_shared(open()).unwrap().is_none());
        drop(owner);

        let check = FileLock::try_shared(open()).unwrap().unwrap();
        let second = FileLock::try_shared(open()).unwrap();
        assert!(second.is_some(), "one check does not hold up another");
        drop((check, second));
        assert!(FileLock::try_exclusive(open()).unwrap().is_some());
        drop(copy);
    }
}
