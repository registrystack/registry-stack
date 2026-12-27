// SPDX-License-Identifier: Apache-2.0
//! Small owner-only filesystem boundary for retained local development state.

use anyhow::{bail, Context, Result};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    ops::RangeInclusive,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
};

pub(super) fn directory(path: &Path) -> Result<()> {
    if !path.exists() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(path)
            .context("cannot create private local directory")?;
    }
    check(path, true)
}

pub(super) fn check(path: &Path, directory: bool) -> Result<()> {
    let metadata = fs::symlink_metadata(path).context("local state path is missing")?;
    check_metadata(&metadata, directory)
}

pub(super) fn check_metadata(metadata: &fs::Metadata, directory: bool) -> Result<()> {
    check_links(metadata, directory, 1..=1)
}

fn check_links(metadata: &fs::Metadata, directory: bool, links: RangeInclusive<u64>) -> Result<()> {
    if metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.permissions().mode() & 0o077 != 0
        || (directory && !metadata.is_dir())
        || (!directory && (!metadata.is_file() || !links.contains(&metadata.nlink())))
    {
        bail!("local state must use ordinary owner-only directories and single-link files");
    }
    Ok(())
}

pub(super) fn read(path: &Path, maximum: u64) -> Result<Vec<u8>> {
    // Another writer's atomic replace can also land while this looks the path
    // up, and the file it found then has no link left.
    let metadata = fs::symlink_metadata(path).context("local state path is missing")?;
    check_links(&metadata, false, 0..=1)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    #[cfg(test)]
    if let Some(hook) = AFTER_OPEN.take() {
        hook(path);
    }
    // Check the file this read opened rather than looking its path up again.
    // Another writer's atomic replace may rename a successor over the path
    // after the open: the opened file keeps its complete bytes and has no
    // link left, so no other path reaches it either.
    check_links(&file.metadata()?, false, 0..=1)?;
    let mut bytes = Vec::new();
    (&mut file).take(maximum + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > maximum {
        bail!("local state exceeds its size limit");
    }
    Ok(bytes)
}

// Test-only seam that stands in for another writer acting on the path once
// `read` has opened it, as a supervisor saving state does while `dev start`
// polls that state. It runs once.
#[cfg(test)]
thread_local! {
    pub(super) static AFTER_OPEN: std::cell::Cell<Option<fn(&Path)>> =
        const { std::cell::Cell::new(None) };
}

pub(super) fn create(path: &Path, bytes: &[u8]) -> Result<()> {
    check(
        path.parent()
            .context("local output needs a parent directory")?,
        true,
    )?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .context("local credential or state output already exists or cannot be created")?;
    file.write_all(bytes)?;
    file.sync_all()?;
    Ok(())
}

pub(super) fn replace(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        check(path, false)?;
    }
    let parent = path.parent().context("state requires a parent directory")?;
    check(parent, true)?;
    let temporary = parent.join(format!(".state-{}", uuid::Uuid::new_v4()));
    create(&temporary, bytes)?;
    if let Err(error) = fs::rename(&temporary, path) {
        let _ = fs::remove_file(&temporary);
        return Err(error.into());
    }
    File::open(parent)?.sync_all()?;
    Ok(())
}

/// A held lifecycle lock.
///
/// Closing the file is not enough to release it: a child process that this
/// process is starting holds a copy of every open descriptor until it runs its
/// own program, and the lock stays held as long as any copy is open. An
/// explicit unlock releases it for every copy.
pub(super) struct Lock {
    file: File,
}

impl Drop for Lock {
    fn drop(&mut self) {
        // The close that follows releases the lock when this process holds the
        // only copy, so a failure here has nothing left to report.
        let _ = rustix::fs::flock(&self.file, rustix::fs::FlockOperation::Unlock);
    }
}

pub(super) fn lock(path: &Path) -> Result<Lock> {
    if !path.exists() {
        match create(path, b"") {
            Ok(()) => (),
            Err(_) if path.exists() => (),
            Err(error) => return Err(error),
        }
    }
    check(path, false)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(rustix::fs::OFlags::NOFOLLOW.bits() as i32)
        .open(path)?;
    rustix::fs::flock(&file, rustix::fs::FlockOperation::NonBlockingLockExclusive)
        .context("another local lifecycle operation or supervisor is active")?;
    Ok(Lock { file })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dropped_lock_is_free_while_a_starting_child_still_holds_a_copy() {
        let directory = tempfile::tempdir().expect("temporary directory");
        fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))
            .expect("owner-only directory");
        let path = directory.path().join("lifecycle.lock");
        let held = lock(&path).expect("the first lock");
        // A child that is between fork and exec holds the same open file.
        let copy = held.file.try_clone().expect("a copy of the descriptor");
        assert!(lock(&path).is_err(), "a held lock refuses a second holder");
        drop(held);
        lock(&path).expect("the released lock can be taken again");
        drop(copy);
    }
}
