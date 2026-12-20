// SPDX-License-Identifier: Apache-2.0

//! Governed pack file bytes supplied either by a library host or by the
//! maintained file-based convenience loaders.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

/// The non-document files a pack inventory pins, keyed by the exact relative
/// path the pack names. Compilation verifies every consumed value against the
/// pack's digest before parsing or compiling it.
#[derive(Debug, Default)]
pub struct PackArtifactBytes {
    files: BTreeMap<String, Vec<u8>>,
}

/// Project-owned scripts and schemas use the same bounded in-memory byte
/// source as pack artifacts, but remain a distinct authority and namespace at
/// the compile boundary.
pub type ProjectArtifactBytes = PackArtifactBytes;

impl PackArtifactBytes {
    /// Build a supplied artifact set. Repeated paths keep the last supplied
    /// value; the pack digest still decides whether that value is admissible.
    pub fn new(files: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
        Self {
            files: files.into_iter().collect(),
        }
    }

    /// Add or replace one exact pack-relative path.
    pub fn insert(
        &mut self,
        path: impl Into<String>,
        bytes: impl Into<Vec<u8>>,
    ) -> Option<Vec<u8>> {
        self.files.insert(path.into(), bytes.into())
    }
}

/// A governed file was absent/unreadable or exceeded the caller's bound.
pub(crate) enum ArtifactReadError {
    Unavailable,
    TooLarge,
}

/// The one read seam used by script and query compilation. The in-memory
/// implementation performs no file-system operation; file-based hosts retain
/// their existing convenience path through the `Path` implementation.
pub(crate) trait ArtifactSource {
    fn read_bounded(&self, path: &str, limit: usize) -> Result<Vec<u8>, ArtifactReadError>;

    /// A byte set has exact logical names. File hosts must also check
    /// containment after resolving links, before opening any file.
    fn read_reviewed(
        &self,
        path: &str,
        _scope: &Path,
        limit: usize,
    ) -> Result<Vec<u8>, ArtifactReadError> {
        self.read_bounded(path, limit)
    }
}

/// Locate a regular artifact under the host root and its model directory.
/// The empty scope selects the root for the model itself. Lock, check and
/// runtime use the same rule, including for an invocation in the project.
///
/// # Errors
/// Missing files, unclean paths and links outside either directory fail.
pub fn reviewed_path(root: &Path, path: &str, scope: &Path) -> io::Result<PathBuf> {
    let outside = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "the artifact is outside its reviewed directory or is not a regular file",
        )
    };
    if !registry_adapter_core::is_clean_mapping_path(path) || !Path::new(path).starts_with(scope) {
        return Err(outside());
    }
    let root = if root.as_os_str().is_empty() {
        Path::new(".")
    } else {
        root
    }
    .canonicalize()?;
    let base = root.join(scope).canonicalize()?;
    if !base.starts_with(&root) {
        return Err(outside());
    }
    let candidate = root.join(path).canonicalize()?;
    if !candidate.starts_with(base) || !candidate.metadata()?.is_file() {
        return Err(outside());
    }
    Ok(candidate)
}

impl ArtifactSource for PackArtifactBytes {
    fn read_bounded(&self, path: &str, limit: usize) -> Result<Vec<u8>, ArtifactReadError> {
        let bytes = self.files.get(path).ok_or(ArtifactReadError::Unavailable)?;
        if bytes.len() > limit {
            return Err(ArtifactReadError::TooLarge);
        }
        Ok(bytes.clone())
    }
}

impl ArtifactSource for Path {
    fn read_bounded(&self, path: &str, limit: usize) -> Result<Vec<u8>, ArtifactReadError> {
        read_file(&self.join(path), limit)
    }

    fn read_reviewed(
        &self,
        path: &str,
        scope: &Path,
        limit: usize,
    ) -> Result<Vec<u8>, ArtifactReadError> {
        let file = reviewed_path(self, path, scope).map_err(|_| ArtifactReadError::Unavailable)?;
        read_file(&file, limit)
    }
}

fn read_file(path: &Path, limit: usize) -> Result<Vec<u8>, ArtifactReadError> {
    let file = File::open(path).map_err(|_| ArtifactReadError::Unavailable)?;
    let length = file
        .metadata()
        .map_err(|_| ArtifactReadError::Unavailable)?
        .len();
    if length > limit as u64 {
        return Err(ArtifactReadError::TooLarge);
    }
    let mut bytes = Vec::with_capacity(limit.min(length as usize));
    file.take(limit.saturating_add(1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| ArtifactReadError::Unavailable)?;
    if bytes.len() > limit {
        Err(ArtifactReadError::TooLarge)
    } else {
        Ok(bytes)
    }
}
