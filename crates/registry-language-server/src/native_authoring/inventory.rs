// SPDX-License-Identifier: Apache-2.0
//! Admitted native inputs. Never supplement a host capture from the file system.
use super::{digest, Error, Result};
use crate::safety::{secure_regular_file, SecureFileRead};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Component, Path, PathBuf},
};

const DOCUMENT_LIMIT: usize = 1024 * 1024;
const MAX_CAPTURE: usize = 8 * DOCUMENT_LIMIT;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(super) struct File {
    path: String,
    sha256: String,
    bytes_base64: String,
}

pub(super) enum Inventory {
    Disk(PathBuf),
    Capture(BTreeMap<String, Vec<u8>>),
}

#[derive(Clone, PartialEq, Eq)]
pub(super) enum Input {
    Bytes(Vec<u8>),
    Missing,
    Unavailable,
}

impl Input {
    pub(super) fn bytes(&self) -> Option<&[u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub(super) fn fingerprint(&self) -> String {
        match self {
            Self::Bytes(b) => digest(b),
            Self::Missing => "missing".into(),
            Self::Unavailable => "unavailable".into(),
        }
    }
}

fn allowed(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|part| {
            !part.is_empty()
                && !part.starts_with('.')
                && !matches!(part, "secrets" | "node_modules" | "target" | "vendor")
        })
}

pub(super) fn service_file(path: &str) -> Result<()> {
    if allowed(path)
        && Path::new(path)
            .file_name()
            .is_some_and(|x| x == "service.yaml")
    {
        Ok(())
    } else {
        Err(Error("invalid-service"))
    }
}

/// Compiler paths are relative to the declaring file. Admit sibling products
/// inside the authorized root without ever joining an unchecked disk path.
pub(super) fn resolve(service: &str, relative: &Path) -> Result<String> {
    let mut path = PathBuf::from(service);
    path.pop();
    for component in relative.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(name) => path.push(name),
            Component::ParentDir if path.pop() => {}
            _ => return Err(Error("outside-selection")),
        }
    }
    let name = path
        .to_str()
        .filter(|p| allowed(p))
        .ok_or(Error("outside-selection"))?;
    Ok(name.to_owned())
}

impl Inventory {
    pub(super) fn disk(root: PathBuf) -> Result<Self> {
        if !root.is_absolute() || !root.is_dir() || root.canonicalize().ok().as_ref() != Some(&root)
        {
            return Err(Error("invalid-root"));
        }
        Ok(Self::Disk(root))
    }

    pub(super) fn capture(files: Vec<File>) -> Result<Self> {
        if files.len() > 32 {
            return Err(Error("input-limit"));
        }
        let mut admitted = BTreeMap::new();
        let mut total = 0;
        for f in files {
            if !allowed(&f.path) || admitted.contains_key(&f.path) {
                return Err(Error("invalid-inventory"));
            }
            let bytes = STANDARD
                .decode(f.bytes_base64)
                .map_err(|_| Error("invalid-inventory"))?;
            total += bytes.len();
            if bytes.len() > DOCUMENT_LIMIT || total > MAX_CAPTURE {
                return Err(Error("input-limit"));
            }
            if digest(&bytes) != f.sha256 {
                return Err(Error("content-hash-mismatch"));
            }
            admitted.insert(f.path, bytes);
        }
        Ok(Self::Capture(admitted))
    }

    pub(super) fn read(&self, path: &str) -> Input {
        if !allowed(path) {
            return Input::Unavailable;
        }
        match self {
            Self::Capture(map) => map
                .get(path)
                .cloned()
                .map_or(Input::Unavailable, Input::Bytes),
            Self::Disk(root) => {
                let file = root.join(path);
                let opened = match secure_regular_file(root, &file) {
                    Ok(Some(f)) => f,
                    Ok(None) => return absent(root, path),
                    Err(_) => return Input::Unavailable,
                };
                match opened.read_bounded(DOCUMENT_LIMIT as u64) {
                    Ok(SecureFileRead::Bytes(b)) => Input::Bytes(b),
                    _ => Input::Unavailable,
                }
            }
        }
    }
}

// Distinguish absent from inadmissible without opening an unchecked leaf.
fn absent(root: &Path, path: &str) -> Input {
    let mut current = root.to_owned();
    for part in path.split('/') {
        current.push(part);
        match current.symlink_metadata() {
            Ok(meta) if meta.is_dir() => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Input::Missing,
            _ => return Input::Unavailable,
        }
    }
    Input::Unavailable
}
