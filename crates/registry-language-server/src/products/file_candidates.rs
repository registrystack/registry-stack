// SPDX-License-Identifier: Apache-2.0
//! Contained sibling names for repairing a missing authored file reference.
//!
//! The reference chooses one directory and file role. This module inspects only
//! that directory's entries and file metadata; it never reads candidate bytes.

use std::path::{Path, PathBuf};

use super::spec::FileRule;
use crate::workspace::inventory::Inventory;

pub(super) struct FileCandidate {
    pub name: String,
    pub path: PathBuf,
}

pub(super) fn sibling_candidates(
    inventory: &mut Inventory<'_>,
    target: &Path,
    authored_value: &str,
    rule: FileRule,
) -> Vec<FileCandidate> {
    // Hierarchical and dynamic transforms need their own role-aware candidates.
    if rule.prefix.contains(['{', '}']) || rule.suffix.contains(['{', '}', '/']) {
        return Vec::new();
    }
    let transformed = format!("{}{}{}", rule.prefix, authored_value, rule.suffix);
    let written_parent = transformed.rsplit_once('/').map(|(parent, _)| parent);
    let mut candidates = Vec::new();
    for path in inventory.siblings(target) {
        let Some(filename) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let written = written_parent.map_or_else(
            || filename.to_owned(),
            |parent| format!("{parent}/{filename}"),
        );
        let Some(name) = written
            .strip_prefix(rule.prefix)
            .and_then(|name| name.strip_suffix(rule.suffix))
        else {
            continue;
        };
        if !name.is_empty() {
            candidates.push(FileCandidate {
                name: name.to_owned(),
                path,
            });
        }
    }
    candidates.sort_by(|left, right| left.name.cmp(&right.name));
    candidates
}
