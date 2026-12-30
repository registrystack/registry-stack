// SPDX-License-Identifier: Apache-2.0

//! The runtime file's path, as the operator gave it and as the loader needs it.

use std::path::{Path, PathBuf};

use registry_platform_yaml::Diagnostic;

/// Restore the operator's path when a diagnostic refers to the resolved runtime file.
pub fn restore_diagnostic_path(diagnostics: &mut [Diagnostic], absolute: &Path, given: &Path) {
    let absolute = absolute.display().to_string();
    let given = given.display().to_string();
    for diagnostic in diagnostics {
        if let Some(source) = &mut diagnostic.source {
            if source.file == absolute {
                source.file.clone_from(&given);
            }
        }
        for related in &mut diagnostic.related {
            if related.file == absolute {
                related.file.clone_from(&given);
            }
        }
    }
}

/// Prefix relative paths without erasing segments the runtime loader must check.
pub fn absolute_runtime_path(path: &Path) -> Option<PathBuf> {
    if path.is_absolute() || path.as_os_str().is_empty() {
        return Some(path.to_path_buf());
    }
    Some(std::env::current_dir().ok()?.join(path))
}
