// SPDX-License-Identifier: Apache-2.0
//! Value-free diagnostics emitted by `registry-platform-predicate`.

use std::fmt;

/// A single diagnostic produced while parsing or checking a predicate.
///
/// Messages never repeat caller-supplied or authored record values.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PredicateDiagnostic {
    pub code: &'static str,
    pub path: String,
    pub message: String,
}

impl PredicateDiagnostic {
    pub fn new(code: &'static str, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            message: message.into(),
        }
    }
}

impl fmt::Display for PredicateDiagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.path.is_empty() {
            write!(f, "{}: {}", self.code, self.message)
        } else {
            write!(f, "{}: {}: {}", self.code, self.path, self.message)
        }
    }
}

impl std::error::Error for PredicateDiagnostic {}

/// Extend a base path with a mapping key segment.
pub(crate) fn join_key(base: &str, key: &str) -> String {
    if base.is_empty() {
        key.to_owned()
    } else {
        format!("{base}.{key}")
    }
}

/// Extend a base path with a list index segment.
pub(crate) fn join_index(base: &str, index: usize) -> String {
    format!("{base}[{index}]")
}
