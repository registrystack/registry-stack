// SPDX-License-Identifier: Apache-2.0
//! Admission checks shared by disk captures and trusted snapshots.

use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use tower_lsp_server::ls_types::{Position, Range};

use super::{
    capabilities, Cursor, Failure, File, Identity, Operation, Request, Role, Snapshot, MAX_BYTES,
    MAX_FILES, MAX_FILE_BYTES, PROTOCOL,
};

pub(super) fn path_is_safe(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 4096
        && !path.contains(['\\', ':'])
        && !path.chars().any(char::is_control)
        && path.split('/').all(|segment| {
            !segment.is_empty()
                && !segment.starts_with('.')
                && segment.trim() == segment
                && !segment.eq_ignore_ascii_case("secrets")
                && !segment.eq_ignore_ascii_case("node_modules")
                && !matches!(
                    segment
                        .rsplit('.')
                        .next()
                        .unwrap_or_default()
                        .to_ascii_lowercase()
                        .as_str(),
                    "pem" | "key" | "p12" | "pfx"
                )
        })
}

fn digest_is_valid(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Identity {
    fn admitted(&self, snapshot: &Snapshot) -> Result<(), Failure> {
        // A supplied capture can contain multiple authorized projects. None
        // becomes part of a standalone query merely by sharing that capture.
        let selected = &snapshot.selection;
        let in_scope = if super::schemas::product(selected) == Some("service") {
            self.service.as_ref() == Some(selected)
                || (self.service.is_none()
                    && self.product == "service"
                    && &self.project == selected)
        } else {
            self.service.is_none() && &self.project == selected
        };
        if !self.is_valid() || !in_scope {
            return Err(Failure::Unavailable);
        }
        snapshot.source(&self.project)?;
        Ok(())
    }

    pub(super) fn is_valid(&self) -> bool {
        path_is_safe(&self.project)
            && self.service.as_deref().is_none_or(path_is_safe)
            && [
                Some(&self.product),
                Some(&self.kind),
                Some(&self.key),
                self.container.as_ref(),
                self.instance.as_ref(),
                self.module.as_ref(),
            ]
            .into_iter()
            .flatten()
            .all(|s| !s.is_empty() && s.len() <= 4096 && !s.chars().any(char::is_control))
    }
}

impl Request {
    pub(super) fn check_target(&self, snapshot: &Snapshot) -> Result<(), Failure> {
        if let Some(target) = &self.target {
            target.admitted(snapshot)?;
        }
        Ok(())
    }

    pub(super) fn validate(&self) -> Result<(), Failure> {
        let available = capabilities();
        if self.protocol != PROTOCOL
            || self
                .required_capabilities
                .iter()
                .any(|c| !available.contains(&c.as_str()))
        {
            return Err(Failure::Incompatible);
        }
        let selector_ok = match self.operation {
            Operation::Definition
            | Operation::References
            | Operation::Hover
            | Operation::Access
            | Operation::Impact => self.position.is_some() != self.target.is_some(),
            Operation::Completion | Operation::Schema => {
                self.position.is_some() && self.target.is_none()
            }
            Operation::Diagnostics | Operation::Symbols => self.target.is_none(),
        };
        if !selector_ok
            || self.scope.is_empty()
            || self.scope.len() > 128
            || !self
                .scope
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.'))
            || self
                .expected_revision
                .as_deref()
                .is_some_and(|s| !digest_is_valid(s))
            || self
                .position
                .as_ref()
                .is_some_and(|p| !path_is_safe(&p.file) || p.version > 9_007_199_254_740_991)
            || self.target.as_ref().is_some_and(|id| !id.is_valid())
        {
            return Err(Failure::Invalid);
        }
        Ok(())
    }
}

impl Cursor {
    pub(super) fn check(&self, snapshot: &Snapshot) -> Result<(), Failure> {
        let file = snapshot.source(&self.file)?;
        if file.version != Some(self.version) {
            return Err(Failure::Stale);
        }
        let point = Position::new(self.line, self.character);
        if valid_points(&file.text()?, BTreeSet::from([point])) {
            Ok(())
        } else {
            Err(Failure::Invalid)
        }
    }
}

// Walk the requested boundaries once per file. Never normalize the leading BOM,
// split a surrogate pair or count a CRLF as part of the previous line.
fn valid_points(text: &str, points: BTreeSet<Position>) -> bool {
    let mut lines = text.split('\n').enumerate();
    let mut current = None;
    let mut chars = "".chars();
    let mut column = 0;
    for point in points {
        if current != Some(point.line) {
            let Some((_, line)) = lines.find(|(n, _)| *n == point.line as usize) else {
                return false;
            };
            current = Some(point.line);
            chars = line.strip_suffix('\r').unwrap_or(line).chars();
            column = 0;
        }
        while column < point.character {
            let Some(ch) = chars.next() else {
                return false;
            };
            column += ch.len_utf16() as u32;
        }
        if column != point.character {
            return false;
        }
    }
    true
}

impl super::Response {
    pub(super) fn validate_destinations(&self, snapshot: &Snapshot) -> Result<(), Failure> {
        let mut points = BTreeMap::<&str, BTreeSet<Position>>::new();
        for target in self
            .target
            .iter()
            .chain(self.locations.iter().map(|item| &item.target))
            .chain(
                self.completions
                    .iter()
                    .filter_map(|item| item.target.as_ref()),
            )
        {
            target.admitted(snapshot)?;
        }
        let mut add = |file, range: Range| {
            if range.end < range.start {
                return Err(Failure::Unavailable);
            }
            points
                .entry(file)
                .or_default()
                .extend([range.start, range.end]);
            Ok(())
        };
        for location in &self.locations {
            add(location.file.as_str(), location.range)?;
        }
        for diagnostic in &self.diagnostics {
            add(diagnostic.file.as_str(), diagnostic.range)?;
        }
        for completion in &self.completions {
            let cursor = self.position.as_ref().ok_or(Failure::Unavailable)?;
            add(cursor.file.as_str(), completion.range)?;
        }
        for (path, boundaries) in points {
            let file = snapshot.source(path)?;
            if !valid_points(&file.text()?, boundaries) {
                return Err(Failure::Unavailable);
            }
        }
        Ok(())
    }
}

impl Snapshot {
    pub(super) fn source(&self, path: &str) -> Result<&File, Failure> {
        self.files
            .iter()
            .find(|file| file.path == path && file.role == Role::Source)
            .ok_or(Failure::Unavailable)
    }

    /// The revision describes source evidence, independent of document versions, access scope,
    /// arrival order and whether the host is editing or reviewing those exact bytes.
    pub(super) fn revision(&mut self) -> Result<String, Failure> {
        if !path_is_safe(&self.selection) {
            return Err(Failure::Invalid);
        }
        if self.files.len() > MAX_FILES {
            return Err(Failure::Limit);
        }
        self.files.sort_unstable_by(|a, b| a.path.cmp(&b.path));
        let mut digest = Sha256::new();
        digest.update(b"registry-authoring/v1\0");
        digest.update(self.selection.as_bytes());
        digest.update([0]);
        let mut total = 0;
        let mut previous = None;
        for file in &self.files {
            if !path_is_safe(&file.path) || previous == Some(&file.path) {
                return Err(Failure::Invalid);
            }
            previous = Some(&file.path);
            // NUL cannot occur in a path. Each source has one fixed-length SHA-256 digest.
            digest.update(file.path.as_bytes());
            digest.update([0]);
            match file.role {
                Role::Source => {
                    if file.version.is_none()
                        || file.version.is_some_and(|v| v > 9_007_199_254_740_991)
                    {
                        return Err(Failure::Invalid);
                    }
                    let encoded = file.content_base64.as_ref().ok_or(Failure::Invalid)?;
                    if encoded.len() > MAX_FILE_BYTES.div_ceil(3) * 4 {
                        return Err(Failure::Limit);
                    }
                    let text = file.text()?;
                    total += text.len();
                    if text.len() > MAX_FILE_BYTES || total > MAX_BYTES {
                        return Err(Failure::Limit);
                    }
                    let hash = Sha256::digest(text.as_bytes());
                    if file.sha256.as_deref() != Some(&super::hex_digest(&hash)) {
                        return Err(Failure::Invalid);
                    }
                    digest.update([1]);
                    digest.update(hash);
                }
                Role::Asset | Role::Absent => {
                    if file.content_base64.is_some()
                        || file.version.is_some()
                        || file.sha256.is_some()
                    {
                        return Err(Failure::Invalid);
                    }
                    digest.update([if file.role == Role::Asset { 2 } else { 3 }]);
                }
            }
        }
        Ok(super::hex_digest(&digest.finalize()))
    }
}
