// SPDX-License-Identifier: Apache-2.0
//! Renew the digests that pin the local releases. The files are identified,
//! not judged: a renewed digest says nothing about their content.
use super::{
    super::{CoordinatorError, Path, Release, Result},
    check_pack, dependencies, in_release, refusal, CoordinatorPack, ReleasePin, PACK_KIND,
    PACK_VERSION,
};
use crate::authoring::output::{self, Existing, Output};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{escape_pointer_segment, Diagnostic, Document, Severity};
use serde_json::{json, Value};

const DEPENDENCIES: &str = "dependencies.yaml";

/// What the lock found and what it would write.
#[derive(Default)]
struct Findings {
    pins: Vec<Value>,
    stale: Vec<Diagnostic>,
    outputs: Vec<Output>,
}

impl Findings {
    /// Compare the digests recorded in one document with their files. Each is
    /// renewed in place, so that comments, quotes and layout stay as written.
    /// Returns the bytes of the document with every digest renewed.
    fn renew(
        &mut self,
        recorded_in: &str,
        document: &Document,
        original: Vec<u8>,
        pins: Vec<(String, String, &str, String)>,
    ) -> Result<Vec<u8>> {
        let text = std::str::from_utf8(&original).map_err(|_| super::super::unreadable())?;
        let mut lines = text
            .split_inclusive('\n')
            .map(str::to_owned)
            .collect::<Vec<_>>();
        let mut changed = false;
        for (path, file, recorded, digest) in pins {
            let mut row = json!({"file":file,"recordedIn":recorded_in,"path":path,
                "status":"unchanged","digest":digest});
            if recorded != digest {
                changed = true;
                row["status"] = json!("updated");
                row["previousDigest"] = json!(recorded);
                let renewed = document.span_of(&path).and_then(|span| {
                    let line = lines.get_mut(span.start.line.checked_sub(1)?)?;
                    // The reader does not count a leading byte-order mark.
                    let mark = usize::from(span.start.line == 1 && line.starts_with('\u{feff}'));
                    let column = span.start.column.checked_sub(1)? + mark;
                    let start = line.char_indices().nth(column)?.0;
                    let at = start + line[start..].find(recorded)?;
                    line.replace_range(at..at + recorded.len(), &digest);
                    Some(())
                });
                if renewed.is_none() {
                    return Err(refusal(
                        document,
                        &path,
                        "coordinator.project.lock-layout",
                        "This digest cannot be renewed where it stands.",
                        "Write the whole digest on one line, without escapes.",
                    ));
                }
                self.stale.push(document.diagnostic_at_value(
                    Severity::Error,
                    "coordinator.project.lock-stale",
                    &path,
                    &format!("{file} does not match the digest recorded here. The digest to record is {digest}."),
                    "Review the change, then run coordinatorctl project lock to record it. Or restore the reviewed file.",
                ));
            }
            self.pins.push(row);
        }
        if !changed {
            return Ok(original);
        }
        let bytes = lines.concat().into_bytes();
        self.outputs.push(Output {
            path: recorded_in.into(),
            bytes: bytes.clone(),
            existing: Existing::Original(original),
        });
        Ok(bytes)
    }

    /// Renew the member digests of one release and return its own digest.
    fn release(&mut self, packs: &Release, alias: &str, pin: &ReleasePin) -> Result<String> {
        let directory = packs.child(alias)?;
        let original = directory.read_bytes("pack.yaml")?;
        let decoded = directory.document::<CoordinatorPack>(
            "pack.yaml",
            &original,
            PACK_KIND,
            PACK_VERSION,
        )?;
        let members = &decoded.value.members;
        check_pack(&decoded.document, &decoded.value, pin)?;
        directory.inventory(members.keys().map(|name| name.as_str()))?;
        let mut pins = Vec::new();
        for (name, recorded) in members {
            pins.push((
                format!("/members/{}", escape_pointer_segment(name)),
                format!("packs/{alias}/{}", name.as_str()),
                recorded.as_str(),
                sha256_uri(&directory.read_bytes(name)?),
            ));
        }
        let manifest = format!("packs/{alias}/pack.yaml");
        let bytes = self.renew(&manifest, &decoded.document, original, pins)?;
        Ok(sha256_uri(&bytes))
    }
}

pub(crate) fn lock(root: &Path, check: bool) -> Result<Value> {
    let project = Release::project(root)?;
    let (original, decoded) = dependencies(&project, root)?.ok_or_else(|| {
        CoordinatorError::new(
            "coordinator.project.lock-dependencies",
            "This directory has no local releases to lock.",
        )
        .at(root.join(DEPENDENCIES), "")
        .suggest("Name the project directory that contains dependencies.yaml.")
    })?;
    let mut findings = Findings::default();
    let mut pins = Vec::new();
    let releases = &decoded.value.releases;
    if !releases.is_empty() {
        let packs = project
            .child("packs")
            .map_err(|e| e.at(root.join("packs"), ""))?;
        for (alias, pin) in releases {
            let digest = findings
                .release(&packs, alias, pin)
                .map_err(|error| in_release(error, &packs, alias))?;
            pins.push((
                format!("/releases/{alias}/digest"),
                format!("packs/{alias}/pack.yaml"),
                pin.digest.as_str(),
                digest,
            ));
        }
    }
    findings.renew(DEPENDENCIES, &decoded.document, original, pins)?;
    if check && !findings.stale.is_empty() {
        return Err(CoordinatorError::from_diagnostics(&findings.stale));
    }
    let written = output::write(root, &findings.outputs, &[])?;
    Ok(
        json!({"status":"locked","changed":!written.is_empty(),"pins":findings.pins,
        "written":written,"project":root}),
    )
}
