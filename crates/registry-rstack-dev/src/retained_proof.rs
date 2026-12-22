// SPDX-License-Identifier: Apache-2.0
//! What a project's tests and journeys last passed against. The records sit
//! beside the kept development data, so a restart can tell an unchanged
//! project from one its earlier passes say nothing about. A missing or
//! unreadable record proves nothing and never blocks a start.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use super::{plan::Product, read_private, reload, write_private, RunInput};

const JOURNEY_PASSES: &str = "journey-configurations.json";

/// The digests of dev.yaml and service.yaml. The other authored digests cover
/// whole directories, unrelated files included.
fn declarations(input: &RunInput) -> Value {
    json!(input
        .authored_digests
        .as_ref()
        .map(|digests| (&digests.dev, &digests.service)))
}

/// Everything `bregctl test` reads from the authored project: the compiled
/// registry, its journeys, and the people and roles that sign each step.
pub(super) fn breg_test_inputs(input: &RunInput, project: &Path, revision: &str) -> Result<String> {
    let journeys = fs::read(project.join("tests/journeys.yaml"))
        .context("cannot read the BReg project's tests/journeys.yaml")?;
    Ok(sha256_uri(&serde_json::to_vec(&json!([
        env!("CARGO_PKG_VERSION"),
        revision,
        sha256_uri(&journeys),
        declarations(input),
    ]))?))
}

/// Run the BReg tests, unless `reuse` allows an earlier pass on the same
/// inputs to stand. The pass is recorded only after `test` succeeds.
pub(super) fn breg_tests(
    state: Option<&Path>,
    name: &str,
    inputs: Option<&str>,
    reuse: bool,
    test: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let record = state
        .zip(inputs)
        .map(|(state, inputs)| (state.join(format!("{name}-tests-passed")), inputs));
    if let Some((path, inputs)) = &record {
        if reuse && recorded(path).as_deref() == Some(inputs.as_bytes()) {
            return Ok(());
        }
    }
    test()?;
    if let Some((path, inputs)) = &record {
        write_private(path, inputs.as_bytes())?;
    }
    Ok(())
}

fn recorded(path: &Path) -> Option<Vec<u8>> {
    read_private(path).ok().flatten()
}

/// Digest the files a journey depends on besides dev.yaml, service.yaml and
/// the BReg registers, which the run digests or compiles itself.
pub(super) fn authored_sources(
    input: &RunInput,
    run: &Path,
    artifact: Option<&Path>,
) -> Result<String> {
    let project = &input.project;
    let mut skip: BTreeSet<PathBuf> = input
        .plan
        .products
        .iter()
        .map(|entry| project.join(&entry.project))
        .chain([project.join(&input.plan.journey_file)])
        .chain(run.parent().map(Path::to_owned))
        .collect();
    let mut digest = Sha256::new();
    if let Some(preview) = &input.preview {
        let ui = &preview.plan.ui;
        skip.extend([ui.project.clone(), ui.output.clone()]);
        let mut sources = BTreeSet::from([project.join("functions")]);
        if let Some(artifact) = artifact {
            // The default page build records its own sources here too. A page
            // edit changes nothing a journey calls.
            let page = [ui.project.join("src"), ui.project.join("public")];
            sources.extend(
                reload::build_inputs(artifact)?
                    .into_iter()
                    .map(|path| project.join(path))
                    .filter(|path| !page.iter().any(|page| path.starts_with(page))),
            );
        }
        sources.extend(
            preview
                .plan
                .authored_session
                .iter()
                .map(|session| session.file.clone()),
        );
        sources.extend(
            preview
                .plan
                .connections
                .values()
                .filter_map(|connection| connection.migrations.as_ref())
                .map(|migrations| migrations.directory.clone()),
        );
        for source in sources {
            hash_path(&source, &skip, &mut digest);
        }
    }
    for entry in &input.plan.products {
        if entry.product != Product::Breg {
            digest.update(entry.key().as_bytes());
            hash_directory(&project.join(&entry.project), &skip, &mut digest);
        }
    }
    Ok(sha256_uri(&digest.finalize()))
}

fn hash_path(path: &Path, skip: &BTreeSet<PathBuf>, digest: &mut Sha256) {
    let name = path.file_name().unwrap_or_default().as_encoded_bytes();
    digest.update((name.len() as u64).to_be_bytes());
    digest.update(name);
    let kind = fs::symlink_metadata(path).map(|metadata| metadata.file_type());
    match kind {
        Ok(kind) if kind.is_dir() => hash_directory(path, skip, digest),
        // A link is followed only to a file, so a cycle cannot trap the walk.
        Ok(kind) if kind.is_file() || (kind.is_symlink() && path.is_file()) => {
            digest.update(b"F");
            digest.update(file_digest(path).unwrap_or_default());
        }
        _ => digest.update(b"O"),
    }
}

/// An unreadable entry counts as itself rather than stopping the start: the
/// product that needs the file reports it.
fn hash_directory(directory: &Path, skip: &BTreeSet<PathBuf>, digest: &mut Sha256) {
    digest.update(b"D");
    let mut entries: Vec<PathBuf> = fs::read_dir(directory)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            !name.starts_with('.')
                && name != "node_modules"
                && !name.to_ascii_lowercase().starts_with("readme")
        })
        .map(|entry| entry.path())
        .filter(|path| !skip.contains(path))
        .collect();
    entries.sort();
    for entry in entries {
        hash_path(&entry, skip, digest);
    }
    digest.update(b"E");
}

fn file_digest(path: &Path) -> std::io::Result<[u8; 32]> {
    let mut file = fs::File::open(path)?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 16 * 1024];
    loop {
        let read = file.read(&mut buffer)?;
        if read == 0 {
            return Ok(digest.finalize().into());
        }
        digest.update(&buffer[..read]);
    }
}

fn configuration(
    version: &str,
    input: &RunInput,
    breg_revisions: &BTreeMap<String, String>,
    sources: &str,
) -> Result<String> {
    Ok(sha256_uri(&serde_json::to_vec(&json!([
        version,
        declarations(input),
        breg_revisions,
        sources,
    ]))?))
}

/// The configuration each kept journey last passed against.
pub(super) struct JourneyPasses {
    path: PathBuf,
    configuration: String,
    passes: BTreeMap<String, String>,
}

impl JourneyPasses {
    pub(super) fn load(
        state: &Path,
        input: &RunInput,
        breg_revisions: &BTreeMap<String, String>,
        sources: &str,
    ) -> Result<Self> {
        let path = state.join(JOURNEY_PASSES);
        Ok(Self {
            configuration: configuration(
                env!("CARGO_PKG_VERSION"),
                input,
                breg_revisions,
                sources,
            )?,
            passes: recorded(&path)
                .and_then(|bytes| serde_json::from_slice(&bytes).ok())
                .unwrap_or_default(),
            path,
        })
    }

    /// The journey digest is part of the record, so a pass that another
    /// version recorded for a different journey text cannot match.
    fn pass(&self, journey: &str) -> String {
        sha256_uri(format!("{journey}\n{}", self.configuration).as_bytes())
    }

    pub(super) fn covers(&self, id: &str, journey: &str) -> bool {
        self.passes.get(id) == Some(&self.pass(journey))
    }

    pub(super) fn record(&mut self, id: &str, journey: &str) -> Result<()> {
        self.passes.insert(id.to_owned(), self.pass(journey));
        write_private(&self.path, &serde_json::to_vec(&self.passes)?)
    }
}

/// Report a journey that kept data already holds. It is not run again,
/// because its records and idempotency keys already exist.
pub(super) fn skipped_journey(id: &str, run_id: &str, covered: bool) -> Value {
    let mut report = json!({"id": id, "result": "skipped", "steps": []});
    if !covered {
        report["skipReason"] = json!("configuration-changed");
        report["action"] = json!(format!("To test again, run rstack dev stop {run_id} --clean, then in the project directory run rstack dev start . with the options you used for this run. --clean permanently deletes this project's development data."));
    }
    report
}

/// The line that qualifies `ready` when a skipped journey proves nothing about
/// the current configuration.
pub(super) fn untested_journeys(report: &Value) -> Option<String> {
    let journeys = report["scenarios"].as_array()?;
    let untested: Vec<_> = journeys
        .iter()
        .filter(|journey| is_untested(journey))
        .collect();
    let action = untested.first()?["action"].as_str()?;
    Some(format!(
        "Not tested with the current configuration: {} of {} journeys. Each passed earlier with a different or unrecorded configuration, and was skipped because it already ran on the kept development data. {action}",
        untested.len(),
        journeys.len()
    ))
}

pub(super) fn is_untested(journey: &Value) -> bool {
    journey["skipReason"] == "configuration-changed"
}

#[cfg(test)]
#[path = "retained_proof/tests.rs"]
mod tests;
