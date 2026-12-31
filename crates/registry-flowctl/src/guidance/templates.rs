// SPDX-License-Identifier: Apache-2.0
//! Read the owners' template exports and present the shared comparison.
use registry_flow_core::{
    templates::{Templates, MAXIMUM_EXPORT_BYTES},
    Errors, Plan,
};
use registry_platform_yaml::Diagnostic;
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::PathBuf,
};

pub(super) fn check(plan: Option<&Plan>, paths: &[PathBuf], body: &mut Value) -> Errors {
    if paths.is_empty() {
        return Vec::new();
    }
    let mut errors = Vec::new();
    let mut templates = Templates::default();
    for path in paths {
        let file = path.to_string_lossy();
        let mut bytes = Vec::new();
        let read = File::open(path).and_then(|f| {
            f.take(MAXIMUM_EXPORT_BYTES as u64 + 1)
                .read_to_end(&mut bytes)
        });
        if read.is_err() {
            errors.push(
                Diagnostic::error(
                    "flow.io.templates",
                    "",
                    format!("The template export {file} could not be read."),
                    "Create it with generate templates in the tool of the template's owner.",
                )
                .into(),
            );
        } else if let Err(refused) = templates.add(&file, &bytes) {
            errors.extend(refused);
        }
    }
    if let Some(plan) = plan.filter(|_| errors.is_empty()) {
        let (coverage, findings) = templates.compare(plan);
        body["templateContracts"] = json!(coverage);
        errors.extend(findings);
    }
    errors
}

pub(super) fn render(out: &mut impl Write, coverage: &Value) -> io::Result<()> {
    for (key, label) in [
        ("compared", "Compared with their templates"),
        ("notCompared", "Not compared with a template"),
    ] {
        let steps = super::names(&coverage[key]);
        if !steps.is_empty() {
            writeln!(out, "{label} · {steps}")?;
        }
    }
    Ok(())
}
