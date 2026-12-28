// SPDX-License-Identifier: Apache-2.0
//! Read a separate operator snapshot and present the shared static comparison.
use registry_flow_core::{
    target::{self, Status, Target},
    Errors, Plan,
};
use registry_platform_yaml::{Diagnostic, Source};
use serde_json::{json, Value};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

fn read(path: &Path) -> Result<Target, Errors> {
    let mut bytes = Vec::new();
    // Let the reader diagnose an oversized *readable* document, without
    // loading the remainder or classifying it as an I/O failure.
    if !path.is_file()
        || File::open(path)
            .and_then(|f| {
                f.take(target::MAXIMUM_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .is_err()
    {
        return Err(vec![Diagnostic::error(
            "flow.io.target",
            "",
            "The requested operator snapshot could not be read.",
            "Choose a readable snapshot outside the project.",
        )
        .into()]);
    }
    target::read(&bytes)
}

pub(super) fn check(plan: Option<&Plan>, path: Option<&Path>, body: &mut Value) -> Errors {
    let mut errors = Vec::new();
    let snapshot = path.and_then(|path| match read(path) {
        Ok(snapshot) => Some(snapshot),
        Err(diagnostics) => {
            errors.extend(diagnostics);
            None
        }
    });
    let comparison = target::compare(plan, snapshot.as_ref(), path.is_some());
    // Source and reader diagnostics already explain a missing input.
    if plan.is_some() && snapshot.is_some() {
        match comparison.status {
            Status::Mismatch => errors.push(
                Diagnostic::error(
                    "flow.target.mismatch",
                    "",
                    "The project requirements differ from the operator snapshot.",
                    "Review the target findings with the operator before deployment.",
                )
                .into(),
            ),
            Status::Unresolved => errors.push(
                Diagnostic::error(
                    "flow.target.unresolved",
                    "",
                    "The snapshot leaves static requirements unresolved.",
                    "Check the build and request a complete snapshot for this service.",
                )
                .into(),
            ),
            Status::NotChecked | Status::Match => {}
        }
    }
    // The byte reader uses a fixed JSON source name. Keep its precise
    // locations while identifying the file actually supplied to this CLI.
    if let Some(path) = path {
        let file = path.to_string_lossy();
        for error in &mut errors {
            error.file = file.to_string();
            error.finding.artifact = Some(target::KIND.into());
            error
                .finding
                .source
                .get_or_insert(Source {
                    file: String::new(),
                    line: None,
                    column: None,
                })
                .file = file.to_string();
            for related in &mut error.finding.related {
                related.file = file.to_string();
            }
        }
    }
    body["target"] = json!(comparison);
    errors
}

pub(super) fn render(out: &mut impl Write, comparison: &Value) -> io::Result<()> {
    let text = |key: &str| comparison[key].as_str().unwrap_or_default();
    match text("status") {
        "not-checked" => return writeln!(out, "Target not checked."),
        "match" => writeln!(out, "Matches snapshot. Live access still needs checking.")?,
        "mismatch" => writeln!(out, "Target mismatch.")?,
        _ => writeln!(out, "Target unresolved.")?,
    }
    if let Some(build) = comparison["build"].as_str() {
        writeln!(
            out,
            "  Build {build} · installation {}",
            text("installationRevision")
        )?;
    }
    for finding in comparison["findings"].as_array().into_iter().flatten() {
        let label = |key: &str| finding[key].as_str().unwrap_or_default();
        write!(out, "  {} · {}", label("status"), label("requirement"))?;
        for field in ["process", "step", "field"] {
            if let Some(value) = finding[field].as_str() {
                write!(out, " · {field} {value}")?;
            }
        }
        for (field, title) in [
            ("required", "required"),
            ("limit", "offered"),
            ("requiredRevision", "required"),
            ("revision", "offered"),
        ] {
            if let Some(value) = finding[field].as_str() {
                write!(out, " · {title} {value}")?;
            } else if let Some(value) = finding[field].as_u64() {
                write!(out, " · {title} {value}")?;
            }
        }
        writeln!(out, "\n    {}", label("remedy"))?;
    }
    writeln!(
        out,
        "  Live checks still needed · {}",
        super::names(&comparison["liveChecks"])
    )
}
