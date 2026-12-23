// SPDX-License-Identifier: Apache-2.0
//! `author --output`: write the files that a guided step shows.
use super::text;
use crate::{CoordinatorError, Result};
use clap::Args;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The steps that show files. Each one can also write them.
pub(super) const STEPS: [&str; 6] = [
    "draft",
    "plan",
    "promote",
    "export_activity",
    "place_activity",
    "office_policies",
];

#[derive(Args)]
pub(super) struct AuthorOutput {
    /// Write the files that this step shows to DIR.
    ///
    /// DIR is created if it is missing. A file with other content is refused, and an error leaves every file as it was. Without this option the step is a preview. With --promote, DIR can also be PROJECT itself: the new version then replaces the checked files and the draft. This needs --reviewed. To finish a save that was interrupted, run it again without --reviewed.
    #[arg(long, value_name = "DIR", requires = "shown")]
    output: Option<PathBuf>,
    /// Replace files in DIR that have other content.
    #[arg(long, requires = "output")]
    force: bool,
    /// Save the version that was reviewed into PROJECT itself.
    ///
    /// VALUE is `review` in the report of --promote. The save is refused if the draft or a checked file changed since. It keeps no copy of the version before.
    #[arg(long, value_name = "VALUE", requires_all = ["output", "promote"], conflicts_with = "force")]
    reviewed: Option<String>,
}

impl AuthorOutput {
    /// Run a guided step, write its files and add what changed to its report.
    pub(super) fn save(
        &self,
        project: &Path,
        promote: bool,
        describe: impl FnOnce() -> Result<Value>,
    ) -> Result<Value> {
        use crate::authoring::{is_project, Lock};
        let Some(directory) = &self.output else {
            return describe();
        };
        let mut report = if promote && is_project(project, directory) {
            crate::authoring::promote(project, self.reviewed.as_deref(), describe)?
        } else if self.reviewed.is_some() {
            return Err(CoordinatorError::new(
                "coordinator.command.usage",
                "--reviewed saves a version into the project itself, and --output names another directory.",
            )
            .suggest("Name the project in --output, or omit --reviewed.")
            .with_exit(2));
        } else {
            // A draft must not arrive while a version replaces it.
            let above = directory.parent().filter(|path| is_project(project, path));
            let _lock = above.map(|_| Lock::project(project)).transpose()?;
            let mut report = describe()?;
            let written = crate::authoring::save(project, directory, &report, self.force)?;
            report["written"] = json!(written);
            report
        };
        report["output"] = json!(directory);
        Ok(report)
    }
}

/// What a promotion shows or has saved.
pub(super) fn version(report: &Value) -> String {
    let version = text(&report["procedure"]["version"]);
    if report["resumed"] == true {
        return format!(
            "Version {version} is saved. An earlier run had started this save.\n{}",
            changed(report)
        );
    }
    let replaces = report["replaces"]["version"].as_str().map(|before| {
        format!(" replaces version {before}. The tool keeps no copy of version {before}")
    });
    let mut out = format!(
        "Checked procedure with {} examples.\nVersion {version}{}.\n",
        report["examples"],
        replaces.as_deref().unwrap_or(" is the first version")
    );
    if report.get("written").is_none() {
        out.push_str(&format!(
            "Use --format json to review the proposed files. To save them in the project, add --output with the project and\n  --reviewed {}\n",
            text(&report["review"])
        ));
    }
    out + &changed(report)
}

/// The general policies of the offices, and what was compared.
pub(super) fn policies(report: &Value) -> String {
    let mut out = String::from("General policies of the offices\n");
    for policy in report["policies"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {}: {} ({}), {}\n",
            text(&policy["office"]),
            text(&policy["policy"]),
            text(&policy["file"]),
            if policy["compared"] == true {
                "matches the Casework project"
            } else {
                "not compared with Casework"
            }
        ));
    }
    out + &changed(report)
}

/// The last sentence of a guided step: what changed on disk.
pub(super) fn changed(report: &Value) -> String {
    match report["written"].as_array() {
        Some(written) if !written.is_empty() => {
            let mut out = format!("Written to {}:\n", text(&report["output"]));
            for file in written {
                out.push_str(&format!("  {}\n", text(file)));
            }
            out
        }
        _ => "No files changed.\n".into(),
    }
}
