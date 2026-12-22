// SPDX-License-Identifier: Apache-2.0
//! `author --output`: write the files that a guided step shows.
use super::text;
use crate::Result;
use clap::Args;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

/// The steps that show files. Each one can also write them.
pub(super) const STEPS: [&str; 5] = [
    "draft",
    "plan",
    "promote",
    "export_activity",
    "place_activity",
];

#[derive(Args)]
pub(super) struct AuthorOutput {
    /// Write the files that this step shows to DIR.
    ///
    /// DIR is created if it is missing. A file with other content is refused, and an error leaves every file as it was. Without this option the step is a preview.
    #[arg(long, value_name = "DIR", requires = "shown")]
    output: Option<PathBuf>,
    /// Replace files in DIR that have other content.
    #[arg(long, requires = "output")]
    force: bool,
}

impl AuthorOutput {
    /// Write the files in the report and add what changed to it.
    pub(super) fn save(&self, project: &Path, mut report: Value) -> Result<Value> {
        if let Some(directory) = &self.output {
            let written = crate::authoring::save(project, directory, &report, self.force)?;
            report["output"] = json!(directory);
            report["written"] = json!(written);
        }
        Ok(report)
    }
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
