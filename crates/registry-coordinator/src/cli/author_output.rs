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

/// The entry with this identifier in a list of the report.
fn entry<'a>(report: &'a Value, list: &str, id: &Value) -> Option<&'a Value> {
    let mut entries = report[list].as_array().into_iter().flatten();
    entries.find(|entry| entry["id"] == *id)
}

/// One step of a draft and the result that leads to it. Titles stand first,
/// and the identifiers of the choices file stand behind them in brackets.
pub(super) fn route(placement: &Value, report: &Value) -> String {
    let choices = &report["choices"];
    let activity = |step: &Value| {
        // An owner's question has the identifier of its step.
        let id = step.get("offer").unwrap_or(&step["id"]);
        entry(report, "activities", id).cloned().unwrap_or_default()
    };
    let titled = |step: &Value| {
        let label = step.get("label").cloned();
        let label = label.unwrap_or_else(|| activity(step)["label"].clone());
        format!("{} ({})", text(&label), text(&step["id"]))
    };
    let (from, exit) = (&placement["from"], &placement["exit"]);
    let before = match entry(choices, "placements", from) {
        Some(step) => {
            let activity = activity(step);
            let answers = activity["question"]["answers"].as_array();
            let answered = answers
                .into_iter()
                .flatten()
                .any(|answer| answer["exit"] == *exit);
            let kind = if answered { "answer" } else { "result" };
            let label = &activity["exitLabels"][exit.as_str().unwrap_or_default()];
            let result = format!(", {kind} \"{}\" ({})", text(label), text(exit));
            // A step with one result needs no name for it.
            let one = activity["exits"].as_array().is_some_and(|e| e.len() == 1);
            titled(step) + if one { "" } else { result.as_str() }
        }
        None => {
            let start = entry(report, "starts", &choices["start"]);
            let label = start.map_or(&Value::Null, |start| &start["label"]);
            format!("{} ({})", text(label), text(&choices["start"]))
        }
    };
    format!("  {before} → {}\n", titled(placement))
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
                "purpose, outcomes and fields match the Casework project"
            } else {
                "not compared with Casework"
            }
        ));
    }
    for decision in report["decisions"].as_array().into_iter().flatten() {
        out.push_str(&format!(
            "  {}: {}, decision {}, {}\n",
            text(&decision["office"]),
            text(&decision["policy"]),
            text(&decision["activity"]),
            match decision["state"].as_str() {
                Some("fits") =>
                    "purpose, version, digest, outcomes and field names match the Casework project",
                Some("digest-not-compared") =>
                    "purpose, version, outcomes and field names match the Casework project, digest not compared",
                _ => "not compared with Casework",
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
