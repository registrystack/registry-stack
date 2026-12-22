// SPDX-License-Identifier: Apache-2.0
//! `project lock`, as in the other authoring tools.
use super::text;
use crate::Result;
use clap::Subcommand;
use serde_json::Value;
use std::path::PathBuf;

#[derive(Subcommand)]
pub(super) enum ProjectCommand {
    /// Renew the digests in each pack.yaml and in dependencies.yaml after you review a change.
    ///
    /// Names every changed file with its old and new digest. It does not check the content.
    Lock {
        /// Project directory containing dependencies.yaml and packs.
        #[arg(value_name = "PROJECT")]
        project: PathBuf,
        /// Refuse when a recorded digest differs instead of renewing it.
        #[arg(long)]
        check: bool,
    },
}

impl ProjectCommand {
    pub(super) fn run(&self) -> Result<Value> {
        let Self::Lock { project, check } = self;
        crate::authoring::lock(project, *check)
    }
}

pub(super) fn render(value: &Value) -> String {
    let mut out = String::new();
    for pin in value["pins"].as_array().into_iter().flatten() {
        if let Some(previous) = pin["previousDigest"].as_str() {
            out.push_str(&format!(
                "changed: {}\n  was {previous}\n  now {}, recorded in {}\n",
                text(&pin["file"]),
                text(&pin["digest"]),
                text(&pin["recordedIn"])
            ));
        }
    }
    if out.is_empty() {
        out.push_str("Every recorded digest matches its file. No files changed.\n");
    }
    out.push_str(&format!(
        "next: coordinatorctl author {}\n",
        text(&value["project"])
    ));
    out
}
