// SPDX-License-Identifier: Apache-2.0

//! Stand-ins for the product tools that a service check runs. Each accepts
//! every project, unless a file beside the project's manifest says otherwise:
//! `refuse-check` makes the check refuse, `refuse-templates` makes a check
//! with template exports refuse, `warn-check` adds one warning to a check that
//! accepts the project, `owner-explain.json` is the report of an
//! explain command. Every run is one line in the `calls` file.

use super::executable::write_executable;
use serde_json::json;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

const TOOLS: [(&str, &str, &str); 10] = [
    (
        "RSTACK_ADAPTERCTL_BIN",
        "adapter/ctl-report/v1alpha1",
        "AdapterCtlReport",
    ),
    (
        "RSTACK_BOOKINGCTL_BIN",
        "booking/ctl-report/v1alpha1",
        "BookingCtlReport",
    ),
    (
        "RSTACK_BREGCTL_BIN",
        "breg/ctl-report/v1alpha1",
        "BRegCtlReport",
    ),
    (
        "RSTACK_CASEWORKCTL_BIN",
        "casework/report/v1",
        "CaseworkReport",
    ),
    (
        "RSTACK_DISCOVERYCTL_BIN",
        "discovery/ctl-report/v1alpha1",
        "DiscoveryCtlReport",
    ),
    (
        "RSTACK_DOCUMENT_GENERATION_BIN",
        "document-generation/ctl-report/v1alpha1",
        "DocumentGenerationCtlReport",
    ),
    (
        "RSTACK_DOCUMENTSCTL_BIN",
        "documents/ctl-report/v1alpha1",
        "DocumentsCtlReport",
    ),
    (
        "RSTACK_EVIDENCECTL_BIN",
        "evidence/ctl-report/v1alpha1",
        "EvidenceCtlReport",
    ),
    ("RSTACK_FLOW_BIN", "flow/report/v1alpha2", "FlowReport"),
    (
        "RSTACK_NOTIFICATIONSCTL_BIN",
        "notifications/ctl-report/v1alpha1",
        "NotificationsCtlReport",
    ),
];

pub struct OwnerTools {
    directory: PathBuf,
}

impl OwnerTools {
    /// Write one stand-in for every product into `directory`.
    pub fn write(directory: &Path) -> Self {
        fs::create_dir_all(directory).unwrap();
        for (variable, format, kind) in TOOLS {
            write_executable(
                directory.join(variable),
                format!(
                    r#"#!/usr/bin/env bash
set -euo pipefail
printf '%s %s\n' "${{0##*/}}" "$*" >>"${{0%/*}}/calls"
project=${{!#}}
command=$1
if [[ $1 == --format ]]; then command=$3; fi
if [[ $command == explain ]]; then
  exec cat "$project/owner-explain.json"
fi
if [[ $command == generate ]]; then command='generate templates'; fi
identity='"apiVersion":"id.registrystack.org/formats/{format}","kind":"{kind}","version":"1.0.0","command":"'$command'"'
refusal=
if [[ -f $project/refuse-check ]]; then refusal=owner.finding; fi
if [[ -f $project/refuse-templates && $* == *--template-contracts* ]]; then refusal=flow.template.mismatch; fi
if [[ -n $refusal ]]; then
  printf '{{%s,"ok":false,"status":"domain-refusal","diagnostics":[{{"severity":"error","code":"'$refusal'","path":"/private","message":"private-owner-finding","suggestedAction":"Correct it."}}]}}\n' "$identity"
  exit 1
fi
contracts='{{}}'
if [[ -f $project/owner-contracts.json ]]; then contracts=$(<"$project/owner-contracts.json"); fi
warnings=
if [[ -f $project/warn-check ]]; then warnings='{{"severity":"warning","code":"owner.warning","path":"/private","message":"private-owner-finding","suggestedAction":"Correct it."}}'; fi
printf '{{%s,"ok":true,"status":"complete","diagnostics":['"$warnings"'],"accessProfiles":[],"plan":{{"contracts":%s}}}}\n' "$identity" "$contracts"
"#
                ),
                0o700,
            );
        }
        Self {
            directory: directory.to_owned(),
        }
    }

    /// Select every stand-in for `command`.
    pub fn select(&self, command: &mut Command) {
        for (variable, ..) in TOOLS {
            command.env(variable, self.directory.join(variable));
        }
    }

    /// The runs so far, sorted, because projects are checked side by side.
    pub fn calls(&self) -> Vec<String> {
        let calls = fs::read_to_string(self.directory.join("calls")).unwrap_or_default();
        let mut calls = calls.lines().map(str::to_owned).collect::<Vec<_>>();
        calls.sort();
        calls
    }
}

/// Let a register project explain itself as `id` with these access profiles.
#[allow(dead_code)]
pub fn write_register(project: &Path, id: &str, profiles: &[&str]) {
    let profiles = profiles
        .iter()
        .map(|profile| json!({"id": profile}))
        .collect::<Vec<_>>();
    fs::write(
        project.join("owner-explain.json"),
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport", "version": "1.0.0", "command": "explain",
            "status": "complete", "ok": true, "revision": format!("sha256:{}", "1".repeat(64)),
            "explanation": {"registryId": id, "accessProfiles": profiles, "actions": []},
        })
        .to_string(),
    )
    .unwrap();
}
