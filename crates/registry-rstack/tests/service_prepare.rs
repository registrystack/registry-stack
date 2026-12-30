#![allow(
    clippy::disallowed_methods,
    reason = "tests read back a file that the command wrote; they read no operator configuration"
)]
// SPDX-License-Identifier: Apache-2.0
//! `rstack service prepare` from the first question to the second version.

use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;

#[path = "fixtures/owner_tools.rs"]
mod owner_tools;
use owner_tools::OwnerTools;

const SERVICE: &str = r#"apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
products:
  breg:
    projects:
      wells: {path: wells}
  flow:
    projects:
      requests: {path: requests}
roles:
  clerk: {actorKind: human, accessProfiles: {breg: [operator]}}
  form-intake: {actorKind: service, accessProfiles: {flow: [intake]}}
  well-reporter: {actorKind: service, accessProfiles: {breg: [well-reporter]}}
"#;

const FLOW: &str = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha1
kind: FlowProject
project: {id: requests, version: "1"}
connections: {wells: breg.wells}
processes:
  report:
    file: processes/report.bpmn
    callers: {machine: {roles: [form-intake]}}
    asService: {role: well-reporter, products: [wells]}
"#;

/// Builds a package as `flow` does: a copy of the project and its digest.
const BUILD: &str = r#"#!/usr/bin/env bash
set -euo pipefail
if [[ $3 != build ]]; then exec "${0%/*}/flow-check" "$@"; fi
printf 'flow %s\n' "$*" >>"${0%/*}/calls"
cp -R "$6" "$5"
printf '{"ok":true,"digest":"sha256:%064d"}\n' 4
"#;

const HOST: &str = r#"#!/usr/bin/env bash
set -euo pipefail
printf 'flow-host %s\n' "$*" >>"${0%/*}/calls"
[[ $1 == --installation && -f $2 ]]
printf '{"ok":true,"diagnostics":[]}\n'
"#;

fn revision(digit: char) -> String {
    format!("sha256:{}", String::from(digit).repeat(64))
}

struct Fixture {
    _directory: tempfile::TempDir,
    root: PathBuf,
    tools: OwnerTools,
}

impl Fixture {
    fn new() -> Self {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        fs::create_dir_all(root.join("service/wells")).unwrap();
        fs::create_dir_all(root.join("service/requests/contracts/providers")).unwrap();
        let tools = OwnerTools::write(&root.join("tools"));
        fs::rename(
            root.join("tools/RSTACK_FLOW_BIN"),
            root.join("tools/flow-check"),
        )
        .unwrap();
        executable::write_executable(root.join("tools/RSTACK_FLOW_BIN"), BUILD, 0o700);
        executable::write_executable(root.join("tools/flow-host"), HOST, 0o700);
        let fixture = Self {
            _directory: directory,
            root,
            tools,
        };
        fixture.write("service/service.yaml", SERVICE);
        fixture.write("service/wells/registry.yaml", "");
        fixture.write("service/requests/flow.yaml", FLOW);
        fixture.write_register('1');
        fixture.write("authority.pem", "-----BEGIN CERTIFICATE-----\nAA==\n");
        fixture.write(
            "keys.json",
            r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"one","x":"AA"}]}"#,
        );
        fixture
    }

    fn write(&self, file: &str, text: &str) {
        fs::write(self.root.join(file), text).unwrap();
    }

    /// The register as its tool explains it, and the contract that Flow holds.
    fn write_register(&self, digit: char) {
        let action = revision('2');
        let report = json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport", "version": "1.0.0", "command": "explain",
            "status": "complete", "ok": true, "revision": revision(digit),
            "explanation": {
                "registryId": "wells", "revision": revision(digit), "requiresPostgis": false,
                "accessProfiles": [{"id": "operator"}, {"id": "well-reporter"}],
                "claimContract": {
                    "principalClaims": ["registry_principal"], "purposeRequired": true,
                },
                "recordTypes": [{
                    "id": "well", "route": "wells", "primaryDataset": "all-wells",
                    "fields": [{"id": "well-code", "encrypted": false}],
                }],
                "actions": [{
                    "id": "add-report", "revision": action, "execution": {"mode": "immediate"},
                    "inputs": [{"id": "well-code", "apiName": "wellCode"}],
                    "plan": {"effects": [{
                        "id": "well", "operation": "create",
                        "target": {"recordType": "well", "binding": {"kind": "create"}},
                    }]},
                }],
            },
        });
        self.write("service/wells/owner-explain.json", &report.to_string());
        let contract = json!({"operations": {"add": [{
            "activity": "run-registry-action",
            "recipient": "wells",
            "settings": {"action": "add-report"},
            "inputs": {"code": {"type": "string"}},
            "outputs": {"status": {"type": "code"}, "well": {"type": "reference"}},
            "native": {
                "project": "wells", "revision": revision(digit), "actionRevision": action,
                "inputs": {"code": "wellCode"}, "outputs": {}, "effects": ["well"],
            },
        }]}});
        self.write(
            "service/requests/contracts/providers/breg.wells.json",
            &contract.to_string(),
        );
    }

    fn answer(&self) {
        let answers = json!({
            "apiVersion": "id.registrystack.org/formats/rstack/installation-answers/v1alpha1",
            "kind": "RStackInstallationAnswers",
            "office": {"name": "water-office", "environment": "production"},
            "database": {
                "server": "database.example.test:5432",
                "authorityFile": self.root.join("authority.pem"),
            },
            "signIn": {
                "issuer": "https://sign-in.example.test",
                "algorithm": "EdDSA",
                "keysFile": self.root.join("keys.json"),
                "clients": {
                    "clerk": "water-clerks",
                    "form-intake": "water-forms",
                    "well-reporter": "water-flow",
                },
            },
            "registers": {"wells": {
                "listen": "127.0.0.1:8080", "audience": "wells",
                "url": "https://wells.example.test", "auditRetentionDays": 365,
            }},
            "flows": {"requests": {
                "listen": "127.0.0.1:8081", "audience": "requests", "releasedBy": "nobody",
                "retention": {
                    "contentDays": 90, "historyDays": 365, "auditListDays": 30, "backupDays": 30,
                },
            }},
        });
        fs::create_dir_all(self.root.join("office")).unwrap();
        self.write("office/answers.yaml", &answers.to_string());
    }

    fn run_into(&self, output: &str) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        self.tools.select(&mut command);
        command
            .env("RSTACK_FLOW_HOST_BIN", self.root.join("tools/flow-host"))
            .current_dir(&self.root)
            .args([
                "--format",
                "json",
                "service",
                "prepare",
                "service/service.yaml",
            ])
            .args(["--output", output])
            .output()
            .unwrap()
    }

    fn accepted(&self) -> Value {
        let output = self.run_into("office");
        assert!(output.status.success(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// The code and the place of each finding.
    fn refused(&self, output: &str) -> Vec<(String, String)> {
        let output = self.run_into(output);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        let text = |finding: &Value, member: &str| finding[member].as_str().unwrap().to_owned();
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|finding| (text(finding, "code"), text(finding, "path")))
            .collect()
    }

    fn yaml(&self, file: &str) -> Value {
        serde_norway::from_str(&fs::read_to_string(self.root.join(file)).unwrap()).unwrap()
    }

    /// Every file below a folder with its content.
    fn files(&self, folder: &str) -> BTreeMap<PathBuf, Vec<u8>> {
        fn read(folder: &Path, files: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for entry in fs::read_dir(folder).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    read(&path, files);
                } else {
                    files.insert(path.clone(), fs::read(&path).unwrap());
                }
            }
        }
        let mut files = BTreeMap::new();
        read(&self.root.join(folder), &mut files);
        files
    }
}

#[test]
fn the_first_run_writes_the_questions_and_no_installation() {
    let fixture = Fixture::new();
    let service = fixture.files("service");
    assert_eq!(
        fixture.refused("office"),
        [("rstack.service.prepare-unanswered".into(), String::new())]
    );
    let left: Vec<_> = fixture.files("office").into_keys().collect();
    assert_eq!(
        left,
        [
            fixture.root.join("office/.lock"),
            fixture.root.join("office/answers.yaml"),
        ]
    );
    let questions = fs::read_to_string(&left[1]).unwrap();
    assert!(
        questions.contains("  requests:\n    # IP address"),
        "{questions}"
    );

    // The same run again names each question that has no answer.
    let open = fixture.refused("office");
    assert!(open.contains(&(
        "rstack.service.prepare-refused".into(),
        "/flows/requests/retention/contentDays".into()
    )));
    assert_eq!(fs::read_to_string(&left[1]).unwrap(), questions);
    assert!(!fixture.root.join("office/versions").exists());
    assert!(!fixture.root.join("office/keys").exists());
    assert_eq!(fixture.files("service"), service);
}

#[test]
fn an_answered_service_gets_its_files_its_keys_and_its_steps() {
    let fixture = Fixture::new();
    fixture.answer();
    let service = fixture.files("service");
    let output = fixture.run_into("office");
    assert!(output.status.success(), "{output:?}");
    let outcome: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(outcome["version"], 1);
    assert_eq!(outcome["written"], true);
    let office = fixture.root.join("office");
    assert_eq!(
        outcome["neededKeys"],
        json!([office.join("keys/requests/token-wells")])
    );
    for file in [
        "service.yaml",
        "steps.md",
        "sign-in.md",
        "receipt.json",
        "wells/runtime.yaml",
        "wells/runtime-test.yaml",
        "requests/runtime.yaml",
        "requests/installation.yaml",
        "requests/package/flow.yaml",
    ] {
        let file = office.join("versions/1").join(file);
        let mode = fs::metadata(&file).unwrap().permissions().mode();
        assert_eq!(mode & 0o022, 0, "others may change {}", file.display());
    }

    // The keys are for the owner alone, and no report repeats one.
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let keys = fixture.files("office/keys");
    for name in [
        "wells/audit-key",
        "wells/runtime-url-live",
        "wells/migration-url-test",
        "requests/audit-key",
        "requests/database.sql",
        "requests/sign-in-keys",
    ] {
        assert!(keys.contains_key(&office.join("keys").join(name)), "{name}");
    }
    for (file, content) in &keys {
        let mode = fs::metadata(file).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{}", file.display());
        let content = String::from_utf8(content.clone()).unwrap();
        assert!(!said.contains(&content), "{}", file.display());
        if file.ends_with("audit-key") {
            let written = fixture.files("office/versions");
            let copied = |bytes: &Vec<u8>| String::from_utf8_lossy(bytes).contains(&content);
            assert!(!written.values().any(copied), "{}", file.display());
        }
    }

    // Each program accepted the files that it will read.
    let calls = fixture.tools.calls().join("\n");
    for call in [
        "check --runtime-config",
        "generate identity-facts --runtime-config",
        "flow-host --installation",
    ] {
        assert!(calls.contains(call), "{call}\n{calls}");
    }
    for word in ["apply", "provision", "migrate", "serve", "psql"] {
        assert!(!calls.contains(word), "{calls}");
    }
    assert_eq!(fixture.files("service"), service);
}

#[test]
fn an_unchanged_service_keeps_its_version_and_every_file() {
    let fixture = Fixture::new();
    fixture.answer();
    fixture.accepted();
    let before = fixture.files("office");
    let outcome = fixture.accepted();
    assert_eq!(outcome["written"], false);
    assert_eq!(outcome["version"], 1);
    assert_eq!(outcome["keys"], json!([]));
    assert_eq!(fixture.files("office"), before);
}

#[test]
fn the_next_version_keeps_the_keys_and_what_the_operator_changed() {
    let fixture = Fixture::new();
    fixture.answer();
    fixture.accepted();
    let runtime = "office/versions/1/wells/runtime.yaml";
    let mut changed = fixture.yaml(runtime);
    changed["audit"]["path"] = json!("/var/log/wells/audit.jsonl");
    fixture.write(runtime, &serde_norway::to_string(&changed).unwrap());
    let first = fixture.files("office/versions/1");
    let keys = fixture.files("office/keys");

    // The flow changes and the register does not.
    fixture.write("service/service.yaml", &format!("{SERVICE}# Checked.\n"));
    assert_eq!(fixture.accepted()["version"], 2);
    let second = fixture.yaml("office/versions/2/wells/runtime.yaml");
    assert_eq!(second["audit"]["path"], "/var/log/wells/audit.jsonl");
    let package = |version: u32| {
        json!(fixture
            .root
            .join(format!("office/versions/{version}/wells/build/package")))
    };
    assert_eq!(second["package"]["root"], package(1));
    assert_eq!(fixture.files("office/keys"), keys);

    // Then the register changes, and with it the contract that Flow holds.
    fixture.write_register('3');
    assert_eq!(fixture.accepted()["version"], 3);
    let third = fixture.yaml("office/versions/3/wells/runtime.yaml");
    assert_eq!(third["audit"]["path"], "/var/log/wells/audit.jsonl");
    assert_eq!(third["package"]["root"], package(3));
    let after = fixture.files("office/keys");
    assert_eq!(after.len(), keys.len() + 1, "one more contract");
    assert!(keys.iter().all(|(file, key)| after[file] == *key));
    assert_eq!(fixture.files("office/versions/1"), first);
}

#[test]
fn a_lost_key_that_a_version_uses_is_never_replaced() {
    let fixture = Fixture::new();
    fixture.answer();
    fixture.accepted();
    let key = fixture.root.join("office/keys/wells/audit-key");
    fs::rename(&key, fixture.root.join("moved")).unwrap();
    let found = fixture.refused("office");
    assert_eq!(found.len(), 1, "{found:?}");
    assert_eq!(found[0].0, "rstack.service.prepare-refused");
    assert!(!key.exists());
}

#[test]
fn a_private_key_is_not_copied_as_a_public_one() {
    let fixture = Fixture::new();
    fixture.answer();
    fixture.write(
        "keys.json",
        r#"{"keys":[{"kty":"OKP","crv":"Ed25519","x":"AA","d":"AA"}]}"#,
    );
    assert_eq!(
        fixture.refused("office"),
        [(
            "rstack.service.prepare-refused".into(),
            "/signIn/keysFile".into()
        )]
    );
    assert!(!fixture
        .root
        .join("office/keys/requests/sign-in-keys")
        .exists());
    assert!(!fixture.root.join("office/versions").exists());
}

#[test]
fn a_service_with_a_product_that_is_not_known_yet_is_refused_as_a_whole() {
    let fixture = Fixture::new();
    fs::create_dir(fixture.root.join("service/cases")).unwrap();
    fixture.write("service/cases/casework.yaml", "");
    let service = SERVICE.replace(
        "  flow:\n    projects:\n",
        "  casework:\n    projects:\n      cases: {path: cases}\n  flow:\n    projects:\n",
    );
    fixture.write("service/service.yaml", &service);
    assert_eq!(
        fixture.refused("office"),
        [(
            "rstack.service.prepare-unsupported".into(),
            "/products/casework/projects/cases/path".into()
        )]
    );
    assert!(!fixture.root.join("office").exists());
}

#[test]
fn an_installation_inside_the_service_is_refused() {
    let fixture = Fixture::new();
    let service = fixture.files("service");
    for output in ["service/office", "service/wells/../office"] {
        let found = fixture.refused(output);
        assert_eq!(found[0].0, "rstack.service.prepare-refused", "{output}");
    }
    assert_eq!(fixture.files("service"), service);
}
