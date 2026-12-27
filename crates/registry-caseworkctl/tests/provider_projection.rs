// SPDX-License-Identifier: Apache-2.0
//! Exercise the public CLI with sealed schema bytes and a controlled BReg report.
#![cfg(unix)]

#[path = "support/cli.rs"]
mod cli;

use registry_platform_config::{sha256_uri, write_sum_file, PackageLimits};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

const PROVIDER: &str = "facility-proposal-context";
const ACTION: &str = "correct-address";
const SCHEMA: &str = "schemas/correct-address.schema.json";
const DESCRIPTION: &str = "context-providers/facility-proposal-context.json";

/// Write an executable script through a child process. A concurrent test's
/// fork then never inherits a descriptor that is open for writing on it, which
/// would refuse its start with "Text file busy".
fn write_executable(path: &Path, script: &str) {
    use std::io::Write as _;
    let mut writer = Command::new("sh")
        .args(["-c", "cat > \"$1\" && chmod 700 \"$1\"", "sh"])
        .arg(path)
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writer
        .stdin
        .take()
        .unwrap()
        .write_all(script.as_bytes())
        .unwrap();
    assert!(writer.wait().unwrap().success());
}

struct Fixture {
    _temp: tempfile::TempDir,
    project: PathBuf,
    package: PathBuf,
    helper: PathBuf,
    digest: String,
}

impl Fixture {
    fn new(inline: bool) -> Self {
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().canonicalize().unwrap();
        let project = root.join("review");
        let package = root.join("native");
        let helper = root.join("bregctl");
        let init = cli::caseworkctl(&[
            "init",
            "--template",
            "canonical-review",
            project.to_str().unwrap(),
        ]);
        assert!(init.status.success());
        let bytes = fs::read(project.join(SCHEMA)).unwrap();
        let schema: Value = serde_json::from_slice(&bytes).unwrap();
        if inline {
            let path = project.join("casework.yaml");
            let mut policy = registry_platform_yaml::Reader::new(path.display().to_string())
                .scan(&fs::read(&path).unwrap())
                .unwrap()
                .unwrap()
                .to_json_value();
            policy["reviewPolicies"]["facility-address-review"]["displaySchema"] = schema.clone();
            fs::write(path, serde_norway::to_string(&policy).unwrap()).unwrap();
        }
        let export = "generated/review-context-schemas/correct-address.schema.json";
        fs::create_dir_all(package.join("generated/review-context-schemas")).unwrap();
        fs::write(package.join(export), &bytes).unwrap();
        fs::write(
            package.join("generated/review-context-schemas/index.json"),
            json!({
                ACTION: {"path":export, "id":schema["$id"], "digest":sha256_uri(&bytes),
                    "revision":schema["x-registry-definition-revision"]}
            })
            .to_string(),
        )
        .unwrap();
        fs::create_dir(package.join("source")).unwrap();
        fs::write(
            package.join("source/registry.yaml"),
            include_bytes!("../../../products/breg/examples/facility/registry.yaml"),
        )
        .unwrap();
        let verified =
            write_sum_file(&package, None, &PackageLimits::default(), "bregctl package").unwrap();
        let digest = verified.digest().to_owned();
        write_executable(
            &helper,
            &format!(
                r#"#!/usr/bin/env bash
set -euo pipefail
case "$*" in
    --version) printf '%s\n' 'bregctl {}' ;;
    "--format json check --package "*) printf '%s\n' '{{"ok":true,"packageDigest":"{1}","registryRevision":"{1}"}}' ;;
    "--format json explain access --package "*) cat "$0.json" ;;
    *) exit 2 ;;
esac
"#,
                registry_platform_buildinfo::DISPLAY_VERSION,
                digest
            ),
        );
        Self {
            _temp: temp,
            project,
            package,
            helper,
            digest,
        }
    }

    fn access(&self, complete: bool, second_human: bool, digest: &str) {
        let mut explanation: Value = serde_json::from_str(include_str!(
            "../../../products/breg/examples/formats/explain/access-explanation.json"
        ))
        .unwrap();
        let grant =
            &mut explanation["actions"]["actions"][0]["execution"]["proposal"]["permissions"];
        let reviewer = grant
            .as_array_mut()
            .unwrap()
            .iter_mut()
            .find(|p| p["profileId"] == "proposal-reviewer")
            .unwrap();
        let mut other = reviewer.clone();
        other["profileId"] = json!("other-reviewer");
        other["actorKind"] = json!(if second_human { "human" } else { "agent" });
        if !complete {
            reviewer["readableContextFields"] = json!(["facilityId", "changes"]);
        }
        grant.as_array_mut().unwrap().push(other);
        fs::write(
            self.helper.with_extension("json"),
            json!({
                "ok":true, "command":"explain", "packageDigest":digest, "explanation":explanation
            })
            .to_string(),
        )
        .unwrap();
    }

    fn run(&self, pair: bool, session: bool, exit: i32) -> Value {
        let mut cmd = cli::caseworkctl_command(&["--format", "json"]);
        if pair {
            cmd.args(["provider", "pair"])
                .arg(&self.project)
                .args([
                    "--apply",
                    "--provider-id",
                    PROVIDER,
                    "--action-id",
                    ACTION,
                    "--breg-package",
                ])
                .arg(&self.package);
        } else {
            cmd.arg("check")
                .arg(&self.project)
                .arg("--against-breg-package")
                .arg(&self.package);
            if session {
                let runtime = include_str!("../../../products/casework/examples/canonical-review/runtime.example.yaml").replace(
                    "humanSourceAuthentication:\n      audience: urn:breg:facility-registry",
                    "humanSourceReads:\n      mode: session\n      accessProfile: proposal-reviewer\n      readUrl: http://127.0.0.1:8601/source/");
                let path = self.project.join("session.yaml");
                fs::write(&path, runtime).unwrap();
                cmd.arg("--runtime-config").arg(path);
            }
        }
        let output = cmd.arg("--bregctl-bin").arg(&self.helper).output().unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}: {}",
            report["command"],
            report["diagnostics"]
        );
        assert!(output.stderr.is_empty());
        report
    }

    fn assert_refusal(&self, report: Value, inline: bool) {
        let finding = &report["diagnostics"][0];
        assert_eq!(
            finding["code"],
            "casework.provider-pair.required-context-fields-unreadable"
        );
        let message = finding["message"].as_str().unwrap();
        for expected in [
            "proposal-reviewer",
            ACTION,
            "currentAddressLine, supportingDocument",
        ] {
            assert!(message.contains(expected), "{message}");
        }
        let (file, path) = if inline {
            (
                "casework.yaml",
                "/reviewPolicies/facility-address-review/displaySchema/required",
            )
        } else {
            (SCHEMA, "/required")
        };
        assert_eq!(finding["path"], path);
        assert_eq!(finding["source"]["file"], json!(self.project.join(file)));
        for location in [&finding["source"], &finding["related"][0]] {
            assert!(
                location["line"].as_u64().is_some_and(|line| line > 0),
                "{location}"
            );
            assert!(location["column"].as_u64().is_some_and(|column| column > 0));
        }
        assert_eq!(
            finding["related"][0]["path"],
            "/accessProfiles/proposal-reviewer/permissions/proposals/0/readableContextFields"
        );
        assert_eq!(
            finding["related"][0]["file"],
            json!(self.package.join("source/registry.yaml"))
        );
        assert!(finding["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("pair again"));
    }
}

fn refuses_before_pair(inline: bool) {
    let f = Fixture::new(inline);
    let before = fs::read(f.project.join("casework.yaml")).unwrap();
    f.access(false, false, &f.digest);
    f.assert_refusal(f.run(true, false, 1), inline);
    assert_eq!(fs::read(f.project.join("casework.yaml")).unwrap(), before);
    assert!(!f.project.join("context-providers").exists());
}

#[test]
fn pair_refuses_inline_before_writing() {
    refuses_before_pair(true);
}

#[test]
fn pair_refuses_reference_before_writing() {
    refuses_before_pair(false);
}

fn refuses_check(inline: bool) {
    let f = Fixture::new(inline);
    f.access(true, false, &f.digest);
    f.run(true, false, 0);
    f.run(false, false, 0);
    let before =
        ["casework.yaml", DESCRIPTION, SCHEMA].map(|p| fs::read(f.project.join(p)).unwrap());
    f.access(false, false, &f.digest);
    f.assert_refusal(f.run(false, false, 1), inline);
    assert_eq!(
        before,
        ["casework.yaml", DESCRIPTION, SCHEMA].map(|p| fs::read(f.project.join(p)).unwrap())
    );
}

#[test]
fn check_refuses_inline() {
    refuses_check(true);
}

#[test]
fn check_refuses_reference() {
    refuses_check(false);
}

#[test]
fn only_session_selects_among_multiple_human_grants() {
    let f = Fixture::new(false);
    f.access(false, true, &f.digest);
    f.run(true, false, 0);
    f.run(false, false, 0);
    f.assert_refusal(f.run(false, true, 1), false);
}

#[test]
fn package_cannot_change_between_check_and_explain() {
    let f = Fixture::new(false);
    f.access(true, false, &sha256_uri(b"another package"));
    assert_eq!(
        f.run(true, false, 1)["diagnostics"][0]["code"],
        "casework.provider-pair.package-changed"
    );
    assert!(!f.project.join(DESCRIPTION).exists());
    f.access(true, false, &f.digest);
    f.run(true, false, 0);
    f.access(true, false, &sha256_uri(b"another package"));
    assert_eq!(
        f.run(false, false, 1)["diagnostics"][0]["code"],
        "casework.provider-pair.package-changed"
    );
}
