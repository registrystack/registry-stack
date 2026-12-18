//! `evidencectl package --target` deploys credential status: a requirement
//! that declares `credentialStatus` packages from a target that carries the
//! runtime block, which is projected into the generated runtime file.

#![cfg(unix)]

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use registry_platform_yaml::Reader;
use serde_json::{json, Value};
use tempfile::TempDir;

#[path = "support/executable.rs"]
mod executable;

/// The target block, with every optional member the runtime defaults left out
/// except the publication timing, so the test shows omissions stay omitted.
const TARGET_BLOCK: &str = "credentialStatus:
  database:
    runtimeUrlRef: secret:file/status-database-url
    migrationUrlRef: secret:file/status-database-url
    transport: loopback-plaintext
  pseudonymKeys:
    current:
      version: 1
      keyRef: secret:file/status-pseudonym-key
  holderDigestKeys:
    current:
      version: 2
      keyRef: secret:file/status-holder-digest-key
    retained:
    - version: 1
      keyRef: secret:file/status-holder-digest-key-1
  publicationIntervalSeconds: 60
  listLifetimeSeconds: 600
";

struct Project {
    _workspace: TempDir,
    root: PathBuf,
    project: PathBuf,
}

impl Project {
    /// The standalone example, its adult-status requirement issued only as a
    /// holder-bound SD-JWT VC that declares `credentialStatus: {}`, from an
    /// HTTPS provider, with `target_block` appended to its local target.
    fn new(target_block: &str) -> Self {
        let workspace = TempDir::new().expect("temporary directory");
        let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
        let project = root.join("project");
        let init = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .arg("init")
            .arg(&project)
            .output()
            .expect("run evidencectl init");
        assert!(init.status.success(), "{}", stderr(&init));
        replace(
            &project.join("evidence.yaml"),
            "    subjectBinding: audience-scoped\n    representations:\n    - signed-jws\n    observationTimezone: Asia/Bangkok\n",
            "    subjectBinding: holder-bound\n    representations:\n    - sd-jwt-vc\n    credentialStatus: {}\n    observationTimezone: Asia/Bangkok\n",
        );
        replace(
            &project.join("dev-authority.yaml"),
            "    - definition: adult-status\n      purpose: age-check\n      audienceFrom: authenticated-requester\n      representations:\n      - signed-jws\n      subjectBinding: audience-scoped\n",
            "    - definition: adult-status\n      purpose: age-check\n      audienceFrom: authenticated-requester\n      representations:\n      - sd-jwt-vc\n      subjectBinding: holder-bound\n",
        );
        let target = project.join("local-target.yaml");
        replace(
            &target,
            "  providerId: urn:example:provider:standalone-evidence\n",
            "  providerId: https://evidence.example.org\n",
        );
        let mut authored = fs::read_to_string(&target).expect("read local target");
        authored.push_str(target_block);
        fs::write(&target, authored).expect("write local target");
        let secrets = project.join(".generated/secrets");
        for name in [
            "status-database-url",
            "status-pseudonym-key",
            "status-holder-digest-key",
            "status-holder-digest-key-1",
        ] {
            let path = secrets.join(name);
            fs::write(
                &path,
                format!("{name}-synthetic-0123456789abcdef0123456789"),
            )
            .unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        }
        Self {
            _workspace: workspace,
            root,
            project,
        }
    }

    fn candidate(&self) -> PathBuf {
        self.root.join("candidate")
    }

    fn package(&self, evidence: &Path) -> Output {
        Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .args(["--format", "json", "package", "--posture", "development"])
            .arg(&self.project)
            .arg("--target")
            .arg(self.project.join("local-target.yaml"))
            .arg("--output")
            .arg(self.candidate())
            .env_remove("REGISTRY_STACK_POSTURE")
            .env("EVIDENCE_BIN", evidence)
            .output()
            .expect("run evidencectl package")
    }

    fn runtime(&self) -> Value {
        let path = self.candidate().join("runtime.yaml");
        let bytes = fs::read(&path).expect("read runtime file");
        Reader::new(path.to_string_lossy().into_owned())
            .scan(&bytes)
            .expect("scan runtime file")
            .expect("runtime YAML document")
            .to_json_value()
    }
}

fn replace(path: &Path, old: &str, new: &str) {
    let text = fs::read_to_string(path).expect("read project file");
    assert_eq!(text.matches(old).count(), 1, "{}: {old:?}", path.display());
    fs::write(path, text.replacen(old, new, 1)).expect("write project file");
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn printed(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        stderr(output)
    )
}

fn expected_block() -> Value {
    json!({
        "database": {
            "runtimeUrlRef": "secret:file/status-database-url",
            "migrationUrlRef": "secret:file/status-database-url",
            "transport": "loopback-plaintext"
        },
        "pseudonymKeys": {
            "current": {"version": 1, "keyRef": "secret:file/status-pseudonym-key"}
        },
        "holderDigestKeys": {
            "current": {"version": 2, "keyRef": "secret:file/status-holder-digest-key"},
            "retained": [{"version": 1, "keyRef": "secret:file/status-holder-digest-key-1"}]
        },
        "publicationIntervalSeconds": 60,
        "listLifetimeSeconds": 600
    })
}

/// A stub `evidence` that answers the version handshake and accepts every
/// generated bundle, so the runtime file evidencectl writes is what is checked.
fn write_stub_evidence(dir: &Path) -> PathBuf {
    let path = dir.join("evidence");
    let script = format!(
        r#"#!/bin/sh
set -eu
if [ "${{1:-}}" = "--version" ]; then
  printf 'evidence %s\n' "{version}"
  exit 0
fi
if [ "$1" = "render-discovery-description" ]; then
  printf '{{}}\n'
  exit 0
fi
for arg in "$@"; do
  if [ "$arg" = "bundle-check" ]; then
    printf '{{"packageDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","requirements":[{{"id":"urn:example:stub:adult-status","configurationRevision":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}]}}\n'
    exit 0
  fi
done
exit 0
"#,
        version = registry_platform_buildinfo::DISPLAY_VERSION
    );
    fs::write(&path, script).expect("write stub evidence");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod stub");
    executable::wait_until_executable(&path);
    path
}

#[test]
fn package_projects_the_target_credential_status_block_into_the_runtime_file() {
    let project = Project::new(TARGET_BLOCK);
    let stub = write_stub_evidence(&project.root);
    let output = project.package(&stub);
    assert!(output.status.success(), "{}", printed(&output));
    assert_eq!(project.runtime()["credentialStatus"], expected_block());
}

#[test]
fn an_unknown_member_of_the_target_credential_status_block_is_refused_at_the_target() {
    let block = TARGET_BLOCK.replace(
        "  listLifetimeSeconds: 600\n",
        "  listLifetimeSeconds: 600\n  listCapacity: 4096\n",
    );
    let project = Project::new(&block);
    let stub = write_stub_evidence(&project.root);
    let output = project.package(&stub);
    let printed = printed(&output);
    assert!(!output.status.success(), "{printed}");
    assert!(printed.contains("local-target.yaml"), "{printed}");
    assert!(printed.contains("listCapacity"), "{printed}");
    assert!(!project.candidate().exists(), "{printed}");
}

/// The binding of a declaring requirement to the runtime block is checked by
/// the runtime alone: without the target block the package is refused as
/// unbound, and with it the package passes. This exact gate needs the real
/// binary in `EVIDENCE_BIN`.
#[test]
#[ignore = "exact gate: needs the real Evidence binary in EVIDENCE_BIN"]
fn a_status_declaring_project_needs_the_target_block_and_then_passes_evidence_check() {
    let evidence = PathBuf::from(
        std::env::var_os("EVIDENCE_BIN")
            .expect("set EVIDENCE_BIN to the Evidence binary built from this source"),
    );
    let unbound = Project::new("");
    let output = unbound.package(&evidence);
    let report = printed(&output);
    assert!(!output.status.success(), "{report}");
    assert!(report.contains("credential-status-unbound"), "{report}");

    let project = Project::new(TARGET_BLOCK);
    let output = project.package(&evidence);
    let report = printed(&output);
    assert!(output.status.success(), "{report}");
    assert!(!report.contains("credential-status-unbound"), "{report}");
    assert_eq!(project.runtime()["credentialStatus"], expected_block());

    // The runtime file reads the package from the target's package root.
    let package_root = project.project.join(".generated/package");
    let copied = Command::new("cp")
        .arg("-R")
        .arg(project.candidate().join("bundle"))
        .arg(&package_root)
        .output()
        .expect("copy the packaged bundle");
    assert!(copied.status.success(), "{}", stderr(&copied));
    let runtime = project.candidate().join("runtime.yaml");
    let activated = Command::new(&evidence)
        .args([
            "authority",
            "activate",
            "--posture",
            "development",
            "--runtime-config",
        ])
        .arg(&runtime)
        .arg("--document")
        .arg(project.candidate().join("compiled-authority.yaml"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("run evidence authority activate");
    assert!(activated.status.success(), "{}", printed(&activated));
    let checked = Command::new(&evidence)
        .args(["check", "--posture", "development", "--runtime-config"])
        .arg(&runtime)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env_remove("REGISTRY_EVIDENCE_RUNTIME")
        .output()
        .expect("run evidence check");
    assert!(checked.status.success(), "{}", printed(&checked));
}
