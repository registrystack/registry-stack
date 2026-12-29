// SPDX-License-Identifier: Apache-2.0
//! Runs the real program offline on real signed releases.

#![cfg(unix)]

use registry_rstack::{install::platform, GenerationStore};
use serde_json::{json, Value};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;
use executable::write_executable;

const SAVED_BUNDLE: &str = "SHA256SUMS.sigstore.json";

fn fixture(release: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/publisher")
        .join(release)
}

fn bundle_name(release: &str) -> String {
    format!("registry-stack-{release}-SHA256SUMS.sigstore.json")
}

fn manifest_name(release: &str) -> String {
    format!("registry-stack-{release}-release-manifest.json")
}

/// An installation of a real release. Its programs are empty scripts, because
/// these tests never start them.
struct Installation {
    scratch: tempfile::TempDir,
}

impl Installation {
    /// Without the bundle, as an `rstack` before the publisher check left it.
    fn unchecked(release: &str, components: &[&str]) -> Self {
        Self::new(release, components, None)
    }

    fn new(release: &str, components: &[&str], bundle: Option<&Path>) -> Self {
        let installation = Self {
            scratch: tempfile::tempdir().unwrap(),
        };
        let store = installation.store();
        let mutation = store.lock_mutation().unwrap();
        let stage = mutation
            .stage_generation(&format!("{release}-test"))
            .unwrap();
        let path = stage.path();
        write_executable(path.join("rstack"), "#!/bin/sh\n", 0o755);
        fs::copy(
            fixture(release).join(manifest_name(release)),
            path.join("manifest.json"),
        )
        .unwrap();
        fs::copy(fixture(release).join("SHA256SUMS"), path.join("SHA256SUMS")).unwrap();
        match bundle {
            Some(bundle) if bundle.is_dir() => fs::create_dir(path.join(SAVED_BUNDLE)).unwrap(),
            Some(bundle) => {
                fs::copy(bundle, path.join(SAVED_BUNDLE)).unwrap();
            }
            None => {}
        }
        fs::create_dir(path.join("components")).unwrap();
        for component in components {
            fs::create_dir(path.join("components").join(component)).unwrap();
        }
        let selection = json!({
            "schema_version": "registry-stack.install-selection.v1",
            "release": release,
            "platform": platform().unwrap(),
            "components": components,
        });
        fs::write(path.join("selection.json"), selection.to_string()).unwrap();
        let generation = stage.publish_preverified().unwrap();
        mutation.ensure_public_link().unwrap();
        mutation.activate(&generation).unwrap();
        drop(mutation);
        installation
    }

    fn root(&self) -> PathBuf {
        self.scratch.path().join("lib")
    }

    fn store(&self) -> GenerationStore {
        GenerationStore::new(self.root(), self.scratch.path().join("bin"))
    }

    fn active(&self) -> PathBuf {
        self.store().acquire_current().unwrap().path().to_owned()
    }

    fn run(&self, assets: &Path, arguments: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .arg("--install-root")
            .arg(self.root())
            .arg("--bin-dir")
            .arg(self.scratch.path().join("bin"))
            .arg("--asset-dir")
            .arg(assets)
            .args(arguments)
            .env("PATH", "/usr/bin:/bin")
            .output()
            .unwrap()
    }

    fn json(&self, assets: &Path, arguments: &[&str], code: i32) -> Value {
        let output = self.run(assets, &[&["--format", "json"], arguments].concat());
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert!(output.stderr.is_empty(), "{output:?}");
        serde_json::from_slice(&output.stdout).unwrap()
    }

    /// Run a command that must refuse and must leave the installation as it is.
    fn refused(&self, assets: &Path, arguments: &[&str]) -> String {
        let active = self.active();
        let output = self.run(assets, arguments);
        assert_eq!(output.status.code(), Some(3), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert_eq!(self.active(), active);
        assert_eq!(
            fs::read_dir(self.store().generations_dir())
                .unwrap()
                .count(),
            1
        );
        String::from_utf8(output.stderr).unwrap()
    }
}

/// A writable copy of the public files of a release.
fn copy_of(release: &str) -> tempfile::TempDir {
    let copy = tempfile::tempdir().unwrap();
    for entry in fs::read_dir(fixture(release)).unwrap() {
        let entry = entry.unwrap();
        fs::copy(entry.path(), copy.path().join(entry.file_name())).unwrap();
    }
    copy
}

fn change_first_byte(path: &Path) {
    let mut bytes = fs::read(path).unwrap();
    bytes[0] = if bytes[0] == b'0' { b'1' } else { b'0' };
    fs::write(path, bytes).unwrap();
}

#[test]
fn older_release_has_no_flow_and_refuses_a_mixed_install() {
    let release = "v0.61.0";
    let assets = fixture(release);
    let installation = Installation::unchecked(release, &[]);
    let before = installation.active();
    let report = installation.json(&assets, &["components", "list"], 0);
    let flow = report["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "flow")
        .unwrap();
    assert_eq!(flow["available"], false);
    assert_eq!(flow["installed"], false);
    let refusal = installation.json(&assets, &["install", "breg", "flow"], 1);
    let message = refusal["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("flow") && message.contains(release),
        "{message}"
    );
    assert_eq!(installation.active(), before);
}

#[test]
fn update_with_a_wrong_bundle_leaves_the_active_version_unchanged() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let assets = copy_of("v0.61.0");
    change_first_byte(&assets.path().join("SHA256SUMS"));

    for arguments in [
        &["update", "--release", "v0.61.0"][..],
        &["update", "--release", "v0.61.0", "--dry-run"],
    ] {
        let message = installation.refused(assets.path(), arguments);
        assert!(
            message.contains("rstack cannot confirm who published v0.61.0. Nothing was changed."),
            "{message}"
        );
        assert!(
            message.contains("cosign verify-blob SHA256SUMS"),
            "{message}"
        );
        assert!(
            message.contains("bash rstack-v0.61.0-install.sh --asset-dir DIR evidence"),
            "{message}"
        );
        assert!(
            message.contains(&format!("--install-root {}", installation.root().display())),
            "{message}"
        );
    }
}

#[test]
fn update_dry_run_accepts_the_signed_next_release_offline() {
    let installation = Installation::unchecked("v0.60.0", &["breg", "evidence"]);
    let active = installation.active();
    let arguments = ["update", "--release", "v0.61.0", "--dry-run"];

    let report = installation.json(&fixture("v0.61.0"), &arguments, 0);
    assert_eq!(report["schema_version"], "registry.rstack.update.v1");
    assert_eq!(report["current_release"], "v0.60.0");
    assert_eq!(report["target_release"], "v0.61.0");
    assert_eq!(report["components"], json!(["breg", "evidence"]));
    assert_eq!(report["dryRun"], json!(true));
    assert_eq!(report["activated"], json!(false));
    assert_eq!(report["publisher"], "checked");
    assert_eq!(report["signed_at"], "2026-12-24T00:15:45Z");

    let human = installation.run(&fixture("v0.61.0"), &arguments);
    assert!(human.status.success(), "{human:?}");
    let text = String::from_utf8(human.stdout).unwrap();
    assert!(
        text.starts_with("Preview update from v0.60.0 to v0.61.0 with 2 component(s), "),
        "{text}"
    );
    assert!(
        text.contains("Publisher: checked, signed on 2026-12-24"),
        "{text}"
    );
    assert_eq!(installation.active(), active);
}

#[test]
fn update_without_the_bundle_names_the_missing_file() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let assets = copy_of("v0.61.0");
    fs::remove_file(assets.path().join(bundle_name("v0.61.0"))).unwrap();

    let message = installation.refused(assets.path(), &["update", "--release", "v0.61.0"]);

    assert!(
        message.contains(&format!(
            "The file {} is missing from {}. Nothing was changed.",
            bundle_name("v0.61.0"),
            assets.path().display()
        )),
        "{message}"
    );
}

#[test]
fn only_an_absent_bundle_counts_as_missing() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let assets = copy_of("v0.61.0");
    let bundle = assets.path().join(bundle_name("v0.61.0"));
    fs::remove_file(&bundle).unwrap();
    fs::create_dir(&bundle).unwrap();

    let message = installation.refused(assets.path(), &["update", "--release", "v0.61.0"]);

    assert!(message.contains("must be a regular file"), "{message}");

    // The bundle cannot be looked up below a path that is no directory.
    let message = installation.refused(&assets.path().join("SHA256SUMS"), &["install", "evidence"]);
    assert!(
        message.contains(&format!("cannot inspect asset {}", bundle_name("v0.60.0"))),
        "{message}"
    );
}

#[test]
fn an_unreadable_saved_bundle_does_not_count_as_missing() {
    // A directory has the name of the saved bundle.
    let directory = tempfile::tempdir().unwrap();
    let installation = Installation::new("v0.60.0", &["evidence"], Some(directory.path()));

    let message = installation.refused(&fixture("v0.60.0"), &["install", "evidence"]);
    assert!(
        message.contains(&format!("{SAVED_BUNDLE} must be a regular file")),
        "{message}"
    );

    let doctor = installation.json(&fixture("v0.60.0"), &["doctor"], 1);
    assert_eq!(doctor["status"], "refused");
    assert!(
        doctor["problems"]
            .to_string()
            .contains("must be a regular file"),
        "{doctor}"
    );
}

#[test]
fn an_older_signed_release_under_a_newer_name_is_refused() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let assets = copy_of("v0.61.0");
    fs::copy(
        fixture("v0.60.0").join("SHA256SUMS"),
        assets.path().join("SHA256SUMS"),
    )
    .unwrap();
    fs::copy(
        fixture("v0.60.0").join(bundle_name("v0.60.0")),
        assets.path().join(bundle_name("v0.61.0")),
    )
    .unwrap();

    let message = installation.refused(assets.path(), &["update", "--release", "v0.61.0"]);

    assert!(
        message.contains(&format!("SHA256SUMS omits {}", manifest_name("v0.61.0"))),
        "{message}"
    );
}

#[test]
fn install_of_an_installed_component_checks_and_saves_the_bundle() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let nothing = tempfile::tempdir().unwrap();
    let doctor = installation.json(nothing.path(), &["doctor"], 0);
    assert_eq!(doctor["status"], "ok");
    assert_eq!(doctor["publisher"], "not-checked");
    assert_eq!(doctor["signed_at"], json!(null));
    let notes = doctor["notes"].to_string();
    assert!(notes.contains("rstack install evidence"), "{notes}");
    assert!(notes.contains("--asset-dir DIR"), "{notes}");
    assert!(notes.contains(&bundle_name("v0.60.0")), "{notes}");

    let before = installation.active();
    let report = installation.json(&fixture("v0.60.0"), &["install", "evidence"], 0);
    assert_eq!(report["components"], json!(["evidence"]));
    assert_eq!(report["download_bytes"], json!(0));
    assert_eq!(report["publisher"], "checked");
    let active = installation.active();
    assert_ne!(active, before);
    assert_eq!(
        fs::read(active.join(SAVED_BUNDLE)).unwrap(),
        fs::read(fixture("v0.60.0").join(bundle_name("v0.60.0"))).unwrap()
    );

    // The saved files are enough from now on.
    let doctor = installation.json(nothing.path(), &["doctor"], 0);
    assert_eq!(doctor["publisher"], "checked");
    assert_eq!(doctor["signed_at"], report["signed_at"]);
    assert_eq!(doctor["notes"], json!([]));
    let human = installation.run(nothing.path(), &["doctor"]);
    let signed_on = &report["signed_at"].as_str().unwrap()[.."2026-01-01".len()];
    assert!(
        String::from_utf8_lossy(&human.stdout)
            .contains(&format!("Publisher: checked, signed on {signed_on}\n")),
        "{human:?}"
    );
    let again = installation.json(nothing.path(), &["install", "evidence"], 0);
    assert_eq!(again["publisher"], "checked");
    assert_eq!(installation.active(), active);
}

#[test]
fn update_to_the_same_release_saves_the_bundle_of_a_launcher_alone() {
    let installation = Installation::unchecked("v0.60.0", &[]);
    let nothing = tempfile::tempdir().unwrap();
    let notes = installation.json(nothing.path(), &["doctor"], 0)["notes"].to_string();
    assert!(notes.contains("rstack update --release v0.60.0"), "{notes}");

    let arguments = ["update", "--release", "v0.60.0"];
    let first = installation.json(&fixture("v0.60.0"), &arguments, 0);
    assert_eq!(first["activated"], json!(true));
    assert_eq!(first["download_bytes"], json!(0));
    assert_eq!(first["publisher"], "checked");
    let active = installation.active();
    assert!(active.join(SAVED_BUNDLE).is_file());

    let second = installation.json(&fixture("v0.60.0"), &arguments, 0);
    assert_eq!(second["activated"], json!(false));
    assert_eq!(installation.active(), active);
    assert_eq!(
        installation.json(nothing.path(), &["doctor"], 0)["publisher"],
        "checked"
    );
}

#[test]
fn a_saved_bundle_that_does_not_fit_is_replaced_by_the_published_one() {
    let wrong = fixture("v0.61.0").join(bundle_name("v0.61.0"));
    let published = fs::read(fixture("v0.60.0").join(bundle_name("v0.60.0"))).unwrap();
    let nothing = tempfile::tempdir().unwrap();
    for (components, command) in [
        (&["evidence"][..], &["install", "evidence"][..]),
        (&[], &["update", "--release", "v0.60.0"]),
    ] {
        let installation = Installation::new("v0.60.0", components, Some(&wrong));
        let before = installation.active();

        let doctor = installation.json(nothing.path(), &["doctor"], 1);
        assert_eq!(doctor["status"], "refused");
        assert_eq!(doctor["publisher"], "not-checked");
        assert_eq!(doctor["problems"].as_array().unwrap().len(), 1, "{doctor}");
        let problem = doctor["problems"][0].as_str().unwrap();
        for part in [
            "The saved signature of v0.60.0 cannot be confirmed.",
            &format!(
                "Run: rstack {} --install-root {}",
                command.join(" "),
                installation.root().display()
            ),
            &format!("add --asset-dir DIR with {}", bundle_name("v0.60.0")),
        ] {
            assert!(problem.contains(part), "{part}: {problem}");
        }
        for part in ["Nothing was changed", "Do not install", "cosign"] {
            assert!(!problem.contains(part), "{part}: {problem}");
        }

        let report = installation.json(&fixture("v0.60.0"), command, 0);
        assert_eq!(report["publisher"], "checked");
        assert_eq!(report["download_bytes"], json!(0));
        let active = installation.active();
        assert_ne!(active, before);
        assert_eq!(fs::read(active.join(SAVED_BUNDLE)).unwrap(), published);
        let doctor = installation.json(nothing.path(), &["doctor"], 0);
        assert_eq!(doctor["publisher"], "checked");
        assert_eq!(doctor["signed_at"], report["signed_at"]);
    }
}

#[test]
fn a_saved_bundle_that_does_not_fit_stops_install_without_a_good_published_one() {
    let wrong = fixture("v0.61.0").join(bundle_name("v0.61.0"));
    let installation = Installation::new("v0.60.0", &["evidence"], Some(&wrong));
    let assets = copy_of("v0.60.0");
    let published = assets.path().join(bundle_name("v0.60.0"));

    fs::copy(&wrong, &published).unwrap();
    let message = installation.refused(assets.path(), &["install", "breg"]);
    assert!(
        message.contains("rstack cannot confirm who published v0.60.0. Nothing was changed."),
        "{message}"
    );
    assert!(
        message.contains("--asset-dir DIR breg evidence"),
        "{message}"
    );

    fs::remove_file(&published).unwrap();
    let message = installation.refused(assets.path(), &["install", "breg"]);
    assert!(
        message.contains("The saved signature of v0.60.0 cannot be confirmed."),
        "{message}"
    );
    assert!(
        message.contains(&format!(
            "The file {} is missing from {}. Nothing was changed.",
            bundle_name("v0.60.0"),
            assets.path().display()
        )),
        "{message}"
    );
}

#[test]
fn a_changed_manifest_of_a_signed_release_is_an_operational_error() {
    let installation = Installation::unchecked("v0.60.0", &["evidence"]);
    let assets = copy_of("v0.61.0");
    fs::write(assets.path().join(manifest_name("v0.61.0")), b"corrupt").unwrap();
    let active = installation.active();

    let report = installation.json(
        assets.path(),
        &["update", "--release", "v0.61.0", "--dry-run"],
        3,
    );

    assert_eq!(report["error"]["class"], "operational");
    assert!(
        report["error"]["message"]
            .as_str()
            .unwrap()
            .contains("checksum mismatch"),
        "{report}"
    );
    assert_eq!(installation.active(), active);
}
