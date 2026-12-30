// SPDX-License-Identifier: Apache-2.0

#![cfg(unix)]

use jiff::{SignedDuration, Timestamp};
use registry_rstack::install::{
    bootstrap, install, read_selection, uninstall, uninstall_all, update, BootstrapOptions,
    InstallReport, ManagerErrorClass, ManagerOptions,
};
use registry_rstack::publisher::{bundle_name, Refusal};
use registry_rstack::GenerationStore;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Command;

#[path = "fixtures/executable.rs"]
mod executable;
use executable::write_executable;

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn current_release() -> String {
    format!("v{CURRENT_VERSION}")
}

fn next_release() -> String {
    let (major, remainder) = CURRENT_VERSION.split_once('.').unwrap();
    let (minor, _) = remainder.split_once('.').unwrap();
    format!("v{major}.{}.0", minor.parse::<u64>().unwrap() + 1)
}

fn scratch() -> tempfile::TempDir {
    if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        tempfile::tempdir_in(target).unwrap()
    } else {
        tempfile::tempdir().unwrap()
    }
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

/// The invented bundle that `check_invented` accepts for a list.
fn invented_bundle(list: &[u8]) -> Vec<u8> {
    format!("signed {}", digest(list)).into_bytes()
}

/// Stands in for the real check, because nobody can sign an invented release.
fn check_invented(list: &[u8], bundle: &[u8]) -> Result<Timestamp, Refusal> {
    if bundle == invented_bundle(list) {
        Ok(Timestamp::now())
    } else {
        Err(Refusal::Unconfirmed("invented reason".into()))
    }
}

fn target_platform() -> &'static str {
    registry_rstack::install::platform().unwrap()
}

fn other_platform() -> &'static str {
    match target_platform() {
        "linux-amd64" => "linux-arm64",
        _ => "linux-amd64",
    }
}

fn asset_name(binary: &str, platform: &str) -> String {
    asset_name_for(binary, &current_release(), platform)
}

fn asset_name_for(binary: &str, release: &str, platform: &str) -> String {
    format!(
        "{binary}-{release}-{platform}{}",
        if platform == "macos-arm64" {
            ".tar.gz"
        } else {
            ""
        }
    )
}

fn write_versioned_executable(path: &Path, binary: &str, version: &str) {
    if FLOW_BINARIES.contains(&binary) {
        write_executable(
            path,
            format!("#!/usr/bin/env bash\nset -euo pipefail\nprintf '%s\\n' '{binary} {version}'\nif [[ $1 != --version ]]; then printf '%s\\n' \"$@\"; fi\n"),
            0o755,
        );
        return;
    }
    let version_suffix = if binary == "registry-render" {
        " (typst 0.15.1)"
    } else {
        ""
    };
    write_executable(
        path,
        format!("#!/usr/bin/env sh\nprintf '%s\\n' '{binary} {version}{version_suffix}'\n"),
        0o755,
    );
}

fn component_asset(directory: &Path, binary: &str, platform: &str) -> (String, Vec<u8>) {
    component_asset_for(directory, binary, &current_release(), platform)
}

fn component_asset_for(
    directory: &Path,
    binary: &str,
    release: &str,
    platform: &str,
) -> (String, Vec<u8>) {
    let name = asset_name_for(binary, release, platform);
    let path = directory.join(&name);
    if platform == "macos-arm64" {
        let contents = directory.join(format!("archive-{binary}-{release}"));
        fs::create_dir(&contents).unwrap();
        let archived_binary = name.strip_suffix(".tar.gz").unwrap();
        write_versioned_executable(
            &contents.join(archived_binary),
            binary,
            release.strip_prefix('v').unwrap(),
        );
        fs::write(contents.join("THIRD_PARTY_NOTICES"), "test fixture\n").unwrap();
        let mut entries = vec![archived_binary.to_owned(), "THIRD_PARTY_NOTICES".to_owned()];
        if !matches!(binary, "discovery" | "rstack" | "flow") {
            let fips_library = format!("libaws_lc_fips_{binary}.dylib");
            fs::write(contents.join(&fips_library), "test fixture\n").unwrap();
            entries.push(fips_library);
        }
        let result = Command::new("tar")
            .args(["-czf"])
            .arg(&path)
            .arg("-C")
            .arg(&contents)
            .args(&entries)
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
    } else {
        write_versioned_executable(&path, binary, release.strip_prefix('v').unwrap());
    }
    (name, fs::read(path).unwrap())
}

struct Fixture {
    _workspace: tempfile::TempDir,
    assets: PathBuf,
    install_root: PathBuf,
    bin_dir: PathBuf,
    manifest: PathBuf,
    checksums: PathBuf,
    launcher: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let workspace = scratch();
        let assets = workspace.path().join("assets");
        fs::create_dir(&assets).unwrap();
        let release = current_release();
        let platform = target_platform();
        let launcher_name = asset_name("rstack", platform);
        let launcher = assets.join(&launcher_name);
        if platform == "macos-arm64" {
            let contents = assets.join("archive-rstack");
            fs::create_dir(&contents).unwrap();
            write_versioned_executable(
                &contents.join(launcher_name.strip_suffix(".tar.gz").unwrap()),
                "rstack",
                CURRENT_VERSION,
            );
            fs::write(contents.join("THIRD_PARTY_NOTICES"), "test fixture\n").unwrap();
            let result = Command::new("tar")
                .args(["-czf"])
                .arg(&launcher)
                .arg("-C")
                .arg(&contents)
                .args([
                    launcher_name.strip_suffix(".tar.gz").unwrap(),
                    "THIRD_PARTY_NOTICES",
                ])
                .output()
                .unwrap();
            assert!(result.status.success(), "{result:?}");
        } else {
            write_versioned_executable(&launcher, "rstack", CURRENT_VERSION);
        }

        let mut payloads = Vec::new();
        let launcher_bytes = fs::read(&launcher).unwrap();
        payloads.push(json!({
            "name": launcher_name,
            "kind": "binary",
            "size": launcher_bytes.len(),
            "sha256": digest(&launcher_bytes),
        }));

        let mut component_documents = BTreeMap::new();
        for (component, binary, dependencies, component_platform) in [
            ("breg", "bregctl", Vec::<&str>::new(), platform),
            ("casework", "caseworkctl", vec!["breg"], platform),
            ("discovery", "discovery", Vec::<&str>::new(), platform),
            ("evidence", "evidencectl", Vec::<&str>::new(), platform),
            ("render", "registry-render", Vec::<&str>::new(), platform),
            ("session", "registry-session", Vec::<&str>::new(), platform),
            (
                "scheduling",
                "schedulingctl",
                Vec::<&str>::new(),
                other_platform(),
            ),
        ] {
            let (name, bytes) = component_asset(&assets, binary, component_platform);
            payloads.push(json!({
                "name": name,
                "kind": "binary",
                "size": bytes.len(),
                "sha256": digest(&bytes),
            }));
            component_documents.insert(
                component,
                json!({
                    "entrypoint": binary,
                    "dependencies": dependencies,
                    "platforms": {(component_platform): {
                        "assets": [{
                            "name": name,
                            "size": bytes.len(),
                            "sha256": digest(&bytes),
                        }],
                        "capabilities": {"tooling": true, "runtime": false},
                    }},
                }),
            );
        }

        let manifest_name = format!("registry-stack-{release}-release-manifest.json");
        let manifest = assets.join(&manifest_name);
        let document = json!({
            "schema_version": "registry-stack.release-candidate.v2",
            "repository": "registrystack/registry-stack",
            "release": {
                "tag": release.as_str(),
                "version": CURRENT_VERSION,
                "source_sha": "a".repeat(40),
                "release_id": "test",
            },
            "payloads": payloads,
            "components": {
                "schema_version": "registry-stack.components.v1",
                "release": release.as_str(),
                "oldest_release_to_update_from": "v0.63.0",
                "launcher": {(platform): {
                    "name": launcher_name,
                    "size": launcher_bytes.len(),
                    "sha256": digest(&launcher_bytes),
                }},
                "components": component_documents,
            },
        });
        let manifest_bytes = serde_json::to_vec(&document).unwrap();
        fs::write(&manifest, &manifest_bytes).unwrap();
        let checksums = assets.join("SHA256SUMS");
        let mut checksum_lines = Vec::new();
        for payload in document["payloads"].as_array().unwrap() {
            checksum_lines.push(format!(
                "{}  {}",
                payload["sha256"].as_str().unwrap(),
                payload["name"].as_str().unwrap()
            ));
        }
        checksum_lines.push(format!("{}  {manifest_name}", digest(&manifest_bytes)));
        let list = format!("{}\n", checksum_lines.join("\n"));
        fs::write(&checksums, &list).unwrap();
        fs::write(
            assets.join(bundle_name(&release)),
            invented_bundle(list.as_bytes()),
        )
        .unwrap();
        let install_root = workspace.path().join("lib/registrystack");
        let bin_dir = workspace.path().join("bin");
        Self {
            _workspace: workspace,
            assets,
            install_root,
            bin_dir,
            manifest,
            checksums,
            launcher,
        }
    }

    fn bundle(&self, release: &str) -> PathBuf {
        self.assets.join(bundle_name(release))
    }

    fn bootstrap_options(&self, components: &[&str]) -> BootstrapOptions {
        BootstrapOptions {
            release_manifest: self.manifest.clone(),
            checksum_file: self.checksums.clone(),
            checksum_bundle: Some(self.bundle(&current_release())),
            launcher_asset: self.launcher.clone(),
            asset_dir: Some(self.assets.clone()),
            install_root: self.install_root.clone(),
            bin_dir: self.bin_dir.clone(),
            components: components.iter().map(|name| (*name).to_owned()).collect(),
            all: false,
            check_publisher: check_invented,
        }
    }

    fn bootstrap(&self, components: &[&str]) -> InstallReport {
        bootstrap(self.bootstrap_options(components)).unwrap()
    }

    fn active_name(&self) -> String {
        let current = self.store().acquire_current().unwrap();
        current.generation().name().to_owned()
    }

    fn saved_bundle(&self) -> Vec<u8> {
        let current = self.store().acquire_current().unwrap();
        fs::read(current.path().join("SHA256SUMS.sigstore.json")).unwrap()
    }

    fn manager_options(&self) -> ManagerOptions {
        ManagerOptions {
            install_root: self.install_root.clone(),
            bin_dir: self.bin_dir.clone(),
            asset_dir: Some(self.assets.clone()),
            check_publisher: check_invented,
        }
    }

    fn store(&self) -> GenerationStore {
        GenerationStore::new(&self.install_root, &self.bin_dir)
    }

    fn write_release(
        &self,
        release: &str,
        evidence_depends_on_breg: bool,
        evidence_available: bool,
    ) {
        self.write_target(release, evidence_depends_on_breg, evidence_available, &[]);
    }

    fn write_target(
        &self,
        release: &str,
        evidence_depends_on_breg: bool,
        evidence_available: bool,
        flow_binaries: &[&str],
    ) {
        let platform = target_platform();
        let launcher_name = asset_name_for("rstack", release, platform);
        let (_, launcher_bytes) = component_asset_for(&self.assets, "rstack", release, platform);
        let mut payloads = vec![json!({
            "name": launcher_name,
            "kind": "binary",
            "size": launcher_bytes.len(),
            "sha256": digest(&launcher_bytes),
        })];
        let mut components = BTreeMap::new();
        for (component, binary, dependencies, available) in [
            ("breg", "bregctl", Vec::<&str>::new(), true),
            ("casework", "caseworkctl", vec!["breg"], true),
            (
                "evidence",
                "evidencectl",
                if evidence_depends_on_breg {
                    vec!["breg"]
                } else {
                    Vec::new()
                },
                evidence_available,
            ),
        ] {
            let component_platform = if available {
                platform
            } else {
                other_platform()
            };
            let (name, bytes) =
                component_asset_for(&self.assets, binary, release, component_platform);
            payloads.push(json!({
                "name": name,
                "kind": "binary",
                "size": bytes.len(),
                "sha256": digest(&bytes),
            }));
            components.insert(
                component,
                json!({
                    "entrypoint": binary,
                    "dependencies": dependencies,
                    "platforms": {(component_platform): {
                        "assets": [{
                            "name": name,
                            "size": bytes.len(),
                            "sha256": digest(&bytes),
                        }],
                        "capabilities": {"tooling": true, "runtime": false},
                    }},
                }),
            );
        }
        if !flow_binaries.is_empty() {
            let mut assets = Vec::new();
            for binary in flow_binaries {
                let (name, bytes) = component_asset_for(&self.assets, binary, release, platform);
                let mut asset =
                    json!({"name": name, "size": bytes.len(), "sha256": digest(&bytes)});
                assets.push(asset.clone());
                asset["kind"] = json!("binary");
                payloads.push(asset);
            }
            components.insert(
                "flow",
                json!({
                    "entrypoint":"flow", "dependencies":[],
                    "platforms":{(platform):{
                        "assets":assets, "capabilities":{"tooling":true, "runtime":true}
                    }}
                }),
            );
        }
        let manifest_name = format!("registry-stack-{release}-release-manifest.json");
        let mut manifest = json!({
            "schema_version": "registry-stack.release-candidate.v2",
            "repository": "registrystack/registry-stack",
            "release": {
                "tag": release,
                "version": release.strip_prefix('v').unwrap(),
                "source_sha": "b".repeat(40),
                "release_id": format!("test-{release}"),
            },
            "payloads": payloads,
            "components": {
                "schema_version": "registry-stack.components.v1",
                "release": release,
                "launcher": {(platform): {
                    "name": launcher_name,
                    "size": launcher_bytes.len(),
                    "sha256": digest(&launcher_bytes),
                }},
                "components": components,
            },
        });
        if release != "v0.62.0" {
            manifest["components"]["oldest_release_to_update_from"] = json!("v0.63.0");
        }
        let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
        fs::write(self.assets.join(&manifest_name), &manifest_bytes).unwrap();
        let mut checksum_lines = Vec::new();
        for payload in manifest["payloads"].as_array().unwrap() {
            checksum_lines.push(format!(
                "{}  {}",
                payload["sha256"].as_str().unwrap(),
                payload["name"].as_str().unwrap()
            ));
        }
        checksum_lines.push(format!("{}  {manifest_name}", digest(&manifest_bytes)));
        let list = format!("{}\n", checksum_lines.join("\n"));
        fs::write(self.assets.join("SHA256SUMS"), &list).unwrap();
        fs::write(self.bundle(release), invented_bundle(list.as_bytes())).unwrap();
    }

    fn run(&self, arguments: &[&str]) -> std::process::Output {
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .arg("--install-root")
            .arg(&self.install_root)
            .arg("--bin-dir")
            .arg(&self.bin_dir)
            .arg("--asset-dir")
            .arg(&self.assets)
            .args(arguments)
            .output()
            .unwrap()
    }
}

const FLOW_BINARIES: &[&str] = &["flow", "flow-host", "flow-runtime"];

#[test]
fn flow_requires_a_complete_component_before_activation() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let before = fixture.active_name();
    let target = next_release();
    fixture.write_target(&target, false, true, &["flow", "flow-runtime"]);
    let error = update(&fixture.manager_options(), &target, true).unwrap_err();
    assert!(error.message.contains("flow-host"), "{error}");
    assert_eq!(fixture.active_name(), before);
}

#[test]
fn flow_dispatch_does_not_inject_formats_into_native_worker_actions() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let release = next_release();
    fixture.write_target(&release, false, true, FLOW_BINARIES);
    let options = fixture.manager_options();
    update(&options, &release, false).unwrap();
    install(options, vec!["flow".into()], false).unwrap();

    for (companion, flags) in [
        (
            "host",
            &[
                "--installation",
                "check",
                "--prior-installation=old",
                "--runtime",
                "office.yaml",
            ][..],
        ),
        ("runtime", &["--runtime=check"]),
    ] {
        for format in [&["--format", "text"][..], &["--format=text"]] {
            let args = [&["flow", companion][..], flags, &["check"], format].concat();
            let output = fixture.run(&args);
            assert!(output.status.success(), "{args:?} {output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                stdout.lines().skip(1).collect::<Vec<_>>(),
                [flags, &["check", "--format", "text"]].concat(),
                "{args:?}"
            );
        }
        let tail = ["--prior", "check", "--", "--format", "human"];
        let native = [flags, &["plan"], &tail].concat();
        for args in [
            [&["--format", "json", "flow", companion][..], &native].concat(),
            [&["flow", "--format=json", companion][..], &native].concat(),
            [
                &["flow", companion][..],
                flags,
                &["plan", "--format=human"],
                &tail,
            ]
            .concat(),
        ] {
            let output = fixture.run(&args);
            assert!(output.status.success(), "{args:?} {output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            assert_eq!(
                stdout.lines().skip(1).collect::<Vec<_>>(),
                native,
                "{args:?}"
            );
        }
    }
    let output = fixture.run(&[
        "--format=json",
        "flow",
        "host",
        "--installation=office",
        "check",
    ]);
    assert!(output.status.success(), "{output:?}");
    assert!(output
        .stdout
        .ends_with(b"--installation=office\ncheck\n--format\njson\n"));
}

#[test]
fn flow_install_dispatch_and_update_keep_the_three_binaries_together() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let first = next_release();
    fixture.write_target(&first, false, true, FLOW_BINARIES);
    let options = fixture.manager_options();
    update(&options, &first, false).unwrap();
    let missing = fixture.run(&["flow", "host", "--help"]);
    assert_eq!(missing.status.code(), Some(1), "{missing:?}");
    assert!(String::from_utf8_lossy(&missing.stderr).contains("rstack install flow"));

    // The real launcher must refuse the synthetic signature.
    let refused = fixture.run(&["install", "flow"]);
    assert_eq!(refused.status.code(), Some(3), "{refused:?}");
    assert!(String::from_utf8_lossy(&refused.stderr).contains("cannot confirm who published"));
    let installed = install(options.clone(), vec!["flow".into()], false).unwrap();
    assert_eq!(installed.components, ["flow"]);
    let native_path = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(&fixture.install_root)
        .args(["flow", "check"])
        .arg(OsStr::from_bytes(b"office-\xff"))
        .arg("--format=text")
        .output()
        .unwrap();
    assert!(native_path.status.success(), "{native_path:?}");
    assert!(native_path
        .stdout
        .ends_with(b"\ncheck\noffice-\xff\n--format\ntext\n"));
    assert_eq!(installed.publisher.publisher, "checked");
    let lease = fixture.store().acquire_current().unwrap();
    assert_eq!(read_selection(lease.path()).unwrap().components, ["flow"]);
    assert_eq!(fs::read_dir(&fixture.bin_dir).unwrap().count(), 1);
    for (args, expected) in [
        (
            &["--format", "human", "flow", "check", "host"][..],
            "flow VERSION\ncheck\nhost\n--format\ntext\n",
        ),
        (
            &[
                "flow",
                "check",
                "office",
                "--format=text",
                "--",
                "--format=text",
            ],
            "flow VERSION\ncheck\noffice\n--format\ntext\n--\n--format=text\n",
        ),
        (
            &["flow", "test", ".", "--format=json"],
            "flow VERSION\ntest\n.\n--format\njson\n",
        ),
        (&["flow", "host", "--help"], "flow-host VERSION\n--help\n"),
        (
            &[
                "flow",
                "runtime",
                "--runtime",
                "office.yaml",
                "check",
                "--format",
                "human",
            ],
            "flow-runtime VERSION\n--runtime\noffice.yaml\ncheck\n--format\ntext\n",
        ),
    ] {
        let output = fixture.run(args);
        assert!(output.status.success(), "{args:?} {output:?}");
        assert_eq!(
            output.stdout,
            expected.replace("VERSION", &first[1..]).as_bytes()
        );
    }
    let second = format!("{}.1", first.strip_suffix(".0").unwrap());
    fixture.write_target(&second, false, true, FLOW_BINARIES);
    let preview = update(&options, &second, true).unwrap();
    assert_eq!(preview.components, ["flow"]);
    assert_eq!(fixture.active_name(), installed.generation);
    let host = fixture
        .assets
        .join(asset_name_for("flow-host", &second, target_platform()));
    let bytes = fs::read(&host).unwrap();
    fs::write(&host, vec![0; bytes.len()]).unwrap();
    let error = update(&options, &second, false).unwrap_err();
    assert!(
        error.message.contains("flow-host") && error.message.contains("digest"),
        "{error}"
    );
    assert_eq!(fixture.active_name(), installed.generation);
    fs::write(&host, bytes).unwrap();
    let updated = update(&options, &second, false).unwrap();
    assert!(updated.activated);
    assert_eq!(updated.components, ["flow"]);
    for (args, binary) in [
        (&["flow", "--version"][..], "flow"),
        (&["flow", "host", "--version"], "flow-host"),
        (&["flow", "runtime", "--version"], "flow-runtime"),
    ] {
        let output = fixture.run(args);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(
            output.stdout,
            format!("{binary} {}\n", &second[1..]).as_bytes()
        );
    }
    let refused = update(&options, &first, false).unwrap_err();
    assert!(refused.message.contains("downgrade"), "{refused}");
    assert_eq!(fixture.active_name(), updated.generation.unwrap());
    let cleanup = fixture.store().lock_mutation().unwrap().cleanup().unwrap();
    assert_eq!(
        cleanup.reason_for(lease.generation().name()),
        Some(registry_rstack::PreserveReason::InUse)
    );
}

#[test]
fn bootstrap_and_update_accept_plain_macos_launcher_archives() {
    if target_platform() != "macos-arm64" {
        return;
    }
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let target_release = next_release();
    fixture.write_release(&target_release, false, true);

    let report = update(&fixture.manager_options(), &target_release, false).unwrap();

    assert!(report.activated);
    let current = fixture.store().acquire_current().unwrap();
    let version = Command::new(current.path().join("rstack"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        format!("rstack {}\n", target_release.trim_start_matches('v')).as_bytes()
    );
}

#[test]
fn install_accepts_registry_render_typst_version_decoration() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);

    let report = install(fixture.manager_options(), vec!["render".into()], false).unwrap();

    assert_eq!(report.components, vec!["render"]);
    let current = fixture.store().acquire_current().unwrap();
    assert!(current
        .path()
        .join("components/render/registry-render/registry-render")
        .exists());
}

#[test]
fn install_accepts_plain_macos_discovery_archive() {
    if target_platform() != "macos-arm64" {
        return;
    }
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);

    let report = install(fixture.manager_options(), vec!["discovery".into()], false).unwrap();

    assert_eq!(report.components, vec!["discovery"]);
    let current = fixture.store().acquire_current().unwrap();
    assert!(current
        .path()
        .join("components/discovery/discovery/discovery")
        .exists());
}

#[test]
fn named_session_install_and_cli_uninstall_complete_the_asset_lifecycle() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);

    // The program itself cannot confirm an invented release.
    let refused = fixture.run(&["install", "session"]);
    assert_eq!(refused.status.code(), Some(3), "{refused:?}");
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(stderr.contains("cannot confirm who published"), "{stderr}");
    let installed = install(fixture.manager_options(), vec!["session".into()], false).unwrap();
    assert_eq!(installed.components, vec!["session"]);
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(
        read_selection(current.path()).unwrap().components,
        vec!["session"]
    );
    assert!(current
        .path()
        .join("components/session/registry-session/registry-session")
        .exists());
    drop(current);

    let removed = fixture.run(&["uninstall", "session"]);
    assert!(removed.status.success(), "{removed:?}");
    let current = fixture.store().acquire_current().unwrap();
    assert!(read_selection(current.path())
        .unwrap()
        .components
        .is_empty());
    assert!(!current.path().join("components/session").exists());
}

#[test]
fn update_without_an_active_installation_is_a_domain_refusal() {
    let fixture = Fixture::new();
    let target_release = next_release();

    for dry_run in [true, false] {
        let error = update(&fixture.manager_options(), &target_release, dry_run).unwrap_err();
        assert_eq!(error.class, ManagerErrorClass::Domain);
        assert!(error.message.contains("no installation is selected"));
    }
}

#[test]
fn install_adds_dependency_closure_and_retains_installed_components() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);
    fs::remove_file(
        fixture
            .assets
            .join(asset_name("evidencectl", target_platform())),
    )
    .unwrap();

    let report = install(fixture.manager_options(), vec!["casework".into()], false).unwrap();

    assert_ne!(report.generation, before_name);
    assert_eq!(report.release, current_release());
    assert_eq!(report.components, vec!["breg", "casework", "evidence"]);
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(
        read_selection(current.path()).unwrap().components,
        report.components
    );
    assert!(current
        .path()
        .join("components/breg/bregctl/bregctl")
        .exists());
    assert!(current
        .path()
        .join("components/casework/caseworkctl/caseworkctl")
        .exists());
    assert!(current
        .path()
        .join("components/evidence/evidencectl/evidencectl")
        .exists());
}

#[test]
fn unavailable_mixed_install_refuses_before_staging_or_activation() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);

    let error = install(
        fixture.manager_options(),
        vec!["breg".into(), "scheduling".into()],
        false,
    )
    .unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Domain);
    assert!(
        error.message.contains("unavailable"),
        "unexpected error: {error}"
    );
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(current.generation().name(), before_name);
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn failed_asset_fetch_preserves_the_active_generation() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);
    fs::write(
        fixture
            .assets
            .join(asset_name("caseworkctl", target_platform())),
        "corrupt",
    )
    .unwrap();

    let error = install(fixture.manager_options(), vec!["casework".into()], false).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(
        error.message.contains("does not match"),
        "unexpected error: {error}"
    );
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(current.generation().name(), before_name);
    assert_eq!(
        read_selection(current.path()).unwrap().components,
        vec!["evidence"]
    );
}

#[test]
fn an_asset_directory_names_every_file_it_lacks_at_once() {
    let fixture = Fixture::new();
    fixture.bootstrap(&[]);
    let lacking = ["bregctl", "caseworkctl"].map(|binary| asset_name(binary, target_platform()));
    for name in &lacking {
        fs::remove_file(fixture.assets.join(name)).unwrap();
    }

    let error = install(fixture.manager_options(), vec!["casework".into()], false).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Operational);
    for name in &lacking {
        assert!(error.message.contains(name), "{error}");
    }
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn uninstall_refuses_a_dependency_of_a_retained_component() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["casework", "evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);

    let error = uninstall(fixture.manager_options(), vec!["breg".into()]).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Domain);
    assert!(
        error.message.contains("required by casework"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fixture
            .store()
            .acquire_current()
            .unwrap()
            .generation()
            .name(),
        before_name
    );
}

#[test]
fn uninstall_activates_a_complete_generation_without_the_component() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["casework", "evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);

    let report = uninstall(fixture.manager_options(), vec!["evidence".into()]).unwrap();

    assert_ne!(report.generation, before_name);
    assert_eq!(report.removed, vec!["evidence"]);
    assert_eq!(report.components, vec!["breg", "casework"]);
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(
        read_selection(current.path()).unwrap().components,
        report.components
    );
    assert!(current.path().join("components/breg").exists());
    assert!(current.path().join("components/casework").exists());
    assert!(!current.path().join("components/evidence").exists());
}

#[test]
fn full_uninstall_refuses_while_an_invocation_holds_a_generation_lease() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let invocation = fixture.store().acquire_current().unwrap();

    let error = uninstall_all(fixture.manager_options()).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Domain);
    assert!(
        error.message.contains("in use"),
        "unexpected error: {error}"
    );
    assert!(fixture.bin_dir.join("rstack").exists());
    assert!(fixture.install_root.join("current").exists());
    assert!(invocation.path().exists());
}

#[test]
fn full_uninstall_removes_only_owned_installation_entries() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    fs::write(fixture.bin_dir.join("keep"), "unrelated").unwrap();
    let project = fixture._workspace.path().join("project");
    fs::create_dir(&project).unwrap();
    fs::write(project.join("credentials.json"), "keep").unwrap();

    let report = uninstall_all(fixture.manager_options()).unwrap();

    assert_eq!(report.removed_generations.len(), 1);
    assert!(!fixture.bin_dir.join("rstack").exists());
    assert!(!fixture.install_root.join("current").exists());
    assert!(!fixture.install_root.join("generations").exists());
    assert_eq!(
        fs::read(fixture.bin_dir.join("keep")).unwrap(),
        b"unrelated"
    );
    assert_eq!(fs::read(project.join("credentials.json")).unwrap(), b"keep");
}

#[test]
fn full_uninstall_refuses_changed_or_unrelated_managed_paths_before_removal() {
    let modified = Fixture::new();
    modified.bootstrap(&["evidence"]);
    let current = modified.store().acquire_current().unwrap();
    let changed = current
        .path()
        .join("components/evidence/evidencectl/evidencectl");
    drop(current);
    fs::write(&changed, "changed").unwrap();

    let error = uninstall_all(modified.manager_options()).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(
        error.message.contains("changed"),
        "unexpected error: {error}"
    );
    assert!(modified.bin_dir.join("rstack").exists());
    assert!(modified.install_root.join("current").exists());
    assert_eq!(fs::read(changed).unwrap(), b"changed");

    let unrelated = Fixture::new();
    unrelated.bootstrap(&[]);
    fs::write(unrelated.install_root.join("keep"), "unrelated").unwrap();

    let error = uninstall_all(unrelated.manager_options()).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(
        error.message.contains("unrelated"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fs::read(unrelated.install_root.join("keep")).unwrap(),
        b"unrelated"
    );
    assert!(unrelated.bin_dir.join("rstack").exists());
    assert!(unrelated.install_root.join("current").exists());
}

#[test]
fn full_uninstall_recovers_an_interrupted_owned_removal() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let current = fixture.store().acquire_current().unwrap();
    let generation_name = current.generation().name().to_owned();
    let generation_path = current.path().to_owned();
    // A process that a parallel test starts holds a copy of the lease until its
    // exec, so end the lease for every copy.
    fs2::FileExt::unlock(current.lease_file()).unwrap();
    drop(current);
    let removal_root = fixture.install_root.join(".removing");
    fs::create_dir(&removal_root).unwrap();
    fs::remove_file(fixture.bin_dir.join("rstack")).unwrap();
    fs::remove_file(fixture.install_root.join("current")).unwrap();
    let recovery_path = removal_root.join(&generation_name);
    fs::rename(generation_path, &recovery_path).unwrap();
    fs::remove_file(recovery_path.join("components/evidence/evidencectl/evidencectl")).unwrap();

    let report = uninstall_all(fixture.manager_options()).unwrap();

    assert_eq!(report.removed_generations, vec![generation_name]);
    assert!(!fixture.install_root.join("generations").exists());
    assert!(!fixture.install_root.join(".removing").exists());
}

#[test]
fn update_preview_reports_dependency_changes_without_mutation() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);
    let target_release = next_release();
    fixture.write_release(&target_release, true, true);

    // Hold a shared lock on `.mutation.lock` and bound the wait so a regression
    // to taking an exclusive mutation lock fails quickly instead of deadlocking.
    let shared_lock = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(fixture.install_root.join(".mutation.lock"))
        .unwrap();
    fs2::FileExt::lock_shared(&shared_lock).unwrap();
    let (sender, receiver) = std::sync::mpsc::channel();
    let options = fixture.manager_options();
    let target_for_worker = target_release.clone();
    let worker = std::thread::spawn(move || {
        sender
            .send(update(&options, &target_for_worker, true))
            .expect("dry-run update receiver dropped before receiving outcome");
    });
    let outcome = receiver.recv_timeout(std::time::Duration::from_secs(60));
    drop(shared_lock);
    let report = outcome
        .expect("dry-run update must not wait for an exclusive mutation lock")
        .unwrap();
    worker.join().unwrap();

    assert_eq!(report.current_release, current_release());
    assert_eq!(report.target_release, target_release);
    assert_eq!(report.components, vec!["breg", "evidence"]);
    assert_eq!(report.added_components, vec!["breg"]);
    assert!(report.download_bytes > 0);
    assert!(report.dry_run);
    assert!(!report.activated);
    assert_eq!(report.generation, None);
    assert_eq!(
        fixture
            .store()
            .acquire_current()
            .unwrap()
            .generation()
            .name(),
        before_name
    );
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn update_preview_of_the_selected_release_reports_no_download() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);

    let current_release = current_release();
    let report = update(&fixture.manager_options(), &current_release, true).unwrap();

    assert_eq!(report.current_release, current_release);
    assert_eq!(report.target_release, current_release);
    assert_eq!(report.components, vec!["evidence"]);
    assert!(report.added_components.is_empty());
    assert_eq!(report.download_bytes, 0);
    assert!(report.dry_run);
    assert!(!report.activated);
    assert_eq!(report.generation, None);
    assert_eq!(
        fixture
            .store()
            .acquire_current()
            .unwrap()
            .generation()
            .name(),
        before_name
    );
}

#[test]
fn update_activates_complete_target_release_with_installed_set_and_new_dependencies() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let target_release = next_release();
    fixture.write_release(&target_release, true, true);

    let report = update(&fixture.manager_options(), &target_release, false).unwrap();

    assert_eq!(report.current_release, current_release());
    assert_eq!(report.target_release, target_release);
    assert_eq!(report.components, vec!["breg", "evidence"]);
    assert_eq!(report.added_components, vec!["breg"]);
    assert!(report.activated);
    assert!(!report.dry_run);
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(current.generation().name(), report.generation.unwrap());
    let selection = read_selection(current.path()).unwrap();
    assert_eq!(selection.release, target_release);
    assert_eq!(selection.components, vec!["breg", "evidence"]);
    assert!(current
        .path()
        .join("components/breg/bregctl/bregctl")
        .exists());
    assert!(current
        .path()
        .join("components/evidence/evidencectl/evidencectl")
        .exists());
    let version = Command::new(current.path().join("rstack"))
        .arg("--version")
        .output()
        .unwrap();
    assert!(version.status.success());
    assert_eq!(
        version.stdout,
        format!("rstack {}\n", target_release.trim_start_matches('v')).as_bytes()
    );
}

#[test]
fn update_refuses_downgrade_and_unavailable_installed_component() {
    let downgrade = Fixture::new();
    downgrade.bootstrap(&["evidence"]);
    let before = downgrade.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);

    let error = update(&downgrade.manager_options(), "v0.43.0", false).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Domain);
    assert!(
        error.message.contains("downgrade"),
        "unexpected error: {error}"
    );
    assert_eq!(
        downgrade
            .store()
            .acquire_current()
            .unwrap()
            .generation()
            .name(),
        before_name
    );

    let unavailable = Fixture::new();
    unavailable.bootstrap(&["evidence"]);
    let target_release = next_release();
    unavailable.write_release(&target_release, false, false);

    let error = update(&unavailable.manager_options(), &target_release, false).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Domain);
    assert!(
        error.message.contains("unavailable"),
        "unexpected error: {error}"
    );
    assert_eq!(
        read_selection(unavailable.store().acquire_current().unwrap().path())
            .unwrap()
            .release,
        current_release()
    );
}

#[test]
fn installer_and_update_leave_a_pre_floor_installation_intact() {
    let fixture = Fixture::new();
    let old = Fixture::new();
    old.write_release("v0.62.0", false, true);
    let store = fixture.store();
    {
        let guard = store.lock_mutation().unwrap();
        let stage = guard.stage_generation("v0.62.0-0001").unwrap();
        let dir = stage.path();
        write_versioned_executable(&dir.join("rstack"), "rstack", "0.62.0");
        fs::copy(
            old.assets
                .join("registry-stack-v0.62.0-release-manifest.json"),
            dir.join("manifest.json"),
        )
        .unwrap();
        fs::copy(old.checksums, dir.join("SHA256SUMS")).unwrap();
        fs::write(
            dir.join("selection.json"),
            json!({
                "schema_version": "registry-stack.install-selection.v1",
                "release": "v0.62.0", "platform": target_platform(), "components": []
            })
            .to_string(),
        )
        .unwrap();
        let generation = stage.publish_preverified().unwrap();
        guard.ensure_public_link().unwrap();
        guard.activate(&generation).unwrap();
    }
    let message = bootstrap(fixture.bootstrap_options(&[])).unwrap_err();
    for phrase in [
        "v0.62.0",
        "cannot replace",
        "Nothing was changed",
        &format!("bash rstack-{}-install.sh", current_release()),
        "--install-root",
        "--bin-dir",
    ] {
        assert!(message.contains(phrase), "{message}");
    }
    for dry_run in [true, false] {
        let error = update(&fixture.manager_options(), &current_release(), dry_run).unwrap_err();
        assert_eq!(error.message, message);
    }
    assert_eq!(fixture.active_name(), "v0.62.0-0001");
    assert_eq!(fs::read_dir(store.generations_dir()).unwrap().count(), 1);
}

#[test]
fn bootstrap_refuses_to_replace_a_newer_selected_release() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let original_checksums = fs::read(&fixture.checksums).unwrap();
    let target_release = next_release();
    fixture.write_release(&target_release, false, true);
    update(&fixture.manager_options(), &target_release, false).unwrap();
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);
    let generation_count = fs::read_dir(fixture.store().generations_dir())
        .unwrap()
        .count();
    fs::write(&fixture.checksums, original_checksums).unwrap();

    let error = bootstrap(fixture.bootstrap_options(&["evidence"])).unwrap_err();

    assert!(error.contains("downgrade"), "unexpected error: {error}");
    let current = fixture.store().acquire_current().unwrap();
    assert_eq!(current.generation().name(), before_name);
    assert_eq!(
        read_selection(current.path()).unwrap().release,
        target_release
    );
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        generation_count
    );
}

#[test]
fn corrupt_target_payload_preserves_current_release() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.store().acquire_current().unwrap();
    let before_name = before.generation().name().to_owned();
    drop(before);
    let target_release = next_release();
    fixture.write_release(&target_release, false, true);
    fs::write(
        fixture.assets.join(asset_name_for(
            "evidencectl",
            &target_release,
            target_platform(),
        )),
        "corrupt",
    )
    .unwrap();

    let error = update(&fixture.manager_options(), &target_release, false).unwrap_err();

    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(
        error.message.contains("does not match"),
        "unexpected error: {error}"
    );
    assert_eq!(
        fixture
            .store()
            .acquire_current()
            .unwrap()
            .generation()
            .name(),
        before_name
    );
}

#[test]
fn update_dry_run_and_default_reports_serialize_dry_run_and_preserve_generation() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let before = fixture.active_name();
    let (current, target) = (current_release(), next_release());
    fixture.write_release(&target, true, true);

    let update_json = |release: &str, dry_run: bool| {
        let report = update(&fixture.manager_options(), release, dry_run).unwrap();
        serde_json::to_value(&report).unwrap()
    };
    let check_report = |r: &serde_json::Value, dry_run: bool, activated: bool, generation| {
        assert_eq!(r["schema_version"], "registry.rstack.update.v1");
        assert_eq!(r["generation"], generation);
        assert_eq!(r["dryRun"], json!(dry_run));
        assert_eq!(r["activated"], json!(activated));
        assert!(r.get("preview").is_none(), "{r}");
        assert_eq!(r["publisher"], "checked");
        assert!(r["signed_at"].is_string(), "{r}");
        assert_eq!(r["warnings"], json!([]));
    };

    let dry_run = update_json(&target, true);
    check_report(&dry_run, true, false, json!(null));
    assert_eq!(dry_run["current_release"], current);
    assert_eq!(dry_run["target_release"], target);
    assert_eq!(dry_run["components"], json!(["breg", "evidence"]));
    assert_eq!(dry_run["added_components"], json!(["breg"]));
    assert!(dry_run["download_bytes"].as_u64().unwrap() > 0);

    let refused = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .arg("--install-root")
        .arg(&fixture.install_root)
        .arg("--bin-dir")
        .arg(&fixture.bin_dir)
        .arg("--asset-dir")
        .arg(&fixture.assets)
        .args(["--format", "json", "update", "--release", "v0.43.0"])
        .arg("--dry-run")
        .output()
        .unwrap();
    assert_eq!(refused.status.code(), Some(1), "{refused:?}");
    assert!(refused.stderr.is_empty(), "{refused:?}");
    let refused: serde_json::Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(refused["error"]["class"], "domain");
    assert!(
        refused["error"]["message"]
            .as_str()
            .unwrap()
            .contains("downgrade"),
        "{refused}"
    );
    assert_eq!(fixture.active_name(), before);
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        1
    );

    let applied = update_json(&target, false);
    let active = fixture.active_name();
    assert_ne!(active, before);
    check_report(&applied, false, true, json!(active));

    for (is_dry_run, gen_value) in [(false, json!(active)), (true, json!(null))] {
        let r = update_json(&target, is_dry_run);
        check_report(&r, is_dry_run, false, gen_value);
        assert_eq!(r["download_bytes"], json!(0));
    }

    let manifest = format!("registry-stack-{target}-release-manifest.json");
    fs::write(fixture.assets.join(manifest), b"corrupt").unwrap();
    let error = update(&fixture.manager_options(), &target, true).unwrap_err();
    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(error.message.contains("checksum mismatch"), "{error}");
    assert_eq!(fixture.active_name(), active);
}

#[test]
fn first_installation_without_a_bundle_is_reported_as_not_checked() {
    let fixture = Fixture::new();
    let mut options = fixture.bootstrap_options(&["evidence"]);
    options.checksum_bundle = None;

    let report = serde_json::to_value(bootstrap(options).unwrap()).unwrap();

    assert_eq!(report["publisher"], "not-checked");
    assert_eq!(report["signed_at"], json!(null));
    assert_eq!(report["warnings"], json!([]));
}

#[test]
fn first_installation_from_the_network_needs_the_bundle() {
    let fixture = Fixture::new();
    let mut options = fixture.bootstrap_options(&[]);
    options.checksum_bundle = None;
    options.asset_dir = None;

    let error = bootstrap(options).unwrap_err();

    assert!(
        error.contains(&bundle_name(&current_release()))
            && error.contains("missing from the release page. Nothing was changed."),
        "{error}"
    );
    assert!(!fixture.install_root.exists() && !fixture.bin_dir.exists());
}

#[test]
fn first_installation_with_a_wrong_bundle_changes_nothing() {
    let fixture = Fixture::new();
    fs::write(fixture.bundle(&current_release()), "wrong").unwrap();

    let error = bootstrap(fixture.bootstrap_options(&["evidence"])).unwrap_err();

    assert!(
        error.contains("cannot confirm who published") && error.contains("invented reason"),
        "{error}"
    );
    // The installer of this release is the one that runs.
    assert!(!error.contains("install.sh"), "{error}");
    assert!(!fixture.install_root.exists() && !fixture.bin_dir.exists());
}

#[test]
fn installer_over_an_installation_needs_a_good_bundle() {
    let fixture = Fixture::new();
    let first = fixture.bootstrap(&["evidence"]);
    assert_eq!(first.publisher.publisher, "checked");
    assert_eq!(
        fixture.saved_bundle(),
        fs::read(fixture.bundle(&current_release())).unwrap()
    );
    let before = fixture.active_name();

    let mut options = fixture.bootstrap_options(&["evidence"]);
    options.checksum_bundle = None;
    let error = bootstrap(options).unwrap_err();
    assert!(
        error.contains(&format!("missing from {}", fixture.assets.display())),
        "{error}"
    );
    assert_eq!(fixture.active_name(), before);

    let good = fs::read(fixture.bundle(&current_release())).unwrap();
    fs::write(fixture.bundle(&current_release()), "wrong").unwrap();
    let error = bootstrap(fixture.bootstrap_options(&["evidence"])).unwrap_err();
    assert!(error.contains("cannot confirm who published"), "{error}");
    assert_eq!(fixture.active_name(), before);

    fs::write(fixture.bundle(&current_release()), good).unwrap();
    fixture.bootstrap(&["evidence"]);
    assert_ne!(fixture.active_name(), before);
}

#[test]
fn update_saves_the_bundle_and_later_changes_keep_it() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let target = next_release();
    fixture.write_release(&target, false, true);
    let bundle = fs::read(fixture.bundle(&target)).unwrap();
    update(&fixture.manager_options(), &target, false).unwrap();
    assert_eq!(fixture.saved_bundle(), bundle);

    // The saved pair is enough, so the published bundle is not read again.
    fs::remove_file(fixture.bundle(&target)).unwrap();
    install(fixture.manager_options(), vec!["breg".into()], false).unwrap();
    assert_eq!(fixture.saved_bundle(), bundle);
    uninstall(fixture.manager_options(), vec!["breg".into()]).unwrap();
    assert_eq!(fixture.saved_bundle(), bundle);
}

#[test]
fn install_replaces_a_saved_bundle_that_the_check_cannot_confirm() {
    let fixture = Fixture::new();
    let published = fixture.bundle(&current_release());
    let good = fs::read(&published).unwrap();
    fs::write(&published, "wrong").unwrap();
    let mut accepting = fixture.bootstrap_options(&["evidence"]);
    accepting.check_publisher = |_, _| Ok(Timestamp::now());
    bootstrap(accepting).unwrap();
    assert_eq!(fixture.saved_bundle(), b"wrong");
    let before = fixture.active_name();

    // No other bundle changes what the clock says, or who signed the saved
    // one, so none is looked for.
    fs::remove_file(&published).unwrap();
    let mut options = fixture.manager_options();
    options.check_publisher = |_, _| {
        let now = Timestamp::now();
        let signed = now + SignedDuration::from_hours(48);
        Err(Refusal::Clock { now, signed })
    };
    let error = install(options.clone(), vec!["breg".into()], false).unwrap_err();
    assert!(
        error.message.contains("This server's clock says"),
        "{error}"
    );
    options.check_publisher = |_, _| Err(Refusal::OtherJob);
    let error = install(options.clone(), vec!["breg".into()], false).unwrap_err();
    assert!(
        error
            .message
            .contains("is signed, but not by the job that signs our releases"),
        "{error}"
    );
    assert_eq!(fixture.active_name(), before);

    fs::write(&published, &good).unwrap();
    options.check_publisher = check_invented;
    let report = install(options, vec!["breg".into()], false).unwrap();
    assert_eq!(report.components, ["breg", "evidence"]);
    assert_eq!(report.publisher.publisher, "checked");
    assert_eq!(fixture.saved_bundle(), good);
}

#[test]
fn refusals_name_the_installed_components_and_change_nothing() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["casework", "evidence"]);
    let before = fixture.active_name();
    let target = next_release();
    fixture.write_release(&target, false, true);
    fs::write(fixture.bundle(&target), "wrong").unwrap();

    let error = update(&fixture.manager_options(), &target, false).unwrap_err();
    assert_eq!(error.class, ManagerErrorClass::Operational);
    assert!(
        error.message.contains(&format!(
            "bash rstack-{target}-install.sh --asset-dir DIR breg casework evidence \
             --install-root {} --bin-dir {}",
            fixture.install_root.display(),
            fixture.bin_dir.display()
        )),
        "{error}"
    );

    let mut options = fixture.manager_options();
    options.check_publisher = |_, _| Err(Refusal::OtherJob);
    for error in [
        update(&options, &target, false).unwrap_err(),
        update(&options, &target, true).unwrap_err(),
        install(options.clone(), vec!["render".into()], false).unwrap_err(),
    ] {
        assert!(
            error
                .message
                .contains("is signed, but not by the job that signs our releases"),
            "{error}"
        );
    }

    options.check_publisher = |_, _| {
        let now = Timestamp::now();
        let signed = now + SignedDuration::from_hours(48);
        Err(Refusal::Clock { now, signed })
    };
    let error = update(&options, &target, false).unwrap_err();
    assert!(
        error.message.contains("This server's clock says"),
        "{error}"
    );

    assert_eq!(fixture.active_name(), before);
    assert_eq!(
        fs::read_dir(fixture.store().generations_dir())
            .unwrap()
            .count(),
        1
    );
}

#[test]
fn an_old_release_is_installed_with_a_warning() {
    let fixture = Fixture::new();
    fixture.bootstrap(&["evidence"]);
    let target = next_release();
    fixture.write_release(&target, false, true);
    let mut options = fixture.manager_options();
    options.check_publisher =
        |_, _| Ok(Timestamp::now() - SignedDuration::from_hours(24 * 241 + 1));

    let report = update(&options, &target, false).unwrap();

    assert!(report.activated);
    assert_eq!(report.publisher.warnings.len(), 1);
    assert!(
        report.publisher.warnings[0]
            .starts_with("This release is 241 days old, if this server's clock is right. "),
        "{:?}",
        report.publisher.warnings
    );
}
