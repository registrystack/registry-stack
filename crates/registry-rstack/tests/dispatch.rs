use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const CURRENT_VERSION: &str = env!("CARGO_PKG_VERSION");

fn current_release() -> String {
    format!("v{CURRENT_VERSION}")
}

fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn platform() -> &'static str {
    match (std::env::consts::OS, std::env::consts::ARCH) {
        ("linux", "x86_64") => "linux-amd64",
        ("linux", "aarch64") => "linux-arm64",
        ("macos", "aarch64") => "macos-arm64",
        other => panic!("unsupported test platform: {other:?}"),
    }
}

fn write_release_launcher(path: &Path) {
    let executable = env!("CARGO_BIN_EXE_rstack").replace('\'', "'\"'\"'");
    let script = format!(
        "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"${{1:-}}\" == --version ]]; then printf 'rstack {CURRENT_VERSION}\\n'; exit 0; fi\n# macOS drops DYLD_* across this system-shell hop. A build that unifies rstack with the product tools (the workspace test run) links the AWS-LC FIPS library, so restore the directory the build preparation exports under another name.\nif [[ -n \"${{REGISTRY_CARGO_RUNTIME_LIBRARY_PATH:-}}\" ]]; then export DYLD_FALLBACK_LIBRARY_PATH=\"$REGISTRY_CARGO_RUNTIME_LIBRARY_PATH\"; fi\nexec '{executable}' \"$@\"\n"
    );
    fs::write(path, script).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn fixture(directory: &Path, product: &str) -> (PathBuf, PathBuf, PathBuf) {
    let release = current_release();
    let platform = platform();
    let archived = platform == "macos-arm64";
    let suffix = if archived { ".tar.gz" } else { "" };
    let launcher_name = format!("rstack-{release}-{platform}{suffix}");
    let tool_name = format!("{product}ctl-{release}-{platform}{suffix}");
    let launcher = directory.join(&launcher_name);
    let tool = directory.join(&tool_name);
    let script = format!("#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"${{1:-}}\" == '--version' ]]; then printf '{product}ctl {CURRENT_VERSION}\\n'; exit 0; fi\nif [[ \"${{1:-}}\" == 'hold' ]]; then printf 'ready\\n'; sleep 5; exit 0; fi\nprintf 'generation:%s\\n' \"${{RSTACK_GENERATION_DIR:-}}\"\nprintf 'release:%s\\n' \"${{RSTACK_RELEASE_TAG:-}}\"\nprintf 'selected-evidencectl:%s\\n' \"${{RSTACK_EVIDENCECTL_BIN:-}}\"\nprintf 'selected-bregctl:%s\\n' \"${{RSTACK_BREGCTL_BIN:-}}\"\nprintf 'cwd:%s\\n' \"$PWD\"\nprintf 'arg:%s\\n' \"$@\"\nexit 7\n");
    if archived {
        let launcher_binary = format!("rstack-{release}-macos-arm64");
        let tool_binary = format!("{product}ctl-{release}-macos-arm64");
        for (asset, binary, executable) in [
            (&launcher, launcher_binary.as_str(), None),
            (&tool, tool_binary.as_str(), Some(script.as_bytes())),
        ] {
            let contents = directory.join(binary);
            fs::create_dir(&contents).unwrap();
            let target = contents.join(binary);
            if let Some(bytes) = executable {
                fs::write(&target, bytes).unwrap();
                fs::set_permissions(&target, fs::Permissions::from_mode(0o755)).unwrap();
            } else {
                write_release_launcher(&target);
            }
            fs::write(contents.join("THIRD_PARTY_NOTICES"), "fixture\n").unwrap();
            let mut entries = vec![binary, "THIRD_PARTY_NOTICES"];
            if executable.is_some() {
                fs::write(contents.join("libaws_lc_fips_test.dylib"), "fixture\n").unwrap();
                entries.push("libaws_lc_fips_test.dylib");
            }
            let output = Command::new("tar")
                .arg("-czf")
                .arg(asset)
                .arg("-C")
                .arg(&contents)
                .args(entries)
                .output()
                .unwrap();
            assert!(output.status.success(), "{output:?}");
        }
    } else {
        write_release_launcher(&launcher);
        fs::write(&tool, script.as_bytes()).unwrap();
        fs::set_permissions(&tool, fs::Permissions::from_mode(0o755)).unwrap();
    }
    let launcher_bytes = fs::read(&launcher).unwrap();
    let tool_bytes = fs::read(&tool).unwrap();
    let manifest_name = format!("registry-stack-{release}-release-manifest.json");
    let manifest_path = directory.join(&manifest_name);
    let manifest = json!({
        "schema_version": "registry-stack.release-candidate.v2",
        "repository": "registrystack/registry-stack",
        "release": {"tag":release.as_str(),"version":CURRENT_VERSION,"source_sha":"a".repeat(40),"release_id":"test"},
        "payloads": [
            {"name":launcher_name,"kind":"binary","size":launcher_bytes.len(),"sha256":digest(&launcher_bytes)},
            {"name":tool_name,"kind":"binary","size":tool_bytes.len(),"sha256":digest(&tool_bytes)}
        ],
        "components": {
            "schema_version":"registry-stack.components.v1",
            "release":release.as_str(),
            "launcher":{(platform):{"name":launcher_name,"size":launcher_bytes.len(),"sha256":digest(&launcher_bytes)}},
            "components":{(product):{
                "entrypoint":format!("{product}ctl"),"dependencies":[],
                "platforms":{(platform):{
                    "assets":[{"name":tool_name,"size":tool_bytes.len(),"sha256":digest(&tool_bytes)}],
                    "capabilities":{"tooling":true}
                }}
            }}
        }
    });
    let manifest_bytes = serde_json::to_vec(&manifest).unwrap();
    fs::write(&manifest_path, &manifest_bytes).unwrap();
    let checksums = directory.join("SHA256SUMS");
    fs::write(
        &checksums,
        format!(
            "{}  {launcher_name}\n{}  {tool_name}\n{}  {manifest_name}\n",
            digest(&launcher_bytes),
            digest(&tool_bytes),
            digest(&manifest_bytes)
        ),
    )
    .unwrap();
    (manifest_path, checksums, launcher)
}

fn install_product(directory: &Path, product: &str) -> (PathBuf, PathBuf) {
    let assets = directory.join("assets");
    fs::create_dir(&assets).unwrap();
    let (manifest, checksums, launcher) = fixture(&assets, product);
    let root = directory.join("lib");
    let bin = directory.join("bin");
    let installed = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["bootstrap", "--release-manifest"])
        .arg(manifest)
        .arg("--checksum-file")
        .arg(checksums)
        .arg("--launcher-asset")
        .arg(launcher)
        .arg("--asset-dir")
        .arg(&assets)
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .arg(product)
        .output()
        .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    (root, bin)
}

fn installed_command(bin: &Path, root: &Path) -> Command {
    let mut command = Command::new(bin.join("rstack"));
    command
        .arg("--install-root")
        .arg(root)
        .arg("--bin-dir")
        .arg(bin);
    command
}

#[test]
fn junit_is_forwarded_to_breg_test_casework_test_and_the_two_evidence_commands() {
    for (product, action) in [
        ("breg", &["test"][..]),
        ("casework", &["test"][..]),
        ("evidence", &["test"][..]),
        ("evidence", &["fixtures", "run"][..]),
    ] {
        let scratch = tempfile::tempdir().unwrap();
        let (root, bin) = install_product(scratch.path(), product);
        for arguments in [
            [&["--format", "junit", product][..], action, &["project"]].concat(),
            [&[product, "--format=junit"][..], action, &["project"]].concat(),
            [&[product][..], action, &["project", "--format", "junit"]].concat(),
        ] {
            let output = installed_command(&bin, &root)
                .args(&arguments)
                .output()
                .unwrap();
            assert_eq!(output.status.code(), Some(7), "{arguments:?}: {output:?}");
            assert!(output.stderr.is_empty(), "{arguments:?}: {output:?}");
            let stdout = String::from_utf8(output.stdout).unwrap();
            let forwarded: Vec<_> = stdout
                .lines()
                .filter_map(|line| line.strip_prefix("arg:"))
                .collect();
            assert_eq!(
                forwarded,
                [action, &["project", "--format", "junit"]].concat(),
                "{arguments:?}"
            );
        }
    }
}

#[test]
fn evidence_junit_format_reaches_only_the_supported_commands() {
    let scratch = tempfile::tempdir().unwrap();
    let (root, bin) = install_product(scratch.path(), "evidence");

    for arguments in [
        &["--format", "junit", "evidence", "test", "project"][..],
        &["evidence", "test", "project", "--format", "junit"][..],
        &["evidence", "fixtures", "run", "project", "--format=junit"][..],
    ] {
        let output = installed_command(&bin, &root)
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(7), "{arguments:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        assert!(stdout.contains("arg:--format\narg:junit\n"), "{stdout}");
        assert!(!stdout.contains("arg:human\n"), "{stdout}");
    }

    for arguments in [
        &["breg", "check", "project"][..],
        &["casework", "check", "project"][..],
        &["evidence", "check", "project"][..],
        &["components", "list"][..],
        &["render", "validate"][..],
    ] {
        let refusal = installed_command(&bin, &root)
            .args(arguments)
            .args(["--format", "junit"])
            .output()
            .unwrap();
        assert_eq!(refusal.status.code(), Some(2), "{arguments:?}: {refusal:?}");
        assert!(refusal.stdout.is_empty(), "{arguments:?}: {refusal:?}");
        assert_eq!(
            String::from_utf8(refusal.stderr).unwrap(),
            "rstack: --format junit is supported only by breg test, casework test, evidence test and evidence fixtures run\n"
        );
    }

    let duplicate = installed_command(&bin, &root)
        .args([
            "--format", "human", "evidence", "test", "project", "--format", "junit",
        ])
        .output()
        .unwrap();
    assert_eq!(duplicate.status.code(), Some(2), "{duplicate:?}");
    assert!(duplicate.stdout.is_empty(), "{duplicate:?}");
    assert_eq!(
        duplicate.stderr,
        b"rstack: --format may be supplied only once\n"
    );
}

#[test]
fn evidence_runtime_help_dispatches_after_the_opaque_runtime_leaf() {
    let scratch = tempfile::tempdir().unwrap();
    let (root, bin) = install_product(scratch.path(), "evidence");

    let wrapper_help = installed_command(&bin, &root)
        .args(["evidence", "runtime", "--help"])
        .output()
        .unwrap();
    assert!(wrapper_help.status.success(), "{wrapper_help:?}");
    assert!(
        String::from_utf8_lossy(&wrapper_help.stdout).contains("rstack evidence runtime"),
        "{wrapper_help:?}"
    );
    assert!(
        String::from_utf8_lossy(&wrapper_help.stdout).contains("runtime -- --help"),
        "{wrapper_help:?}"
    );

    let native_help = installed_command(&bin, &root)
        .args(["evidence", "runtime", "check", "--help"])
        .output()
        .unwrap();
    assert_eq!(native_help.status.code(), Some(7), "{native_help:?}");
    let stdout = String::from_utf8_lossy(&native_help.stdout);
    for argument in ["runtime", "check", "--help"] {
        assert!(stdout.contains(&format!("arg:{argument}\n")), "{stdout}");
    }
}

#[test]
fn evidence_runtime_global_format_placements_reach_the_same_native_command() {
    let scratch = tempfile::tempdir().unwrap();
    let (root, bin) = install_product(scratch.path(), "evidence");

    for arguments in [
        &[
            "--format",
            "json",
            "evidence",
            "runtime",
            "check",
            "--runtime-config",
            "runtime.yaml",
        ][..],
        &[
            "evidence",
            "--format",
            "json",
            "runtime",
            "check",
            "--runtime-config",
            "runtime.yaml",
        ][..],
        &[
            "evidence",
            "runtime",
            "--format",
            "json",
            "check",
            "--runtime-config",
            "runtime.yaml",
        ][..],
    ] {
        let output = installed_command(&bin, &root)
            .args(arguments)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(7), "{arguments:?}: {output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let forwarded: Vec<_> = stdout
            .lines()
            .filter_map(|line| line.strip_prefix("arg:"))
            .collect();
        assert_eq!(&forwarded[..2], ["runtime", "check"], "{arguments:?}");
        assert_eq!(
            forwarded
                .windows(2)
                .filter(|pair| *pair == ["--format", "json"])
                .count(),
            1,
            "{arguments:?}: {forwarded:?}"
        );
        let runtime_config = forwarded
            .windows(2)
            .position(|pair| pair == ["--runtime-config", "runtime.yaml"])
            .unwrap_or_else(|| panic!("{arguments:?}: {forwarded:?}"));
        let format = forwarded
            .windows(2)
            .position(|pair| pair == ["--format", "json"])
            .unwrap();
        assert!(format >= 2, "{arguments:?}: {forwarded:?}");
        assert!(runtime_config >= 2, "{arguments:?}: {forwarded:?}");
    }
}

#[test]
fn old_invocation_keeps_its_generation_while_new_one_activates() {
    let scratch = tempfile::tempdir().unwrap();
    let assets = scratch.path().join("assets");
    fs::create_dir(&assets).unwrap();
    let (manifest, checksums, launcher) = fixture(&assets, "evidence");
    let root = scratch.path().join("lib");
    let bin = scratch.path().join("bin");
    let bootstrap = || {
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .args(["bootstrap", "--release-manifest"])
            .arg(&manifest)
            .arg("--checksum-file")
            .arg(&checksums)
            .arg("--launcher-asset")
            .arg(&launcher)
            .arg("--asset-dir")
            .arg(&assets)
            .arg("--install-root")
            .arg(&root)
            .arg("--bin-dir")
            .arg(&bin)
            .arg("evidence")
            .output()
            .unwrap()
    };
    let first = bootstrap();
    assert!(first.status.success(), "{first:?}");
    let old_target = fs::read_link(root.join("current")).unwrap();
    let old_name = old_target.file_name().unwrap().to_str().unwrap().to_owned();
    let mut child = Command::new(bin.join("rstack"))
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .args(["evidence", "hold"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut ready = String::new();
    BufReader::new(child.stdout.take().unwrap())
        .read_line(&mut ready)
        .unwrap();
    assert_eq!(ready, "ready\n");
    let second = bootstrap();
    assert_eq!(second.status.code(), Some(3), "{second:?}");
    assert!(
        String::from_utf8_lossy(&second.stderr).contains("Nothing was changed."),
        "{second:?}"
    );
    assert_eq!(fs::read_link(root.join("current")).unwrap(), old_target);
    // Nobody can sign this invented release, so the library activates it.
    let bundle = scratch.path().join("bundle");
    fs::write(&bundle, "invented").unwrap();
    registry_rstack::install::bootstrap(registry_rstack::install::BootstrapOptions {
        release_manifest: manifest.clone(),
        checksum_file: checksums.clone(),
        checksum_bundle: Some(bundle),
        launcher_asset: launcher.clone(),
        asset_dir: Some(assets.clone()),
        install_root: root.clone(),
        bin_dir: bin.clone(),
        components: vec!["evidence".into()],
        all: false,
        check_publisher: |_, _| Ok(jiff::Timestamp::now()),
    })
    .unwrap();
    assert_ne!(fs::read_link(root.join("current")).unwrap(), old_target);
    let store = registry_rstack::store::GenerationStore::new(&root, &bin);
    let mutation = store.lock_mutation().unwrap();
    let report = mutation.cleanup().unwrap();
    assert_eq!(
        report.reason_for(&old_name),
        Some(registry_rstack::store::PreserveReason::InUse)
    );
    drop(mutation);
    assert!(child.wait().unwrap().success());
    let report = store.lock_mutation().unwrap().cleanup().unwrap();
    assert!(report.removed.contains(&old_name));
}

#[test]
fn selected_product_preserves_arguments_directory_and_exit_status() {
    let scratch = if let Ok(target) = std::env::var("CARGO_TARGET_DIR") {
        tempfile::tempdir_in(target).unwrap()
    } else {
        tempfile::tempdir().unwrap()
    };
    let assets = scratch.path().join("assets");
    fs::create_dir(&assets).unwrap();
    let (manifest, checksums, launcher) = fixture(&assets, "evidence");
    let root = scratch.path().join("lib");
    let bin = scratch.path().join("bin");
    let installed = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["bootstrap", "--release-manifest"])
        .arg(manifest)
        .arg("--checksum-file")
        .arg(checksums)
        .arg("--launcher-asset")
        .arg(launcher)
        .arg("--asset-dir")
        .arg(&assets)
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .arg("evidence")
        .output()
        .unwrap();
    assert!(installed.status.success(), "{installed:?}");
    let listed = Command::new(bin.join("rstack"))
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .args(["components", "list", "--format", "json"])
        .output()
        .unwrap();
    assert!(listed.status.success(), "{listed:?}");
    let listing: serde_json::Value = serde_json::from_slice(&listed.stdout).unwrap();
    assert_eq!(listing["schema_version"], "registry.rstack.components.v1");
    assert_eq!(listing["release"], current_release());
    let components = listing["components"].as_array().unwrap();
    assert_eq!(components.len(), 13);
    let session = components
        .iter()
        .find(|component| component["name"] == "session")
        .unwrap();
    assert_eq!(session["installed"], false);
    assert_eq!(session["available"], false);
    assert!(session["path"].is_null());
    let evidence = components
        .iter()
        .find(|component| component["name"] == "evidence")
        .unwrap();
    assert_eq!(evidence["installed"], true);
    assert_eq!(evidence["available"], true);
    assert_eq!(evidence["version"], CURRENT_VERSION);
    assert!(evidence["path"]
        .as_str()
        .unwrap()
        .ends_with("/components/evidence/evidencectl/evidencectl"));
    let coordinator = components
        .iter()
        .find(|component| component["name"] == "coordinator")
        .unwrap();
    assert_eq!(coordinator["installed"], false);
    assert_eq!(coordinator["available"], false);
    assert!(coordinator["version"].is_null());
    assert!(coordinator["path"].is_null());

    let human = Command::new(bin.join("rstack"))
        .arg("--install-root")
        .arg(&root)
        .arg("--bin-dir")
        .arg(&bin)
        .args(["components", "list"])
        .output()
        .unwrap();
    assert!(human.status.success(), "{human:?}");
    let human = String::from_utf8(human.stdout).unwrap();
    assert!(human.contains(&format!(
        "evidence: installed, version {CURRENT_VERSION}, path "
    )));
    assert!(human.contains("coordinator: unavailable, version unavailable, path none"));
    let output = Command::new(bin.join("rstack"))
        .args([
            "--install-root",
            root.to_str().unwrap(),
            "--bin-dir",
            bin.to_str().unwrap(),
            "evidence",
            "check",
            "a b",
            "--format",
            "json",
        ])
        .current_dir(scratch.path())
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    let current = root.join("current").canonicalize().unwrap();
    assert!(stdout.contains(&format!("generation:{}\n", current.display())));
    assert!(stdout.contains(&format!("release:{}\n", current_release())));
    assert!(stdout.contains(&format!(
        "selected-evidencectl:{}\n",
        current
            .join("components/evidence/evidencectl/evidencectl")
            .display()
    )));
    assert!(stdout.contains("selected-bregctl:\n"));
    assert!(
        stdout.contains(&format!(
            "cwd:{}\n",
            scratch.path().canonicalize().unwrap().display()
        )),
        "{stdout}"
    );
    assert!(
        stdout.ends_with("arg:check\narg:a b\narg:--format\narg:json\n"),
        "{stdout}"
    );

    let delimited = Command::new(bin.join("rstack"))
        .args([
            "--install-root",
            root.to_str().unwrap(),
            "--bin-dir",
            bin.to_str().unwrap(),
            "--format",
            "json",
            "evidence",
            "check",
            "--",
            "literal",
        ])
        .output()
        .unwrap();
    assert_eq!(delimited.status.code(), Some(7), "{delimited:?}");
    let stdout = String::from_utf8(delimited.stdout).unwrap();
    assert!(
        stdout.ends_with("arg:check\narg:--format\narg:json\narg:--\narg:literal\n"),
        "{stdout}"
    );
}
