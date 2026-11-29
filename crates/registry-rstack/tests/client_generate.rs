// SPDX-License-Identifier: Apache-2.0

use registry_rstack::{install, GenerationStore};
use serde_json::json;
use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::process::{Command, Output};

const PACKAGE: &str = "application/node_modules/@registrystack/client";
const VALID_PACKAGE: &str =
    r#"{"name":"@registrystack/client","bin":{"registry-generate":"./registry-generate.js"}}"#;

fn generate(node: bool, manifest: Option<&str>, help: bool) -> Output {
    invoke(node, manifest, help, |_| {}, |_| {})
}

fn invoke(
    node: bool,
    manifest: Option<&str>,
    help: bool,
    prepare: impl FnOnce(&Path),
    configure: impl FnOnce(&mut Command),
) -> Output {
    let project = tempfile::tempdir().unwrap();
    let bin = project.path().join("path-bin");
    fs::create_dir(&bin).unwrap();
    if node {
        symlink("/bin/sh", bin.join("node")).unwrap();
    }
    let decoy = bin.join("registry-generate");
    fs::write(&decoy, "#!/bin/sh\nexit 9").unwrap();
    fs::set_permissions(&decoy, fs::Permissions::from_mode(0o755)).unwrap();
    if let Some(manifest) = manifest {
        let modules = project.path().join("application/node_modules");
        let real_package = modules.join(".pnpm/client/node_modules/@registrystack/client");
        fs::create_dir_all(&real_package).unwrap();
        fs::create_dir(modules.join("@registrystack")).unwrap();
        symlink(&real_package, project.path().join(PACKAGE)).unwrap();
        fs::create_dir(modules.join(".bin")).unwrap();
        fs::write(modules.join(".bin/registry-generate"), "#!/bin/sh\nexit 8").unwrap();
        fs::write(real_package.join("package.json"), manifest).unwrap();
        fs::write(
            real_package.join("registry-generate.js"),
            r#"printf '%s\n' "${RSTACK_BREGCTL_BIN-<unset>}" "${RSTACK_ADAPTERCTL_BIN-<unset>}" "${RSTACK_GENERATION_DIR-<unset>}" "$@"; exit 7"#,
        )
        .unwrap();
        symlink(&decoy, real_package.join("escaped.js")).unwrap();
        fs::write(real_package.join("../outside.js"), "exit 10").unwrap();
    }
    prepare(project.path());
    let bregctl = bin.join("bregctl");
    fs::write(&bregctl, "").unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command
        .current_dir(project.path())
        .env("PATH", &bin)
        .env("RSTACK_BREGCTL_BIN", &bregctl)
        .arg("--install-root")
        .arg(project.path().join("install"))
        .arg("--bin-dir")
        .arg(&bin)
        .args(["client", "generate"]);
    if help {
        command.arg("--help");
    } else {
        command.args([
            "--register",
            "first=register one",
            "--register",
            "second=register-two",
            "--author-profile",
            "first=-writer profile",
            "--route-prefix",
            "first=/first route",
            "--products=-documents,casework with space",
        ]);
    }
    configure(&mut command);
    if !help && !command.get_args().any(|arg| arg == "--output") {
        command.args(["--output", "application/src/generated/service.ts"]);
    }
    command.output().unwrap()
}

#[test]
fn forwards_to_the_local_generator_from_a_nested_output_path() {
    let output = generate(true, Some(VALID_PACKAGE), false);
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(stdout
        .lines()
        .next()
        .unwrap()
        .ends_with("/path-bin/bregctl"));
    assert_eq!(
        stdout.lines().skip(3).collect::<Vec<_>>(),
        [
            "--register",
            "first=register one",
            "--register",
            "second=register-two",
            "--author-profile",
            "first=-writer profile",
            "--route-prefix",
            "first=/first route",
            "--products",
            "-documents,casework with space",
            "--output",
            "application/src/generated/service.ts",
        ]
    );
}

#[test]
fn names_each_missing_prerequisite_and_the_install_command() {
    for (node, generator, code) in [
        (false, Some(VALID_PACKAGE), "rstack.client.node-missing"),
        (true, None, "rstack.client.generator-missing"),
    ] {
        let output = generate(node, generator, false);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(code), "{stderr}");
        assert!(
            stderr.contains("npm install @registrystack/client in the application project"),
            "{stderr}"
        );
    }
}

#[test]
fn help_works_without_node_or_the_generator() {
    let output = generate(false, None, true);
    assert!(output.status.success(), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    for option in [
        "--register",
        "--author-profile",
        "--route-prefix",
        "--products",
        "--output",
        "RSTACK_BREGCTL_BIN",
    ] {
        assert!(stdout.contains(option), "{stdout}");
    }
}

#[test]
fn refuses_wrong_package_and_escaping_bins() {
    for manifest in [
        VALID_PACKAGE.replace("@registrystack/client", "another-package"),
        VALID_PACKAGE.replace("./registry-generate.js", "../outside.js"),
        VALID_PACKAGE.replace("./registry-generate.js", "./escaped.js"),
    ] {
        let output = generate(true, Some(&manifest), false);
        assert_eq!(output.status.code(), Some(1), "{output:?}");
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains("rstack.client.generator-missing"),
            "{stderr}"
        );
    }
}

#[test]
fn does_not_lookup_from_the_working_directory() {
    let output = invoke(
        true,
        Some(VALID_PACKAGE),
        false,
        |root| {
            fs::create_dir(root.join("elsewhere")).unwrap();
        },
        |command| {
            let root = command.get_current_dir().unwrap().to_owned();
            command.current_dir(root.join("application"));
            command
                .arg("--output")
                .arg(root.join("elsewhere/service.ts"));
        },
    );
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("rstack.client.generator-missing"),
        "{stderr}"
    );
}

fn activate_release(root: &Path, tools: &[(&str, &str, &str)]) {
    let store = GenerationStore::new(root.join("install"), root.join("path-bin"));
    let mutation = store.lock_mutation().unwrap();
    let stage = mutation.stage_generation("v0.49.0-test").unwrap();
    let path = stage.path();
    fs::copy(env!("CARGO_BIN_EXE_rstack"), path.join("rstack")).unwrap();
    fs::create_dir(path.join("components")).unwrap();
    let platform = install::platform().unwrap();
    let suffix = if platform == "macos-arm64" {
        ".tar.gz"
    } else {
        ""
    };
    let mut components = json!({});
    let mut payloads = Vec::new();
    let mut selected = Vec::new();
    for &(component, binary, contents) in tools {
        let asset = json!({
            "name": format!("{binary}-v0.49.0-{platform}{suffix}"),
            "size": 1,
            "sha256": "a".repeat(64)
        });
        let directory = path.join("components").join(component).join(binary);
        fs::create_dir_all(&directory).unwrap();
        executable(&directory.join(binary), contents);
        components[component] = json!({
            "entrypoint": binary, "dependencies": [],
            "platforms": { (platform): { "assets": [asset], "capabilities": {} }}
        });
        let mut payload = asset;
        payload["kind"] = json!("binary");
        payloads.push(payload);
        selected.push(component);
    }
    fs::write(path.join("manifest.json"), json!({
        "schema_version": "registry-stack.release-candidate.v2",
        "repository": "registrystack/registry-stack",
        "release": {"tag":"v0.49.0","version":"0.49.0","source_sha":"a".repeat(40),"release_id":"test"},
        "payloads": payloads,
        "components": {
            "schema_version": "registry-stack.components.v1",
            "release": "v0.49.0", "launcher": {}, "components": components
        }
    }).to_string()).unwrap();
    fs::write(
        path.join("selection.json"),
        json!({
            "schema_version": "registry-stack.install-selection.v1",
            "release": "v0.49.0", "platform": platform, "components": selected
        })
        .to_string(),
    )
    .unwrap();
    let generation = stage.publish_preverified().unwrap();
    mutation.activate(&generation).unwrap();
}

#[test]
fn passes_the_selected_release_bregctl_instead_of_the_override() {
    let output = invoke(
        true,
        Some(VALID_PACKAGE),
        false,
        |root| {
            activate_release(root, &[("breg", "bregctl", "fixture")]);
        },
        |_| {},
    );
    assert_eq!(output.status.code(), Some(7), "{output:?}");
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert!(
        stdout
            .lines()
            .next()
            .unwrap()
            .ends_with("/v0.49.0-test/components/breg/bregctl/bregctl"),
        "{stdout}"
    );
}

#[test]
fn distinguishes_missing_selected_compilers_from_unselected_lookup() {
    for selected in [true, false] {
        let output = invoke(
            true,
            Some(VALID_PACKAGE),
            false,
            |root| {
                if selected {
                    activate_release(root, &[]);
                }
            },
            |command| {
                let bin = command.get_current_dir().unwrap().join("path-bin");
                command.env("RSTACK_GENERATION_DIR", bin.join("stale-generation"));
                for (tool, variable) in [
                    ("bregctl", "RSTACK_BREGCTL_BIN"),
                    ("adapterctl", "RSTACK_ADAPTERCTL_BIN"),
                ] {
                    if selected {
                        let override_bin = bin.join(format!("override-{tool}"));
                        executable(&bin.join(tool), "#!/bin/sh\nexit 97\n");
                        executable(&override_bin, "#!/bin/sh\nexit 97\n");
                        command.env(variable, override_bin);
                    } else {
                        command.env_remove(variable);
                    }
                }
            },
        );
        assert_eq!(output.status.code(), Some(7), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        let environment: Vec<_> = stdout.lines().take(3).collect();
        if selected {
            assert_eq!(
                &environment[..2],
                ["/dev/null/bregctl", "/dev/null/adapterctl"]
            );
            let generation = Path::new(environment[2]);
            assert!(generation.is_absolute(), "{stdout}");
            assert!(
                generation.ends_with("install/generations/v0.49.0-test"),
                "{stdout}"
            );
        } else {
            assert_eq!(environment, ["<unset>", "<unset>", "<unset>"]);
        }
        assert_eq!(stdout.lines().nth(3), Some("--register"));
    }
}

fn executable(path: &Path, contents: &str) {
    fs::write(path, contents).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

const ADAPTER_COMPILER: &str = r#"#!/bin/sh
set -eu
if [ "$1" = --version ]; then
    printf 'adapterctl %s\n' "$TEST_VERSION"
    exit
fi
[ "$1" = compile ] && [ "$3" = --output ]
/bin/cp "$TEST_ADAPTER_OPENAPI" "$4"
"#;

const BREG_COMPILER: &str = r#"#!/bin/sh
set -eu
if [ "$1" = --version ]; then
    printf 'bregctl %s\n' "$TEST_VERSION"
    exit
fi
[ "$1" = generate ] && [ "$2" = openapi ] && [ "$4" = --output ]
/bin/mkdir -p "$5/generated"
/bin/cp "$TEST_BREG_OPENAPI" "$5/generated/openapi.json"
"#;

#[test]
#[ignore = "requires Node.js 24 and an npm-installed local package (RSTACK_TEST_CLIENT_PACKAGE)"]
fn unselected_generation_uses_only_required_compilers() {
    check_installed_package_generation(false, false);
}

#[test]
#[ignore = "requires Node.js 24 and an npm-installed local package (RSTACK_TEST_CLIENT_PACKAGE)"]
fn selected_generation_uses_only_required_compilers() {
    check_installed_package_generation(true, false);
}

#[test]
#[ignore = "requires Node.js 24 and an npm-installed local package (RSTACK_TEST_CLIENT_PACKAGE)"]
fn unselected_compiled_adapter_needs_no_compilers() {
    check_installed_package_generation(false, true);
}

#[test]
#[ignore = "requires Node.js 24 and an npm-installed local package (RSTACK_TEST_CLIENT_PACKAGE)"]
fn selected_compiled_adapter_needs_no_compilers() {
    check_installed_package_generation(true, true);
}

fn check_installed_package_generation(selected_release: bool, compiled_adapter: bool) {
    let package = std::path::PathBuf::from(
        std::env::var_os("RSTACK_TEST_CLIENT_PACKAGE")
            .expect("set the installed @registrystack/client package path"),
    )
    .canonicalize()
    .unwrap();
    let package_manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(package.join("package.json")).unwrap()).unwrap();
    let version = package_manifest["version"].as_str().unwrap();
    let node = Command::new("node")
        .args(["-p", "process.execPath"])
        .output()
        .unwrap();
    assert!(node.status.success(), "{node:?}");
    let node = String::from_utf8(node.stdout).unwrap();
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let adapter_openapi =
        repository.join("products/adapter/examples/dhis2-tracker/generated/openapi.json");
    let breg_openapi = repository.join("clients/typescript/tests/fixtures/breg-list.openapi.json");

    let adapter = ("adapter", "adapterctl", ADAPTER_COMPILER);
    let breg = ("breg", "bregctl", BREG_COMPILER);
    let tracker = ["tracker=adapter"];
    let records = ["records=breg"];
    let mixed = [tracker[0], records[0]];
    let compiled_cases = [("compiled Adapter", tracker.as_slice(), &[][..], None)];
    let unselected_cases = [
        ("source Adapter", tracker.as_slice(), &[adapter][..], None),
        (
            "missing Adapter",
            &tracker,
            &[],
            Some("Cannot find adapterctl"),
        ),
        ("missing BReg", &records, &[], Some("Cannot find bregctl")),
    ];
    let missing_selected_adapter = Some(
        "rstack.client.adapterctl-missing: cannot find adapterctl in the selected release. Run rstack install adapter.",
    );
    let missing_selected_breg = Some(
        "rstack.client.bregctl-missing: cannot find bregctl in the selected release. Run rstack install breg.",
    );
    let selected_cases = [
        ("source Adapter", tracker.as_slice(), &[adapter][..], None),
        ("missing Adapter", &tracker, &[], missing_selected_adapter),
        ("missing BReg", &records, &[], missing_selected_breg),
        (
            "mixed without BReg",
            &mixed,
            &[adapter],
            missing_selected_breg,
        ),
        (
            "mixed without Adapter",
            &mixed,
            &[breg],
            missing_selected_adapter,
        ),
        ("mixed", &mixed, &[adapter, breg], None),
    ];
    let cases = match (selected_release, compiled_adapter) {
        (_, true) => compiled_cases.as_slice(),
        (false, false) => unselected_cases.as_slice(),
        (true, false) => selected_cases.as_slice(),
    };

    for &(name, registers, tools, expected) in cases {
        let project = tempfile::tempdir().unwrap();
        let root = project.path();
        let bin = root.join("path-bin");
        fs::create_dir(&bin).unwrap();
        symlink(node.trim(), bin.join("node")).unwrap();
        fs::create_dir_all(root.join("application/node_modules/@registrystack")).unwrap();
        symlink(&package, root.join(PACKAGE)).unwrap();
        fs::create_dir(root.join("adapter")).unwrap();
        fs::write(
            root.join("adapter/project.yaml"),
            "apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1
kind: AdapterProject
",
        )
        .unwrap();
        fs::write(
            root.join("adapter/pack.yaml"),
            "apiVersion: id.registrystack.org/formats/adapter/pack/v1alpha1
kind: AdapterPack
",
        )
        .unwrap();
        if compiled_adapter {
            fs::create_dir(root.join("adapter/generated")).unwrap();
            fs::copy(
                &adapter_openapi,
                root.join("adapter/generated/openapi.json"),
            )
            .unwrap();
        }
        fs::create_dir(root.join("breg")).unwrap();
        fs::write(
            root.join("breg/registry.yaml"),
            "kind: RegistryProject
",
        )
        .unwrap();

        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command
            .current_dir(root)
            .env("PATH", &bin)
            .env_remove("RSTACK_BREGCTL_BIN")
            .env_remove("RSTACK_ADAPTERCTL_BIN")
            .env("TEST_VERSION", version)
            .env("TEST_ADAPTER_OPENAPI", &adapter_openapi)
            .env("TEST_BREG_OPENAPI", &breg_openapi)
            .arg("--install-root")
            .arg(root.join("install"))
            .arg("--bin-dir")
            .arg(&bin)
            .args(["client", "generate", "--output", "application/service.ts"]);
        if selected_release {
            activate_release(root, tools);
            // A selected release must ignore both ambient resolution routes,
            // including when it does not provide the required compiler.
            for (tool, variable) in [
                ("bregctl", "RSTACK_BREGCTL_BIN"),
                ("adapterctl", "RSTACK_ADAPTERCTL_BIN"),
            ] {
                let decoy = bin.join(tool);
                executable(&decoy, "#!/bin/sh\nexit 97\n");
                command.env(variable, decoy);
            }
        } else {
            for &(_, tool, script) in tools {
                executable(&bin.join(tool), script);
            }
        }
        for register in registers {
            command.args(["--register", register]);
        }
        let output = command.output().unwrap();
        if let Some(expected) = expected {
            assert_eq!(output.status.code(), Some(1), "{name}: {output:?}");
            assert!(
                String::from_utf8_lossy(&output.stderr).contains(expected),
                "{name}: {output:?}"
            );
            assert!(!root.join("application/service.ts").exists(), "{name}");
        } else {
            assert!(output.status.success(), "{name}: {output:?}");
            assert!(root.join("application/service.ts").is_file(), "{name}");
            for register in registers {
                let (member, _) = register.split_once('=').unwrap();
                assert!(
                    root.join(format!("application/service.{member}.ts"))
                        .is_file(),
                    "{name}"
                );
            }
        }
    }
}
