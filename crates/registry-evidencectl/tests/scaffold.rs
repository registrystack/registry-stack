//! Acceptance tests for the minimal `evidencectl init` authoring paths.

#![cfg(unix)]

use std::{
    fs,
    io::{Read as _, Write as _},
    net::TcpListener,
    os::unix::fs::{symlink, PermissionsExt as _},
    path::{Path, PathBuf},
    process::{Command, Output},
};

use tempfile::TempDir;

#[path = "support/executable.rs"]
mod executable;

const OPENAPI: &str = "# retained comment\r\nopenapi: 3.1.0\r\ninfo:\r\n  title: Records\r\n  version: 1.0.0\r\npaths: {}\r\n";

#[test]
fn bare_init_creates_the_editable_standalone_example_without_replacing_edits() {
    let workspace = TempDir::new().expect("temporary directory");
    let init = || {
        Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .current_dir(workspace.path())
            .args(["init", "age-check"])
            .output()
            .expect("running evidencectl init")
    };
    let output = init();
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stderr.is_empty());
    let printed = stdout(&output);
    assert!(printed.contains("rstack dev start"));
    assert!(!printed.contains("python"));
    assert!(!printed.contains("another terminal"));

    let project = workspace.path().join("age-check");
    let example = standalone_example();
    macro_rules! files {
        ($($path:literal),+ $(,)?) => {
            [$($path),+]
        };
    }
    for relative in include!("../templates/standalone-files.in") {
        let copied = fs::read(project.join(relative))
            .unwrap_or_else(|error| panic!("reading {relative}: {error}"));
        assert!(
            copied == fs::read(example.join(relative)).unwrap(),
            "{relative}"
        );
    }
    assert!(project.join(".gitignore").is_file());
    assert!(project.join("evidence.yaml").is_file());
    assert!(project.join("service.yaml").is_file());
    assert!(project.join("dev-journeys.yaml").is_file());
    assert!(project.join("dev-discovery-journeys.yaml").is_file());
    assert!(project.join("access/clients/example-caller.yaml").is_file());
    assert!(project
        .join(".generated/secrets/signing-p256-public.jwk.json")
        .is_file());
    assert_editor_schema_mappings(&project);

    let document = project.join("evidence.yaml");
    fs::write(&document, b"# local edit\n").expect("edit project");
    let refused = init();
    assert_eq!(refused.status.code(), Some(1));
    assert!(refused.stdout.is_empty());
    assert!(stderr(&refused).contains("error[evidence.init.refused]"));
    assert_eq!(fs::read(document).unwrap(), b"# local edit\n");
    assert_no_staging_directories(workspace.path());
}

#[test]
fn bare_init_allows_identity_facts_under_a_restrictive_umask() {
    let workspace = TempDir::new().expect("temporary directory");
    let run = |arguments: &[&str]| {
        Command::new("/bin/sh")
            .current_dir(workspace.path())
            // macOS strips DYLD_* when launching /bin/sh.
            .env(
                "EVIDENCECTL_TEST_DYLD_FALLBACK_LIBRARY_PATH",
                std::env::var_os("DYLD_FALLBACK_LIBRARY_PATH").unwrap_or_default(),
            )
            .arg("-ec")
            .arg(concat!(
                "umask 077\n",
                "export DYLD_FALLBACK_LIBRARY_PATH=\"$EVIDENCECTL_TEST_DYLD_FALLBACK_LIBRARY_PATH\"\n",
                "exec \"$0\" \"$@\"",
            ))
            .arg(env!("CARGO_BIN_EXE_evidencectl"))
            .args(arguments)
            .output()
            .expect("running evidencectl under umask 077")
    };
    let init = run(&["init", "age-check"]);
    assert!(init.status.success(), "{}", stderr(&init));
    assert!(init.stderr.is_empty());

    let project = workspace.path().join("age-check");
    for (relative, expected) in [
        ("access", 0o755),
        ("access/clients", 0o755),
        ("access/clients/example-caller.yaml", 0o644),
    ] {
        let mode = fs::metadata(project.join(relative))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777;
        assert_eq!(mode, expected, "{relative} has mode {mode:04o}");
    }

    let facts = run(&[
        "generate",
        "identity-facts",
        "age-check",
        "--target",
        "age-check/local-target.yaml",
        "--output",
        "facts.yaml",
    ]);
    assert!(facts.status.success(), "{}", stderr(&facts));
    assert!(facts.stderr.is_empty());
    assert!(workspace.path().join("facts.yaml").is_file());
}

fn standalone_example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone")
}

fn assert_standalone_mock(project: &Path) {
    assert!(!project.join("serve-source.py").try_exists().unwrap());
    let expected = standalone_example().join("mocks");
    let copied = project.join("mocks");
    let files = generated_files(&expected);
    assert_eq!(files.len(), 12);
    assert_eq!(generated_files(&copied), files);
    for relative in files {
        let path = copied.join(&relative);
        assert!(
            fs::read(&path).unwrap() == fs::read(expected.join(&relative)).unwrap(),
            "{relative}"
        );
        assert_eq!(fs::metadata(path).unwrap().permissions().mode() & 0o111, 0);
    }
}

#[test]
fn bare_init_ships_the_mock_and_no_python_source() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("age-check");
    let output = evidencectl(&["init", path(&project)]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stderr.is_empty());
    assert_standalone_mock(&project);
}

#[test]
fn explicit_standalone_starter_copies_its_mocks_directory() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("age-check");
    let output = starter_new(&project, &standalone_example(), &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stderr.is_empty());
    let printed = stdout(&output);
    assert!(printed.contains("rstack dev start"));
    assert!(!printed.contains("python"));
    assert!(!printed.contains("another terminal"));
    assert_standalone_mock(&project);
}

#[test]
fn bare_init_preserves_the_local_json_report() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    let output = evidencectl(&["--format", "json", "init", path(&project)]);
    assert!(output.status.success());
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "init");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["outcome"], "created");
    assert_eq!(report["profile"], "local");
    assert_eq!(report["project"], path(&project));
    assert!(project.join("dev.yaml").is_file());
}

#[test]
fn explicit_starter_requires_the_local_profile_before_writing() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    let starter = write_local_starter(workspace.path());
    let output = evidencectl(&["init", path(&project), "--template-dir", path(&starter)]);

    assert_safe_usage_failure(&output);
    assert!(!project.exists());

    let output = evidencectl(&["init", path(&project), "--profile", "local"]);
    assert_safe_usage_failure(&output);
    assert!(!project.exists());
}

#[test]
fn sqlite_extract_requires_the_explicit_local_profile_before_writing() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    let output = evidencectl(&["init", path(&project), "--transport", "sqlite-extract"]);

    assert_safe_usage_failure(&output);
    assert!(!project.exists());
}

fn assert_managed_init_hints(source: [&str; 2], steps: &[&str]) {
    let workspace = TempDir::new().expect("temporary directory");
    let generation = TempDir::new().expect("temporary generation");
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .current_dir(workspace.path())
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("RSTACK_GENERATION_DIR", generation.path())
        .args(["init", "registry-status"])
        .args(source)
        .args(["--profile", "local"])
        .output()
        .expect("running managed evidencectl init");
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(output.stderr.is_empty(), "{}", stderr(&output));
    let printed = stdout(&output);
    for step in steps {
        let command = format!("`rstack evidence {step} registry-status`");
        assert!(printed.contains(&command), "missing {command} in {printed}");
    }
    assert!(!printed.contains("evidencectl "), "{printed}");
}

#[test]
fn managed_init_sqlite_extract_names_check_and_test() {
    assert_managed_init_hints(["--transport", "sqlite-extract"], &["check", "test"]);
}

#[test]
fn managed_init_starter_with_a_source_names_check_and_test() {
    let starter = standalone_example();
    assert_managed_init_hints(["--template-dir", path(&starter)], &["check", "test"]);
}

#[test]
fn managed_init_starter_without_a_source_names_check_and_test() {
    let workspace = TempDir::new().expect("temporary directory");
    let starter = write_sourceless_starter(workspace.path());
    assert_managed_init_hints(["--template-dir", path(&starter)], &["check", "test"]);
}

#[test]
fn managed_init_openapi_names_source_suggest() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    assert_managed_init_hints(["--openapi", path(&spec)], &["source suggest"]);
}

#[test]
fn local_sqlite_extract_creates_a_runnable_synthetic_starter() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    assert_sqlite_project(&project);
    let printed = stdout(&output);
    assert!(printed.contains("editable SQLite-extract authoring project"));
    assert!(printed.contains("adapter packs"));
    assert!(printed.contains("evidencectl check"));
    assert!(printed.contains("evidencectl test"));
    assert!(printed.contains("normalized synthetic Source, AssertionDefinition, and local target"));
    assert!(!printed.contains("source suggest"));
}

#[test]
fn readme_only_starter_creates_a_normalized_offline_project() {
    let workspace = TempDir::new().expect("temporary directory");
    let starter = write_local_starter(workspace.path());
    let project = workspace.path().join("project");
    let output = starter_new(&project, &starter, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    assert_starter_project(&project);
    let printed = stdout(&output);
    assert!(printed.contains("editable starter authoring project"));
    assert!(printed.contains("Starter files were copied from"));
    assert!(printed.contains("evidencectl check"));
    assert!(printed.contains("evidencectl test"));
    assert!(!printed.contains("source suggest"));
}

#[test]
fn a_complete_normalized_starter_is_preserved_with_its_assets_and_grants() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let starter = root.join("reviewed-starter");
    let created = sqlite_new(&starter, &[]);
    assert!(created.status.success(), "{}", stderr(&created));

    for relative in ["evidence.yaml", "local-target.yaml", "dev-authority.yaml"] {
        let path = starter.join(relative);
        let document = fs::read_to_string(&path).expect("starter document");
        fs::write(
            &path,
            document.replace("local-evidence", "reviewed-evidence"),
        )
        .expect("give the reviewed starter a distinct project id");
    }
    fs::write(
        starter.join("serve-source.py"),
        b"print('synthetic reviewed source')\n",
    )
    .expect("plant a source script outside the reviewed asset list");

    let expected = [
        "README.md",
        "evidence.yaml",
        "local-target.yaml",
        "dev-authority.yaml",
        "functions/derive-record-status.rhai",
        "adapter-packs/starter-source/pack.yaml",
        "adapter-packs/starter-source/queries/record-status.sql",
        "adapter-packs/starter-source/schemas/facts.json",
        "adapter-packs/starter-source/schemas/inputs.json",
        "adapter-packs/starter-source/schemas/response.json",
        "adapter-packs/starter-source/scripts/extract.rhai",
        "fixtures/record-status.yaml",
    ]
    .map(|relative| {
        (
            relative,
            fs::read(starter.join(relative)).expect("reviewed starter asset"),
        )
    });

    let project = root.join("project");
    let output = starter_new(&project, &starter, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(!project.join("serve-source.py").try_exists().unwrap());
    for (relative, bytes) in expected {
        assert_eq!(
            fs::read(project.join(relative)).expect("copied starter asset"),
            bytes,
            "starter asset {relative} was not preserved"
        );
    }

    let project_document = registry_evidence_authoring::project::read_project(
        "evidence.yaml",
        &fs::read(project.join("evidence.yaml")).expect("copied project"),
    )
    .expect("copied normalized project")
    .value;
    assert_eq!(project_document.project.id.to_string(), "reviewed-evidence");
    assert_eq!(project_document.functions.len(), 1);
    assert_eq!(project_document.assertion_definitions.len(), 1);
    let authority = registry_evidence_authoring::target::read_authority(
        "dev-authority.yaml",
        &fs::read(project.join("dev-authority.yaml")).expect("copied authority"),
        &project_document,
    )
    .expect("copied complete authority")
    .value;
    assert_eq!(authority.access_profiles.len(), 1);
    assert_eq!(
        authority
            .access_profiles
            .values()
            .map(|profile| profile.grants.len())
            .sum::<usize>(),
        1
    );
}

#[test]
fn a_starter_without_authored_source_files_receives_the_normalized_synthetic_source() {
    let workspace = TempDir::new().expect("temporary directory");
    let starter = write_sourceless_starter(workspace.path());
    let project = workspace.path().join("project");
    let output = starter_new(&project, &starter, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let printed = stdout(&output);
    assert!(printed.contains("to prove the copied starter"));
    assert!(project.join("evidence.yaml").is_file());
    assert!(project
        .join("adapter-packs/starter-source/scripts/extract.rhai")
        .is_file());
}

/// A stub `evidence` binary that answers the version handshake with this
/// build's version and succeeds at every step: an empty provider publication
/// description for `render-discovery-description`, a fixed but well-formed
/// revision report for `bundle-check`, and `$CASES` evaluated cases for a
/// fixture evaluation. The real-binary journey separately proves the generated
/// normalized project; this stub isolates the evidencectl pipeline.
fn write_stub_evidence(dir: &Path) -> PathBuf {
    let path = dir.join("evidence");
    let script = format!(
        r#"#!/bin/sh
set -eu

if [ -n "${{EVIDENCE_STUB_LOG:-}}" ]; then
  printf '%s\n' "$*" >> "$EVIDENCE_STUB_LOG"
fi

if [ "${{1:-}}" = "--version" ]; then
  printf 'evidence %s\n' "{version}"
  exit 0
fi

if [ "$1" = "render-discovery-description" ]; then
  printf '{{}}\n'
  exit 0
fi

step=""
for arg in "$@"; do
  case "$arg" in
    bundle-check) step="bundle-check" ;;
    evaluate|bundle-evaluate) step="evaluate" ;;
    bundle-record-fixture-facts) step="record-facts" ;;
  esac
done

if [ "$step" = "bundle-check" ]; then
  printf '{{"packageDigest":"sha256:0000000000000000000000000000000000000000000000000000000000000000","requirements":[{{"id":"urn:example:stub:record-active","configurationRevision":"sha256:0000000000000000000000000000000000000000000000000000000000000000"}}]}}\n'
  exit 0
fi

if [ "$step" = "record-facts" ]; then
  printf '{{"apiVersion":"id.registrystack.org/internal/evidence/fixture-fact-record/v1alpha1","kind":"EvidenceFixtureFactRecord","evaluatedCases":%s,"matchedFacts":{{}}}}\n' "$FIXTURE_CASES"
  exit 0
fi

if [ "$step" = "evaluate" ] && [ -n "${{CASES:-}}" ]; then
  printf 'Evidence fixture passed (%s evaluated cases)\n' "$CASES"
fi
exit 0
"#,
        version = registry_platform_buildinfo::DISPLAY_VERSION
    );
    fs::write(&path, script).expect("write stub evidence script");
    let mut permissions = fs::metadata(&path).expect("stat stub").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).expect("chmod stub");
    executable::wait_until_executable(&path);
    path
}

#[test]
fn runtime_children_receive_the_resolved_posture() {
    let workspace = TempDir::new().unwrap();
    let root = workspace.path().canonicalize().unwrap();
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let target = project.join("local-target.yaml");
    let fixture = project.join("fixtures/record-status.yaml");
    let fixture_text = fs::read_to_string(&fixture).unwrap();
    let fixture_cases = fixture_text
        .lines()
        .filter(|line| line.trim_start().starts_with("- id: "))
        .count()
        .to_string();
    if !fixture_text.contains("coequalAcceptanceDefinition: true") {
        assert!(fixture_text.contains("syntheticOnly: true"));
        fs::write(
            fixture,
            fixture_text.replacen(
                "syntheticOnly: true",
                "syntheticOnly: true\ncoequalAcceptanceDefinition: true",
                1,
            ),
        )
        .unwrap();
    }
    let runtime = root.join("runtime.yaml");
    fs::write(&runtime, "synthetic runtime input").unwrap();
    let stub = write_stub_evidence(&root);
    let log = root.join("argv.log");

    for (source, posture) in [
        ("flag", "development"),
        ("environment", "development"),
        ("default", "production"),
    ] {
        let candidate = root.join(format!("candidate-{source}"));
        for (args, expected_children) in [
            (
                vec!["check", path(&project), "--target", path(&target)],
                &["bundle-check"][..],
            ),
            (
                vec![
                    "package",
                    path(&project),
                    "--target",
                    path(&target),
                    "--output",
                    path(&candidate),
                ],
                &["bundle-check"][..],
            ),
            (
                vec!["test", path(&project), "--target", path(&target)],
                &["bundle-check", "bundle-evaluate"][..],
            ),
            (
                vec![
                    "fixtures",
                    "record-facts",
                    path(&project),
                    "--target",
                    path(&target),
                    "--fixture",
                    "fixtures/record-status.yaml",
                    "--write",
                ],
                &[
                    "bundle-check",
                    "bundle-record-fixture-facts",
                    "bundle-evaluate",
                ][..],
            ),
            (
                vec!["doctor", "--runtime-config", path(&runtime)],
                &["check"][..],
            ),
        ] {
            fs::write(&log, "").unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
            command
                .args(&args)
                .env_remove("REGISTRY_STACK_POSTURE")
                .env("EVIDENCE_BIN", &stub)
                .env("EVIDENCE_STUB_LOG", &log)
                .env("CASES", "1")
                .env("FIXTURE_CASES", &fixture_cases);
            match source {
                "flag" => {
                    command.args(["--posture", posture]);
                }
                "environment" => {
                    command.env("REGISTRY_STACK_POSTURE", posture);
                }
                _ => {}
            }
            let output = command.output().unwrap();
            let calls = fs::read_to_string(&log).unwrap();
            let delegated: Vec<_> = calls
                .lines()
                .filter(|line| {
                    line.split_whitespace()
                        .next()
                        .is_some_and(|child| child.starts_with("bundle-") || child == "check")
                })
                .collect();
            for expected in expected_children {
                assert!(
                    delegated
                        .iter()
                        .any(|line| line.split_whitespace().next() == Some(expected)),
                    "{args:?}, {source}: missing {expected}: {calls} {}",
                    stderr(&output)
                );
            }
            assert!(
                delegated.iter().all(|line| {
                    line.split_whitespace()
                        .collect::<Vec<_>>()
                        .windows(2)
                        .any(|args| args == ["--posture", posture])
                }),
                "{args:?}, {source}: {calls} {}",
                stderr(&output)
            );
        }
    }

    fs::write(&log, "").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args([
            "check",
            path(&project),
            "--target",
            path(&target),
            "--production",
        ])
        .env("REGISTRY_STACK_POSTURE", "development")
        .env("EVIDENCE_BIN", &stub)
        .env("EVIDENCE_STUB_LOG", &log)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(stderr(&output).contains("platform.posture.conflict"));
    assert!(fs::read_to_string(&log).unwrap().is_empty());
}

#[test]
fn the_generated_sqlite_starter_passes_check_and_test_without_source_import() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert!(stdout(&output).contains("to prove the synthetic starter"));
    assert!(project.join("evidence.yaml").is_file());
    assert!(project.join("local-target.yaml").is_file());

    let stub = write_stub_evidence(&root);
    let stub_log = root.join("evidence-stub.log");
    let checked = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["check", path(&project)])
        .env("EVIDENCE_BIN", &stub)
        .env("EVIDENCE_STUB_LOG", &stub_log)
        .output()
        .expect("check the offline starter");
    assert!(checked.status.success(), "{}", stderr(&checked));
    assert!(
        stdout(&checked).contains("complete"),
        "{}",
        stdout(&checked)
    );

    let tested = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["test", path(&project)])
        .arg("--evidence-bin")
        .arg(&stub)
        .env("CASES", "13")
        .env("EVIDENCE_STUB_LOG", &stub_log)
        .output()
        .expect("test the offline starter");
    assert!(
        tested.status.success(),
        "{}\nstub calls:\n{}",
        stderr(&tested),
        fs::read_to_string(&stub_log).unwrap_or_default()
    );
    let printed = stdout(&tested);
    assert!(
        printed.contains("PASS: fixtures/record-status.yaml (13 cases)"),
        "{printed}"
    );
}

/// `target new --local` is a complete disposable target: it carries the
/// project's extract bindings as it carries its connections, and says so.
#[test]
fn a_new_local_target_carries_the_projects_extract_bindings() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let target = root.join("target");
    let created = evidencectl(&["target", "new", path(&target), path(&project), "--local"]);
    assert!(created.status.success(), "{}", stderr(&created));
    assert!(
        stdout(&created).contains("Source extracts declared from local-target.yaml: record-status"),
        "{}",
        stdout(&created)
    );
    let bytes = fs::read(target.join("target.yaml")).expect("read the new target");
    let declared = registry_platform_yaml::Reader::new("target")
        .scan(&bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    assert_eq!(
        declared["extracts"]["record-status"]["path"],
        "extracts/record-status.sqlite"
    );
}

/// An HTTP project declares no extracts, so its new target has no member.
#[test]
fn a_new_local_target_omits_extracts_the_project_does_not_declare() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let spec = write_spec(&root, OPENAPI.as_bytes());
    let project = root.join("project");
    let output = openapi_new(&project, path(&spec), &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let target = root.join("target");
    let created = evidencectl(&["target", "new", path(&target), path(&project), "--local"]);
    assert!(created.status.success(), "{}", stderr(&created));
    assert!(!stdout(&created).contains("Source extracts"));
    let written = fs::read_to_string(target.join("target.yaml")).expect("read the new target");
    assert!(!written.contains("extracts"), "{written}");
}

/// Bare file and directory names have an empty parent, which means the
/// current directory.
#[test]
fn target_new_accepts_bare_settings_and_destination_names() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let from_settings = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["target", "new", "copied", "--settings", "local-target.yaml"])
        .current_dir(&project)
        .output()
        .expect("copy the project target by bare name");
    assert!(from_settings.status.success(), "{}", stderr(&from_settings));
    assert!(project.join("copied/target.yaml").is_file());

    let local = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["target", "new", "bare-target", "project", "--local"])
        .current_dir(&root)
        .output()
        .expect("create a local target at a bare destination");
    assert!(local.status.success(), "{}", stderr(&local));
    assert!(root.join("bare-target/target.yaml").is_file());
}

#[test]
fn target_new_refuses_positional_project_without_local() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let created = sqlite_new(&project, &[]);
    assert!(
        created.status.success(),
        "fixture init failed (exit {:?})",
        created.status.code()
    );
    let settings = project.join("local-target.yaml");

    for (case, with_settings) in [
        ("settings-with-project", true),
        ("project-without-local-or-settings", false),
    ] {
        let destination = root.join(case);
        let mut arguments = vec!["target", "new", path(&destination), path(&project)];
        if with_settings {
            arguments.extend(["--settings", path(&settings)]);
        }
        let output = evidencectl(&arguments);
        assert_eq!(
            output.status.code(),
            Some(2),
            "{case}: expected usage exit 2"
        );
        assert!(
            output.stdout.is_empty(),
            "{case}: human usage refusal wrote to stdout"
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.starts_with("error[evidencectl.usage]"),
            "{case}: expected standard usage refusal on stderr"
        );
        assert!(
            !destination.exists(),
            "{case}: refused target new created destination"
        );
    }
}

/// The OpenAPI starter's fixture must pass the check its README names, and the
/// cases it ships must run. Fixture grammar is validated by the real Evidence
/// binary, so this exact gate needs `EVIDENCE_BIN`.
#[test]
#[ignore = "exact gate: needs the real Evidence binary in EVIDENCE_BIN"]
fn the_generated_openapi_starter_passes_check_and_test() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let spec = write_spec(&root, OPENAPI.as_bytes());
    let project = root.join("project");
    let output = openapi_new(&project, path(&spec), &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let evidence = std::env::var_os("EVIDENCE_BIN")
        .expect("set EVIDENCE_BIN to the Evidence binary built from this source");

    let checked = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["check", path(&project), "--target"])
        .arg(project.join("local-target.yaml"))
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("EVIDENCE_BIN", &evidence)
        .output()
        .expect("check the OpenAPI starter");
    let printed = format!("{}{}", stdout(&checked), stderr(&checked));
    assert!(checked.status.success(), "{printed}");

    let tested = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["test", path(&project), "--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--evidence-bin")
        .arg(&evidence)
        .output()
        .expect("test the OpenAPI starter");
    let printed = format!("{}{}", stdout(&tested), stderr(&tested));
    assert!(tested.status.success(), "{printed}");
    assert!(
        printed.contains("PASS: fixtures/record-status.yaml (2 cases)"),
        "{printed}"
    );
}

/// A starter that begins a normalized project must supply its target and
/// authority too. Refuse the partial set before publishing any destination.
#[test]
fn a_partial_normalized_starter_is_refused_before_writing() {
    let workspace = TempDir::new().expect("temporary directory");
    let seed = workspace.path().join("seed");
    let created = sqlite_new(&seed, &[]);
    assert!(created.status.success(), "{}", stderr(&created));

    let starter = workspace.path().join("partial-starter");
    fs::create_dir(&starter).expect("partial starter directory");
    fs::write(starter.join("README.md"), b"# Partial reviewed starter\n")
        .expect("partial starter README");
    fs::copy(seed.join("evidence.yaml"), starter.join("evidence.yaml"))
        .expect("partial starter project");

    let project = workspace.path().join("project");
    let output = starter_new(&project, &starter, &[]);
    assert!(
        !output.status.success(),
        "partial normalized starter was accepted"
    );
    assert!(
        stderr(&output).contains("error[evidence.init.refused]"),
        "{}",
        stderr(&output)
    );
    assert!(!project.exists());
}

/// A SQLite starter whose one question declares a requirement validity of
/// 900 seconds, above the 300 second signing maximum a local target carries.
fn sqlite_project_with_validity_above_the_local_signing_maximum(project: &Path) {
    let output = evidencectl(&[
        "init",
        path(project),
        "--transport",
        "sqlite-extract",
        "--profile",
        "local",
    ]);
    assert!(output.status.success(), "{}", stderr(&output));

    let project_file = project.join("evidence.yaml");
    let authored = fs::read_to_string(&project_file).expect("authored EvidenceProject");
    assert!(authored.contains("validitySeconds: 300"), "{authored}");
    fs::write(
        &project_file,
        authored.replace("validitySeconds: 300", "validitySeconds: 900"),
    )
    .expect("raise the authored requirement validity past the local signing maximum");
}

/// A project-only `check` has no deployment target, and the signing maximum
/// that caps a requirement validity belongs to the target. Any validity the
/// bundle grammar allows therefore passes here.
#[test]
fn project_only_check_accepts_a_requirement_validity_above_the_local_signing_maximum() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    sqlite_project_with_validity_above_the_local_signing_maximum(&project);

    let stub = write_stub_evidence(workspace.path());
    let checked = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["check", path(&project)])
        .env("EVIDENCE_BIN", &stub)
        .output()
        .expect("check the project");

    assert!(
        checked.status.success(),
        "a project-only check must not apply a deployment signing maximum:\n{}{}",
        stdout(&checked),
        stderr(&checked)
    );
}

/// The offline target check requires the target to bind every extract profile
/// a Source uses, so the generated starter target must bind `record-status`.
/// The binding check lives in the real Evidence binary, so this exact gate
/// needs `EVIDENCE_BIN`.
#[test]
#[ignore = "exact gate: needs the real Evidence binary in EVIDENCE_BIN"]
fn the_generated_sqlite_starter_target_binds_its_extract_profile() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    let evidence = std::env::var_os("EVIDENCE_BIN")
        .expect("set EVIDENCE_BIN to the Evidence binary built from this source");
    let checked = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["check", path(&project), "--target"])
        .arg(project.join("local-target.yaml"))
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("EVIDENCE_BIN", evidence)
        .output()
        .expect("check the starter against its local target");
    let printed = format!("{}{}", stdout(&checked), stderr(&checked));
    assert!(checked.status.success(), "{printed}");
    assert!(!printed.contains("source-extract-unbound"), "{printed}");
}

/// A fresh starter, a local target made for it, then a package. The target must
/// carry the connections and extract bindings the starter's Source references,
/// or the real Evidence binary refuses to render the publication. The refusal
/// lives in that binary, so this exact gate needs `EVIDENCE_BIN`.
#[test]
#[ignore = "exact gate: needs the real Evidence binary in EVIDENCE_BIN"]
fn a_fresh_starter_packages_against_its_new_local_target() {
    let workspace = TempDir::new().expect("temporary directory");
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    let output = sqlite_new(&project, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    let evidence = std::env::var_os("EVIDENCE_BIN")
        .expect("set EVIDENCE_BIN to the Evidence binary built from this source");

    let target = root.join("target");
    let created = evidencectl(&["target", "new", path(&target), path(&project), "--local"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let packaged = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(["package", path(&project), "--target", path(&target)])
        .args(["--output", path(&root.join("package"))])
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("EVIDENCE_BIN", evidence)
        .output()
        .expect("package the starter");
    let printed = format!("{}{}", stdout(&packaged), stderr(&packaged));
    assert!(packaged.status.success(), "{printed}");
    assert!(
        !printed.contains("publication-invalid"),
        "no publication refusal: {printed}"
    );
}

/// `check --target` refuses a complete target authority grant that exceeds its
/// AssertionDefinition ceiling, then accepts the exact generated grant again.
#[test]
fn target_check_refuses_authority_grant_outside_the_definition_ceiling() {
    let workspace = TempDir::new().expect("temporary directory");
    // A deployment target path must have no symlinked component, and the
    // platform temporary directory may sit behind one.
    let root = fs::canonicalize(workspace.path()).expect("canonical temporary directory");
    let project = root.join("project");
    sqlite_project_with_validity_above_the_local_signing_maximum(&project);
    let target = project.join("targets/local");
    let created = evidencectl(&["target", "new", path(&target), path(&project), "--local"]);
    assert!(created.status.success(), "{}", stderr(&created));
    let authority_path = target.join("authority.yaml");
    let authority = fs::read_to_string(&authority_path).expect("target authority");
    assert!(authority.contains("kind: EvidenceTargetAuthority"));
    let excessive = authority.replace("purpose: record-status-check", "purpose: unrelated-use");
    assert_ne!(excessive, authority);
    fs::write(&authority_path, excessive).expect("write excessive target grant");

    let explain_target = || {
        Command::new(env!("CARGO_BIN_EXE_evidencectl"))
            .args(["target", "explain", path(&target), path(&project)])
            .output()
            .expect("explain the project target")
    };

    let refused = explain_target();
    assert!(
        !refused.status.success(),
        "target explain must refuse a grant outside the definition ceiling:\n{}",
        stdout(&refused)
    );
    let printed = format!("{}{}", stdout(&refused), stderr(&refused));
    assert!(printed.contains("evidence.authority.ceiling"), "{printed}");

    fs::write(&authority_path, authority).expect("restore exact generated target authority");
    let accepted = explain_target();
    assert!(
        accepted.status.success(),
        "the exact generated target authority must pass:\n{}{}",
        stdout(&accepted),
        stderr(&accepted)
    );
}

#[test]
fn openapi_and_sqlite_extract_are_mutually_exclusive_before_writing() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    let project = workspace.path().join("project");
    let output = evidencectl(&[
        "init",
        path(&project),
        "--openapi",
        path(&spec),
        "--transport",
        "sqlite-extract",
        "--profile",
        "local",
    ]);

    assert_safe_usage_failure(&output);
    assert!(!project.exists());

    let starter_project = workspace.path().join("starter-project");
    let output = evidencectl(&[
        "init",
        path(&starter_project),
        "--template-dir",
        "local",
        "--transport",
        "sqlite-extract",
        "--profile",
        "local",
    ]);
    assert_safe_usage_failure(&output);
    assert!(!starter_project.exists());
}

#[test]
fn openapi_requires_the_explicit_local_profile_before_writing() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    let project = workspace.path().join("project");
    let output = evidencectl(&["init", path(&project), "--openapi", path(&spec)]);

    assert_safe_usage_failure(&output);
    assert!(!project.exists());

    let wrong = workspace.path().join("wrong");
    let output = evidencectl(&[
        "init",
        path(&wrong),
        "--openapi",
        path(&spec),
        "--profile",
        "production",
    ]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    // Clap gives no usage for a refused value.
    let text = stderr(&output);
    assert!(
        text.starts_with(
            "error[evidencectl.usage] command line $: invalid value for --profile <PROFILE>\n  [possible values: local]\n\nFor more information, try '--help'.\n  next: "
        ),
        "{text}"
    );
    assert!(!wrong.exists());
}

#[test]
fn local_openapi_is_retained_byte_for_byte_with_automatic_disposable_keys() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    let project = workspace.path().join("project");
    let output = openapi_new(&project, path(&spec), &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    assert_eq!(
        fs::read(project.join("source.openapi.yaml")).expect("retained OpenAPI"),
        OPENAPI.as_bytes()
    );
    assert_minimal_project(&project, true);
    assert!(stdout(&output).contains("retained exactly"));
    assert!(stdout(&output).contains("normalized synthetic starter and local target"));
    let next = format!("evidencectl source suggest {}`", project.display());
    assert!(stdout(&output).contains(&next), "{}", stdout(&output));
    assert!(!stdout(&output).contains("--project"));
}

#[test]
fn remote_openapi_is_retained_byte_for_byte() {
    let workspace = TempDir::new().expect("temporary directory");
    let mut remote = OPENAPI.as_bytes().to_vec();
    remote.extend_from_slice(b"# remote trailing bytes\n");
    let url = serve_once(200, remote.clone());
    let project = workspace.path().join("remote-project");

    let output = openapi_new(&project, &url, &[]);
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        fs::read(project.join("source.openapi.yaml")).expect("retained remote OpenAPI"),
        remote
    );
    assert_minimal_project(&project, true);
}

#[test]
fn invalid_local_or_remote_openapi_writes_nothing_and_cleans_staging() {
    let workspace = TempDir::new().expect("temporary directory");
    let invalid = write_spec(workspace.path(), b"not: openapi\n");
    let invalid_project = workspace.path().join("invalid-project");
    let output = openapi_new(&invalid_project, path(&invalid), &[]);
    assert!(!output.status.success());
    assert!(!invalid_project.exists());

    let failed_url = serve_once(500, b"failure\n".to_vec());
    let failed_project = workspace.path().join("failed-project");
    let output = openapi_new(&failed_project, &failed_url, &[]);
    assert!(!output.status.success());
    assert!(stderr(&output).contains("HTTP 500"));
    assert!(stderr(&output).contains("evidence.openapi.http-status"));
    assert!(!failed_project.exists());
    assert_no_staging_directories(workspace.path());
}

#[test]
fn unsafe_remote_urls_are_value_free_and_fail_before_network_or_writes() {
    let workspace = TempDir::new().expect("temporary directory");
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind connection probe");
    listener
        .set_nonblocking(true)
        .expect("nonblocking connection probe");
    let address = listener.local_addr().expect("probe address");

    for (name, url, sensitive, expected, code) in [
        (
            "userinfo",
            format!("http://reader:userinfo-secret@{address}/openapi.yaml"),
            "userinfo-secret",
            "credentials",
            "evidence.openapi.url-credentials",
        ),
        (
            "query",
            format!("http://{address}/openapi.yaml?access_token=query-secret"),
            "query-secret",
            "query or fragment",
            "evidence.openapi.url-components",
        ),
        (
            "fragment",
            format!("http://{address}/openapi.yaml#private-fragment"),
            "private-fragment",
            "query or fragment",
            "evidence.openapi.url-components",
        ),
    ] {
        let project = workspace.path().join(name);
        let output = openapi_new(&project, &url, &[]);
        assert!(!output.status.success());
        let logged = format!("{}{}", stdout(&output), stderr(&output));
        assert!(logged.contains(expected), "unexpected refusal: {logged}");
        assert!(logged.contains(code), "unexpected refusal: {logged}");
        assert!(
            !logged.contains(sensitive) && !logged.contains(&url),
            "refusal leaked an unsafe URL value: {logged}"
        );
        assert!(!project.exists(), "unsafe URL wrote project {name}");
    }

    assert!(
        matches!(listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock),
        "an unsafe URL reached the network"
    );
    assert_no_staging_directories(workspace.path());
}

#[test]
fn automatic_keys_are_transactional_unbound_owner_only_and_print_no_secret() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    let project = workspace.path().join("project");
    let output = openapi_new(&project, path(&spec), &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    assert_minimal_project(&project, true);
    assert_eq!(
        fs::metadata(project.join(".generated/secrets"))
            .expect("secret directory")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    for (name, mode) in [
        ("signing-p256-private-jwk", 0o600),
        ("signing-p256-public.jwk.json", 0o644),
        ("audit-hmac-key", 0o600),
        ("subject-binding-hmac-key", 0o600),
    ] {
        assert_eq!(
            fs::metadata(project.join(".generated/secrets").join(name))
                .unwrap_or_else(|error| panic!("reading {name}: {error}"))
                .permissions()
                .mode()
                & 0o777,
            mode
        );
    }

    let private = fs::read_to_string(project.join(".generated/secrets/signing-p256-private-jwk"))
        .expect("private JWK");
    let private: serde_json::Value = serde_json::from_str(&private).expect("private JWK JSON");
    let secret = private["d"].as_str().expect("private key member");
    assert!(!stdout(&output).contains(secret));
    assert!(!stderr(&output).contains(secret));
    assert_no_staging_directories(workspace.path());
}

#[test]
fn init_writes_the_normalized_project_envelope() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());
    let project = workspace.path().join("project");
    let output = openapi_new(&project, path(&spec), &[]);
    assert!(output.status.success(), "{}", stderr(&output));

    assert!(fs::read_to_string(project.join("evidence.yaml"))
        .expect("normalized EvidenceProject")
        .contains("kind: EvidenceProject"));
    let fixture_bytes = fs::read(project.join("fixtures/record-status.yaml")).unwrap();
    let fixture = registry_platform_yaml::Reader::new("fixture")
        .scan(&fixture_bytes)
        .unwrap()
        .unwrap()
        .to_json_value();
    assert_eq!(
        fixture["coequalAcceptanceDefinition"], true,
        "HTTP source cases select the coequal evaluator"
    );
    assert_eq!(fixture["syntheticOnly"], true);
    assert!(fixture["cases"][0].get("source").is_some());
    assert!(fixture["cases"][0].get("acquisition").is_none());
    assert_eq!(fixture["cases"][0]["expectedValue"], true);
    assert!(fixture["cases"][0].get("expected").is_none());
    assert!(fixture.get("synthetic_only").is_none());

    assert_eq!(
        fs::metadata(project.join("evidence.yaml"))
            .expect("project metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
}

#[test]
fn existing_paths_and_force_are_refused_without_changes() {
    let workspace = TempDir::new().expect("temporary directory");
    let spec = write_spec(workspace.path(), OPENAPI.as_bytes());

    let directory = workspace.path().join("existing");
    fs::create_dir(&directory).expect("existing directory");
    fs::write(directory.join("sentinel"), b"unchanged").expect("sentinel");
    let output = openapi_new(&directory, path(&spec), &[]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(directory.join("sentinel")).expect("sentinel"),
        b"unchanged"
    );

    let external = workspace.path().join("external");
    fs::create_dir(&external).expect("external directory");
    fs::write(external.join("sentinel"), b"external").expect("external sentinel");
    let symlinked = workspace.path().join("symlinked");
    symlink(&external, &symlinked).expect("project symlink");
    let output = openapi_new(&symlinked, path(&spec), &[]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(external.join("sentinel")).expect("external sentinel"),
        b"external"
    );
    assert_eq!(entries(&external), ["sentinel"]);

    for unsupported in ["--force", "--generate-keys"] {
        let refused = workspace.path().join("refused");
        let output = openapi_new(&refused, path(&spec), &[unsupported]);
        assert_safe_usage_failure(&output);
        assert!(!refused.exists());
    }
    assert_no_staging_directories(workspace.path());
}

#[test]
fn sqlite_extract_refuses_existing_and_symlink_destinations_without_changes() {
    let workspace = TempDir::new().expect("temporary directory");

    let directory = workspace.path().join("existing");
    fs::create_dir(&directory).expect("existing directory");
    fs::write(directory.join("sentinel"), b"unchanged").expect("sentinel");
    let output = sqlite_new(&directory, &[]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(directory.join("sentinel")).expect("sentinel"),
        b"unchanged"
    );

    let external = workspace.path().join("external");
    fs::create_dir(&external).expect("external directory");
    fs::write(external.join("sentinel"), b"external").expect("external sentinel");
    let symlinked = workspace.path().join("symlinked");
    symlink(&external, &symlinked).expect("project symlink");
    let output = sqlite_new(&symlinked, &[]);
    assert!(!output.status.success());
    assert_eq!(
        fs::read(external.join("sentinel")).expect("external sentinel"),
        b"external"
    );
    assert_eq!(entries(&external), ["sentinel"]);
    assert_no_staging_directories(workspace.path());
}

#[test]
fn the_starter_ships_a_readme_that_names_every_file_it_wrote() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    assert!(sqlite_new(&project, &[]).status.success());

    let readme = fs::read_to_string(project.join("README.md")).expect("starter README reads");
    for named in [
        "evidence.yaml",
        "adapter-packs/starter-source/",
        "functions/derive-record-status.rhai",
        "fixtures/record-status.yaml",
        "local-target.yaml",
        "dev-authority.yaml",
        ".generated/secrets/",
    ] {
        assert!(readme.contains(named), "the README names {named}");
    }
    assert!(
        readme.contains("evidencectl test ."),
        "the README names the next command: {readme}"
    );
}

#[test]
fn the_retained_openapi_project_ships_a_readme_that_says_what_is_empty() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    let specification = write_spec(
        workspace.path(),
        br#"{"openapi":"3.1.0","info":{"title":"Records","version":"1.0.0"},"servers":[{"url":"https://records.example.test"}],"paths":{"/records":{"get":{"responses":{"200":{"description":"Record status","content":{"application/json":{"schema":{"type":"object","required":["active"],"properties":{"active":{"type":"boolean"}}}}}}}}}}}"#,
    );
    assert!(openapi_new(&project, path(&specification), &[])
        .status
        .success());

    let readme = fs::read_to_string(project.join("README.md")).expect("retained README reads");
    for named in [
        "evidence.yaml",
        "source.openapi.yaml",
        "adapter-packs/",
        "functions/",
        "fixtures/",
        "local-target.yaml",
        "dev-authority.yaml",
        ".generated/secrets/",
    ] {
        assert!(readme.contains(named), "the README names {named}");
    }
    let template = readme
        .lines()
        .find(|line| line.starts_with("evidencectl source suggest "))
        .expect("the README gives a source suggestion command");
    let command = template
        .replace("<id>", "records")
        .replace("<METHOD /path>", "GET /records");
    let (arguments, operation) = command
        .strip_prefix("evidencectl ")
        .expect("the command invokes evidencectl")
        .split_once(" --operation '")
        .expect("the command quotes its operation");
    let operation = operation
        .strip_suffix('\'')
        .expect("the operation's closing quote");
    // Listing pointers exercises the documented project and operation arguments
    // without an interactive projection selection or a source request.
    let suggested = Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(arguments.split_whitespace())
        .args(["--operation", operation, "--list-pointers"])
        .current_dir(&project)
        .output()
        .expect("run the generated README command");
    assert!(
        suggested.status.success(),
        "the README command must run: {}{}",
        stdout(&suggested),
        stderr(&suggested)
    );
    assert!(stdout(&suggested).contains("/active"));
}

#[test]
fn every_generated_starter_file_says_what_its_blocks_do() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    assert!(sqlite_new(&project, &[]).status.success());

    let project_file = project.join("evidence.yaml");
    let authored = registry_evidence_authoring::project::read_project(
        &project_file.to_string_lossy(),
        &fs::read(&project_file).expect("generated project reads"),
    )
    .expect("generated project is normalized")
    .value;
    assert_eq!(authored.functions.len(), 1);
    assert!(authored.functions.values().all(|function| {
        function.source.starts_with("functions/") && function.source.ends_with(".rhai")
    }));
    let record_status = "record-status".parse().expect("valid local identifier");
    let source = authored.sources.get(&record_status).expect("named Source");
    assert_eq!(source.pack.id.to_string(), "starter-source");
    assert_eq!(source.pack.version, "1");
    assert_eq!(source.route.to_string(), "lookup");
    assert_eq!(source.connection.to_string(), "starter-source");
    let pack_path = project.join("adapter-packs/starter-source/pack.yaml");
    let mut pack_value = registry_platform_yaml::Reader::new("starter AdapterPack")
        .scan(&fs::read(&pack_path).expect("generated AdapterPack reads"))
        .expect("generated AdapterPack is YAML")
        .expect("generated AdapterPack contains a document")
        .to_json_value();
    assert_eq!(
        pack_value["apiVersion"],
        registry_adapter_core::ADAPTER_PACK_API_VERSION
    );
    assert_eq!(pack_value["kind"], registry_adapter_core::ADAPTER_PACK_KIND);
    pack_value
        .as_object_mut()
        .expect("AdapterPack is an object")
        .remove("apiVersion");
    pack_value
        .as_object_mut()
        .expect("AdapterPack is an object")
        .remove("kind");
    let pack: registry_adapter_core::AdapterPack =
        serde_json::from_value(pack_value).expect("generated AdapterPack is typed");
    let endpoint = pack.endpoints.first().expect("one SQLite endpoint");
    assert_eq!(endpoint.attempt_timeout_milliseconds.unwrap().get(), 2_000);
    assert_eq!(endpoint.maximum_response_bytes.get(), 8_192);
    let sqlite = endpoint
        .sqlite_extract
        .as_ref()
        .expect("SQLite endpoint owns the reviewed statement");
    assert_eq!(sqlite.concurrency.get(), 8);
    assert_eq!(sqlite.statement.path, "queries/record-status.sql");
    assert_eq!(pack.source_routes[0].id.to_string(), "lookup");
    let definition = authored
        .assertion_definitions
        .get(&record_status)
        .expect("named AssertionDefinition");
    assert_eq!(
        definition.derive.function.to_string(),
        "derive-record-status"
    );
    let satisfied = "satisfied".parse().expect("valid output identifier");
    assert!(definition.outputs.contains_key(&satisfied));

    for relative in [
        "adapter-packs/starter-source/pack.yaml",
        "adapter-packs/starter-source/queries/record-status.sql",
        "adapter-packs/starter-source/scripts/extract.rhai",
        "functions/derive-record-status.rhai",
        "fixtures/record-status.yaml",
    ] {
        assert!(project.join(relative).is_file(), "generated {relative}");
    }

    let target_file = project.join("local-target.yaml");
    let target = registry_evidence_authoring::target::read_target(
        &target_file.to_string_lossy(),
        &fs::read(&target_file).expect("generated target reads"),
    )
    .expect("generated target is normalized")
    .value;
    assert_eq!(target.project, authored.project.id);
    assert_eq!(target.authority, "dev-authority.yaml");
    let authority_file = project.join(&target.authority);
    let authority = registry_evidence_authoring::target::read_authority(
        &authority_file.to_string_lossy(),
        &fs::read(&authority_file).expect("generated authority reads"),
        &authored,
    )
    .expect("generated authority is complete")
    .value;
    let grants = authority
        .access_profiles
        .values()
        .flat_map(|profile| &profile.grants)
        .collect::<Vec<_>>();
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].definition, record_status);
}

#[test]
fn the_starter_links_only_documentation_pages_that_ship() {
    let workspace = TempDir::new().expect("temporary directory");
    let project = workspace.path().join("project");
    assert!(sqlite_new(&project, &[]).status.success());
    let retained = workspace.path().join("retained");
    let specification = write_spec(workspace.path(), OPENAPI.as_bytes());
    assert!(openapi_new(&retained, path(&specification), &[])
        .status
        .success());

    let documentation =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/site/src/content/docs");
    let cli_reference = cli_reference_binaries();
    let mut checked = 0usize;
    for root in [&project, &retained] {
        for relative in generated_files(root) {
            // It gives the root of each version, and the tests of the
            // documentation site check the pages it names below that.
            if relative == "AGENTS.md" {
                continue;
            }
            let Ok(content) = fs::read_to_string(root.join(&relative)) else {
                continue;
            };
            for link in documentation_links(&content) {
                checked += 1;
                let (route, anchor) = match link.split_once('#') {
                    Some((route, anchor)) => (route, Some(anchor)),
                    None => (link.as_str(), None),
                };
                let route = route.trim_matches('/');
                if let Some(binary) = route.strip_prefix("reference/cli/") {
                    // The CLI reference pages are generated from the command
                    // catalog when the site builds and are not tracked, so the
                    // catalog stands in for them.
                    assert!(
                        cli_reference.contains(&binary.to_owned()),
                        "{relative} links {link}, which names no catalogued binary"
                    );
                    assert!(
                        anchor.is_none(),
                        "{relative} links {link}; anchors on generated CLI pages are not checked"
                    );
                    continue;
                }
                let page = [
                    documentation.join(format!("{route}.mdx")),
                    documentation.join(format!("{route}.md")),
                    documentation.join(route).join("index.mdx"),
                ]
                .into_iter()
                .find(|candidate| candidate.is_file())
                .unwrap_or_else(|| panic!("{relative} links {link}, which has no page"));
                let source = fs::read_to_string(&page).expect("documentation page reads");
                let frontmatter = source
                    .split("---")
                    .nth(1)
                    .expect("documentation page has frontmatter");
                assert!(
                    !frontmatter.contains("draft: true"),
                    "{relative} links {link}, whose page is not published"
                );
                if let Some(anchor) = anchor {
                    assert!(
                        source
                            .lines()
                            .filter(|line| line.starts_with('#'))
                            .any(|line| heading_slug(line) == anchor),
                        "{relative} links {link}, whose page has no such heading"
                    );
                }
            }
        }
    }
    assert!(checked > 0, "the starter links the documentation");
}

/// The binaries the CLI reference catalog documents, one generated page each.
fn cli_reference_binaries() -> Vec<String> {
    let catalog = Path::new(env!("CARGO_MANIFEST_DIR")).join("../registry-cli-docs/catalog.json");
    let catalog: serde_json::Value =
        serde_json::from_slice(&fs::read(catalog).expect("CLI catalog reads"))
            .expect("CLI catalog is JSON");
    catalog["binaries"]
        .as_array()
        .expect("CLI catalog lists binaries")
        .iter()
        .map(|binary| {
            binary["name"]
                .as_str()
                .expect("catalogued binary has a name")
                .to_owned()
        })
        .collect()
}

/// Every ordinary file a scaffolded project holds, relative to its root.
fn generated_files(root: &Path) -> Vec<String> {
    let mut files = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory).expect("scaffolded directory reads") {
            let entry = entry.expect("scaffolded entry reads");
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                files.push(
                    path.strip_prefix(root)
                        .expect("scaffolded path is inside the project")
                        .display()
                        .to_string(),
                );
            }
        }
    }
    files.sort();
    files
}

/// Collects every published documentation URL a generated file carries.
fn documentation_links(content: &str) -> Vec<String> {
    const PREFIX: &str = "https://docs.registrystack.org/";
    let mut links = Vec::new();
    let mut rest = content;
    while let Some(start) = rest.find(PREFIX) {
        rest = &rest[start + PREFIX.len()..];
        let end = rest
            .find(|character: char| character.is_whitespace() || ">)\"'".contains(character))
            .unwrap_or(rest.len());
        links.push(rest[..end].to_owned());
        rest = &rest[end..];
    }
    links
}

/// Renders a Markdown heading the way the documentation site anchors it.
fn heading_slug(heading: &str) -> String {
    let mut slug = String::new();
    for character in heading.trim_start_matches('#').trim().chars() {
        if character.is_ascii_alphanumeric() {
            slug.push(character.to_ascii_lowercase());
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    slug.trim_matches('-').to_owned()
}

fn assert_minimal_project(project: &Path, with_keys: bool) {
    let expected = vec![
        ".evidence-editor",
        ".generated",
        ".gitignore",
        ".vscode",
        ".zed",
        "AGENTS.md",
        "README.md",
        "adapter-packs",
        "dev-authority.yaml",
        "evidence.yaml",
        "fixtures",
        "functions",
        "local-target.yaml",
        "source.openapi.yaml",
    ];
    assert_eq!(entries(project), expected);
    assert_editor_schema_mappings(project);
    assert!(project.join("evidence.yaml").is_file());
    assert!(project.join("local-target.yaml").is_file());
    assert!(project.join("dev-authority.yaml").is_file());
    assert!(project
        .join("adapter-packs/starter-source/scripts/extract.rhai")
        .is_file());
    assert_eq!(
        fs::read_to_string(project.join(".gitignore")).expect("gitignore"),
        ".generated/secrets/\n.evidence/\n"
    );
    if with_keys {
        assert!(project.join(".generated/secrets").is_dir());
    }
    for absent in [
        "bundle",
        "runtime.yaml",
        "evidence-project.yaml",
        "questions",
    ] {
        assert!(
            !project.join(absent).exists(),
            "unexpected generated {absent}"
        );
    }
}

/// A scaffolded project is editable before it is buildable, so the schema
/// mappings a YAML-aware editor reads ship with it rather than after it.
fn assert_editor_schema_mappings(project: &Path) {
    assert_eq!(
        entries(&project.join(".evidence-editor")),
        vec!["manifest.json", "schemas"]
    );
    assert_eq!(
        entries(&project.join(".evidence-editor/schemas")),
        vec![
            "access-client.schema.json",
            "fixture.schema.json",
            "mock-plan.schema.json",
            "project.schema.json",
            "target-authority.schema.json",
            "target.schema.json"
        ]
    );
    assert_eq!(
        entries(&project.join(".vscode")),
        vec!["extensions.json", "settings.json"]
    );
    assert_eq!(entries(&project.join(".zed")), vec!["settings.json"]);

    // The schemas an editor reads must be the committed generated artifact,
    // byte for byte, or the drift gate is guarding nothing an adopter sees.
    for (relative, committed) in [
        (
            ".evidence-editor/schemas/access-client.schema.json",
            include_str!("../schemas/authoring/access-client.schema.json"),
        ),
        (
            ".evidence-editor/schemas/mock-plan.schema.json",
            include_str!("../schemas/authoring/mock-plan.schema.json"),
        ),
        (
            ".evidence-editor/schemas/fixture.schema.json",
            include_str!("../../../products/evidence/generated/fixture/fixture.schema.json"),
        ),
        (
            ".evidence-editor/schemas/project.schema.json",
            include_str!("../schemas/authoring/project.schema.json"),
        ),
        (
            ".evidence-editor/schemas/target.schema.json",
            include_str!("../schemas/authoring/target.schema.json"),
        ),
        (
            ".evidence-editor/schemas/target-authority.schema.json",
            include_str!("../schemas/authoring/target-authority.schema.json"),
        ),
    ] {
        assert_eq!(
            fs::read_to_string(project.join(relative)).expect("installed editor schema"),
            committed,
            "{relative} is not the committed generated schema"
        );
    }

    let settings: serde_json::Value = serde_json::from_str(
        &fs::read_to_string(project.join(".vscode/settings.json")).expect("VS Code settings"),
    )
    .expect("VS Code settings are JSON");
    assert_eq!(
        settings["yaml.schemas"]["./.evidence-editor/schemas/project.schema.json"],
        serde_json::Value::String("evidence.yaml".to_string())
    );
}

fn assert_sqlite_project(project: &Path) {
    assert_eq!(
        entries(project),
        [
            ".evidence-editor",
            ".generated",
            ".gitignore",
            ".vscode",
            ".zed",
            "AGENTS.md",
            "README.md",
            "adapter-packs",
            "dev-authority.yaml",
            "evidence.yaml",
            "fixtures",
            "functions",
            "local-target.yaml",
        ]
    );
    assert_common_starter_files(project);
}

fn assert_starter_project(project: &Path) {
    assert_eq!(
        entries(project),
        [
            ".evidence-editor",
            ".generated",
            ".gitignore",
            ".vscode",
            ".zed",
            "AGENTS.md",
            "README.md",
            "adapter-packs",
            "dev-authority.yaml",
            "evidence.yaml",
            "fixtures",
            "functions",
            "local-target.yaml",
        ]
    );
    for file in [
        "evidence.yaml",
        "adapter-packs/starter-source/pack.yaml",
        "adapter-packs/starter-source/scripts/extract.rhai",
        "functions/derive-record-status.rhai",
        "fixtures/record-status.yaml",
        "local-target.yaml",
        "dev-authority.yaml",
    ] {
        assert!(project.join(file).is_file(), "missing starter file {file}");
    }
    assert_editor_schema_mappings(project);
}

fn assert_common_starter_files(project: &Path) {
    for file in [
        "evidence.yaml",
        "adapter-packs/starter-source/pack.yaml",
        "adapter-packs/starter-source/queries/record-status.sql",
        "adapter-packs/starter-source/scripts/extract.rhai",
        "functions/derive-record-status.rhai",
        "fixtures/record-status.yaml",
        "local-target.yaml",
        "dev-authority.yaml",
    ] {
        assert!(project.join(file).is_file(), "missing starter file {file}");
    }
    assert!(!project.join("source.openapi.yaml").exists());
    assert_eq!(
        fs::read_to_string(project.join(".gitignore")).expect("gitignore"),
        ".generated/secrets/\n.evidence/\n"
    );
    assert_eq!(
        fs::metadata(project.join(".generated/secrets"))
            .expect("secret directory")
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_editor_schema_mappings(project);
}

fn openapi_new(project: &Path, openapi: &str, extra: &[&str]) -> Output {
    let mut arguments = vec![
        "init",
        path(project),
        "--openapi",
        openapi,
        "--profile",
        "local",
    ];
    arguments.extend_from_slice(extra);
    evidencectl(&arguments)
}

fn sqlite_new(project: &Path, extra: &[&str]) -> Output {
    let mut arguments = vec![
        "init",
        path(project),
        "--transport",
        "sqlite-extract",
        "--profile",
        "local",
    ];
    arguments.extend_from_slice(extra);
    evidencectl(&arguments)
}

fn starter_new(project: &Path, starter: &Path, extra: &[&str]) -> Output {
    let mut arguments = vec![
        "init",
        path(project),
        "--template-dir",
        path(starter),
        "--profile",
        "local",
    ];
    arguments.extend_from_slice(extra);
    evidencectl(&arguments)
}

fn write_local_starter(root: &Path) -> PathBuf {
    let starter = root.join("starter");
    fs::create_dir(&starter).expect("starter directory");
    fs::write(starter.join("README.md"), b"# Reviewed starter\n").expect("starter README");
    starter
}

fn write_sourceless_starter(root: &Path) -> PathBuf {
    let starter = root.join("sourceless-starter");
    fs::create_dir(&starter).expect("starter directory");
    fs::write(starter.join("README.md"), b"# Source-first starter\n").expect("starter README");
    starter
}

fn evidencectl(arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(arguments)
        .output()
        .expect("running evidencectl")
}

fn write_spec(root: &Path, contents: &[u8]) -> PathBuf {
    let path = root.join("records.openapi.yaml");
    fs::write(&path, contents).expect("OpenAPI fixture");
    path
}

fn serve_once(status: u16, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback server");
    let address = listener.local_addr().expect("server address");
    std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().expect("accept request");
        let mut request = [0_u8; 4096];
        let _ = stream.read(&mut request);
        let reason = if status == 200 {
            "OK"
        } else {
            "Internal Server Error"
        };
        write!(
            stream,
            "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .expect("response headers");
        stream.write_all(&body).expect("response body");
    });
    format!("http://{address}/openapi.yaml")
}

fn entries(root: &Path) -> Vec<String> {
    let mut names = fs::read_dir(root)
        .unwrap_or_else(|error| panic!("reading {}: {error}", root.display()))
        .map(|entry| {
            entry
                .expect("directory entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<Vec<_>>();
    names.sort();
    names
}

fn assert_no_staging_directories(root: &Path) {
    assert!(
        entries(root)
            .into_iter()
            .all(|name| !name.starts_with(".evidencectl-new-")),
        "failed scaffold left a staging directory"
    );
}

fn path(path: &Path) -> &str {
    path.to_str().expect("UTF-8 test path")
}

fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn assert_safe_usage_failure(output: &Output) {
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
    let text = stderr(output);
    assert!(
        text.starts_with("error[evidencectl.usage] command line $: "),
        "{text}"
    );
    assert!(text.contains("\n\nUsage: evidencectl "), "{text}");
    assert!(
        text.ends_with("\n  next: Run evidencectl --help or the selected command with --help, then retry using the documented arguments.\n"),
        "{text}"
    );
    // The refusal never repeats a value, such as a path the operator typed.
    // new-code: allow(shared-temp-path): only the path is compared, and nothing is written there
    let temporary = std::env::temp_dir();
    assert!(!text.contains(temporary.to_str().unwrap()), "{text}");
}

#[test]
fn init_beside_a_service_says_how_to_join_it_and_leaves_agent_rules() {
    let service = TempDir::new().expect("temporary directory");
    fs::write(service.path().join("service.yaml"), "").unwrap();
    let project = service.path().join("age-check");
    let output = evidencectl(&["--format", "json", "init", path(&project)]);
    assert!(output.status.success(), "{}", stderr(&output));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let note = report["existingService"].as_str().unwrap();
    assert!(
        note.contains("`evidence: {projects: {age-check: {path: age-check}}}` under `products`"),
        "{note}"
    );
    let rules = fs::read_to_string(project.join("AGENTS.md")).unwrap();
    assert!(rules.contains("Run `evidencectl check .`"), "{rules}");

    let output = evidencectl(&["init", path(service.path())]);
    assert!(!output.status.success());
    assert!(
        stderr(&output).contains("a new directory inside"),
        "{}",
        stderr(&output)
    );
}
