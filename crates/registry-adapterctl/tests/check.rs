// SPDX-License-Identifier: Apache-2.0

//! Integration tests for `adapterctl check`, `adapterctl project lock`,
//! and `adapterctl schemas`, run against the minimal fixture project under
//! `tests/fixtures/minimal`.

use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::ffi::OsString;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::ExitCode;

/// The minimal fixture project's `project.yaml`.
fn minimal_project() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/minimal/project.yaml")
        .to_str()
        .unwrap()
        .to_owned()
}

/// Run one invocation in JSON mode and return its exit code, its report
/// (null when stdout carried no report), and its stderr.
fn run_json(arguments: &[&str]) -> (ExitCode, Value, Vec<u8>) {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut all = vec![
        OsString::from("adapterctl"),
        OsString::from("--format=json"),
    ];
    all.extend(arguments.iter().map(OsString::from));
    let exit = registry_adapterctl::main_entry_from(all, &mut stdout, &mut stderr);
    let report = serde_json::from_slice(&stdout).unwrap_or(Value::Null);
    assert_envelope(&stdout, &report, exit);
    (exit, report, stderr)
}

/// Every JSON report opens with `ok`, `command`, and `status` in that
/// order, then names its format; `ok` is true exactly when the process
/// exits zero, and a report that is not ok carries at least one
/// diagnostic naming the next step.
fn assert_envelope(stdout: &[u8], report: &Value, exit: ExitCode) {
    let text = String::from_utf8_lossy(stdout);
    let head = text
        .lines()
        .filter_map(|line| line.strip_prefix("  \""))
        .filter_map(|line| line.split_once('"').map(|(key, _)| key))
        .take(5)
        .collect::<Vec<_>>();
    assert_eq!(
        head,
        ["ok", "command", "status", "apiVersion", "kind"],
        "{text}"
    );
    assert_eq!(
        report["apiVersion"],
        "id.registrystack.org/formats/adapter/ctl-report/v1alpha1"
    );
    assert_eq!(report["kind"], "AdapterCtlReport");
    assert_eq!(
        report["version"],
        registry_platform_buildinfo::DISPLAY_VERSION,
        "{text}"
    );
    assert!(report["command"].as_str().is_some_and(|c| !c.is_empty()));
    assert!(report["status"].as_str().is_some_and(|s| !s.is_empty()));
    assert_eq!(report["ok"], json!(exit == ExitCode::SUCCESS), "{text}");
    if exit != ExitCode::SUCCESS {
        let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
        assert!(!diagnostics.is_empty(), "{text}");
        for diagnostic in diagnostics {
            assert!(
                diagnostic["suggestedAction"]
                    .as_str()
                    .is_some_and(|action| !action.is_empty()),
                "{text}"
            );
        }
    }
}

/// A missing subcommand is a usage error.
#[test]
fn a_missing_subcommand_is_a_usage_error() {
    let (exit, report, _) = run_json(&[]);
    assert_eq!(exit, ExitCode::from(2));
    assert_eq!(report["command"], "usage");
    assert_eq!(report["status"], "usage-error");
}

/// The minimal valid fixture project checks green: every file is read,
/// the diagnostics are empty, and stderr stays clean.
#[test]
fn the_minimal_fixture_project_checks_green() {
    let (exit, report, stderr) = run_json(&["check", &minimal_project()]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["command"], "check");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["filesChecked"], 6);
    assert_eq!(report["diagnostics"], json!([]));
}

#[test]
fn a_real_write_only_breg_govstack_project_checks_with_the_fixed_target() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = repository.join("products/adapter/examples/breg-govstack");
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("breg-govstack");
    copy_fs(&source, &copy);
    let project = copy.join("project.yaml");
    let mut text = std::fs::read_to_string(&project).unwrap();
    let start = text.find("consultation:\n").expect("Consultation block");
    let end = text.find("write:\n").expect("Write block");
    text.replace_range(start..end, "");
    text = text
        .replace(
            "    - recordType: contacts\n      create:",
            "    - recordType: contacts\n      registry: https://registry.example/registries/contacts\n      view: contact-public\n      readDataSchema: contact-public\n      create:",
        )
        .replace(
            "companionRead: contacts-retrieve",
            "companionRead: contacts-writable-read",
        )
        .replace(
            "id: contacts-retrieve\n    operation: retrieve",
            "id: contacts-writable-read\n    operation: writable-read",
        )
        .replace(
            "  contacts-retrieve:\n    script:",
            "  contacts-writable-read:\n    script:",
        )
        .replace("operations: [retrieve]", "operations: [writable-read]");
    std::fs::write(&project, text).unwrap();
    let pack = repository.join("products/adapter/packs/breg-records/pack.yaml");

    let (exit, report, stderr) = run_json(&[
        "check",
        project.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
    ]);

    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["diagnostics"], json!([]));
}

/// Copy the minimal fixture project into a fresh directory and hand the
/// copy's `project.yaml` back with the directory guard that keeps it
/// alive. `mutate` edits the copy in place.
fn mutated_project(mutate: impl FnOnce(&Path)) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("minimal");
    copy_fs(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal"),
        &copy,
    );
    mutate(&copy);
    let project = copy.join("project.yaml").to_str().unwrap().to_owned();
    (root, project)
}

/// Recursively copy a fixture tree (a handful of small files).
fn copy_fs(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_fs(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), &target).unwrap();
        }
    }
}

/// Replace one exact occurrence of `from` with `to` in the file.
fn edit(file: &Path, from: &str, to: &str) {
    let contents = std::fs::read_to_string(file).unwrap();
    let edited = contents.replacen(from, to, 1);
    assert_ne!(contents, edited, "the edit must change {file:?}");
    std::fs::write(file, edited).unwrap();
}

/// Assert a refusal: exit 1, domain-refusal, and `code` among the
/// diagnostics.
fn assert_refused(exit: ExitCode, report: &Value, code: &str) {
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(report["status"], "domain-refusal", "{report}");
    let codes = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(codes.contains(&code), "expected {code} among {codes:?}");
}

/// A project whose kind no format declares refuses with the reader's
/// wrong-kind code. The undecoded project stops the run after the reads:
/// the script digest verification never opens, so one file fewer is
/// counted than on a green pass.
#[test]
fn a_wrong_kind_refuses_with_the_reader_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "kind: AdapterProject",
            "kind: AdapterProfile",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.wrong-kind");
    assert_eq!(report["filesChecked"], 4, "{report}");
}

/// A project carrying an apiVersion no format declares refuses.
#[test]
fn an_unsupported_api_version_refuses_with_the_reader_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1",
            "apiVersion: id.registrystack.org/formats/adapter/project/v9alpha9",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.unsupported-api-version");
}

/// A project missing an envelope member refuses.
#[test]
fn a_missing_envelope_member_refuses_with_the_reader_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "apiVersion: id.registrystack.org/formats/adapter/project/v1alpha1\n",
            "",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.missing-envelope");
}

/// A pack whose pinned script file is missing refuses with the pack's
/// digest-pin code.
#[test]
fn a_missing_pinned_script_refuses_with_the_digest_pin_code() {
    let (_root, project) = mutated_project(|root| {
        std::fs::remove_file(root.join("scripts/map.rhai")).unwrap();
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapter.pack.digest-pin-required")
        .unwrap();
    assert_eq!(
        diagnostic["message"], "the pinned file is missing",
        "{diagnostic}"
    );
}

/// A pack whose pinned script no longer hashes to its digest refuses.
#[test]
fn an_altered_pinned_script_refuses_with_the_digest_pin_code() {
    let (_root, project) = mutated_project(|root| {
        let script = root.join("scripts/map.rhai");
        let contents = std::fs::read_to_string(&script).unwrap();
        // The alteration keeps the script on the ABI, so the refusal stays
        // the digest pin's: only the bytes moved.
        std::fs::write(&script, format!("{contents}\n// altered\n")).unwrap();
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapter.pack.digest-pin-required")
        .unwrap();
    assert_eq!(
        diagnostic["message"], "the file does not hash to its digest pin",
        "{diagnostic}"
    );
    // The common case is an edit on purpose, so the remedy leads with the
    // command that repins the inventory from the files on disk.
    assert_eq!(
        diagnostic["suggestedAction"],
        "Run adapterctl project lock to repin the inventory digest pins from the files beside the pack document, or restore the file as pinned.",
        "{diagnostic}"
    );
}

/// A pinned script that no longer parses refuses with the compile code
/// beside the digest-pin code: one pass names everything to fix, and the
/// refusal never quotes the script's own text.
#[test]
fn an_uncompilable_script_refuses_with_the_compile_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("scripts/map.rhai"),
            "fn map(exchange) {\n    #{ national_id: exchange.body.id }\n}",
            "fn map(exchange) {\n    #{ national_id: exchange.body.id }",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.script-uncompilable");
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(
        !rendered.contains("expecting"),
        "the refusal must stay value-free: {rendered}"
    );
}

/// A pinned script that parses but declares no function under the
/// entrypoint name the pack routes name refuses with the compile code.
#[test]
fn a_script_without_the_declared_entrypoint_refuses_with_the_compile_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("scripts/map.rhai"),
            "fn map(exchange) {\n    #{ national_id: exchange.body.id }\n}",
            "fn other(input) {\n    #{ national_id: input.body.id }\n}",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.script-uncompilable");
}

/// A pinned script whose entrypoint takes a parameter by any other name
/// refuses with the signature code beside the digest-pin code: the script
/// ABI names the exchange slots' one parameter, and the refusal never quotes the author's spelling.
#[test]
fn an_entrypoint_whose_parameter_is_not_exchange_refuses_with_the_signature_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("scripts/map.rhai"),
            "fn map(exchange) {\n    #{ national_id: exchange.body.id }\n}",
            "fn map(record) {\n    #{ national_id: record.body.id }\n}",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.entrypoint-parameter");
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(
        !rendered.contains("fn map"),
        "the refusal must stay value-free: {rendered}"
    );
}

/// Assert `code` carries no diagnostic in the report.
fn assert_code_absent(report: &Value, code: &str) {
    let codes = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|diagnostic| diagnostic["code"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(!codes.contains(&code), "expected no {code} among {codes:?}");
}

/// The JSON pointer of the one diagnostic carrying `code`.
fn diagnostic_path(report: &Value, code: &str) -> String {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == code)
        .map(|diagnostic| diagnostic["path"].as_str().unwrap().to_owned())
        .unwrap_or_else(|| panic!("expected {code} among the diagnostics"))
}

/// A profile edited after the project pinned it refuses with the digest
/// code at the profile pointer alone: the version pin still holds.
#[test]
fn a_tampered_profile_refuses_with_the_pin_digest_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("profile.yaml"),
            "id: case-api",
            "id: case-api\n# edited after pinning",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.project.pin-digest-mismatch");
    assert_code_absent(&report, "adapter.project.pin-version-mismatch");
    assert_eq!(
        diagnostic_path(&report, "adapter.project.pin-digest-mismatch"),
        "/profile/digest"
    );
}

/// A project pin naming a version the profile bytes do not carry refuses
/// with the version code at the profile pointer alone: the digest pin
/// still holds.
#[test]
fn a_wrong_pinned_profile_version_refuses_with_the_pin_version_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "profile:\n  id: case-api\n  version: 1.0.0",
            "profile:\n  id: case-api\n  version: 9.9.9",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.project.pin-version-mismatch");
    assert_code_absent(&report, "adapter.project.pin-digest-mismatch");
    assert_eq!(
        diagnostic_path(&report, "adapter.project.pin-version-mismatch"),
        "/profile/version"
    );
}

/// An expected facade body carrying a member the bound record type does
/// not declare refuses at that member's pointer.
#[test]
fn an_expected_body_with_an_unknown_member_refuses_with_the_response_schema_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "          national_id: \"123\"",
            "          national_id: \"123\"\n          ghost: true",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.response-schema");
    assert_eq!(
        diagnostic_path(&report, "adapter.fixture.response-schema"),
        "/entries/0/expected/body/record/ghost"
    );
}

/// An expected facade body typing a record member wrongly refuses at that
/// member's pointer.
#[test]
fn an_expected_body_with_a_wrong_typed_member_refuses_with_the_response_schema_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "          national_id: \"123\"",
            "          national_id: 7",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.response-schema");
    assert_eq!(
        diagnostic_path(&report, "adapter.fixture.response-schema"),
        "/entries/0/expected/body/record/national_id"
    );
}

/// An expected facade body missing a required record member refuses at
/// that member's pointer.
#[test]
fn an_expected_body_missing_a_required_member_refuses_with_the_response_schema_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "        record:\n          national_id: \"123\"",
            "        record: {}",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.response-schema");
    assert_eq!(
        diagnostic_path(&report, "adapter.fixture.response-schema"),
        "/entries/0/expected/body/record/national_id"
    );
}

/// An expected facade response without a body refuses where the
/// operation's result schema requires one.
#[test]
fn an_expected_body_absent_refuses_with_the_response_schema_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "      body:\n        record:\n          national_id: \"123\"",
            "",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.response-schema");
    assert_eq!(
        diagnostic_path(&report, "adapter.fixture.response-schema"),
        "/entries/0/expected"
    );
}

/// An entry naming an operation the bound profile does not declare
/// refuses with the core pairing code: `adapterctl check` runs the core
/// fixture checks, it never reimplements them.
#[test]
fn an_entry_with_an_unknown_operation_refuses_with_the_operation_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "      operation: cases-get",
            "      operation: cases.ghost",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.unknown-operation");
}

/// An entry naming an operation the profile declares but the project
/// binds to no route refuses with the core pairing code.
#[test]
fn an_entry_with_an_unbound_operation_refuses_with_the_operation_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "bindings:\n  - id: find-cases\n    operation: cases-get\n    recordType: case\n    route: fetchCases\n    maximumUpstreamCalls: 5\n  - id: create-case",
            "bindings:\n  - id: create-case",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.unknown-operation");
}

/// An instantiation naming no declared template refuses with the core
/// code, and the refusal never repeats the rejected identifier.
#[test]
fn an_unknown_template_refuses_with_the_core_code_and_stays_value_free() {
    let ghost = "ghost-template-7f3a9c";
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "routeTemplate: fetch-page",
            &format!("routeTemplate: {ghost}"),
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.project.unknown-template");
    let rendered = serde_json::to_string(&report).unwrap();
    assert!(
        !rendered.contains(ghost),
        "the refusal must stay value-free: {rendered}"
    );
}

/// A fixture without provenance refuses at the reader.
#[test]
fn a_fixture_without_provenance_refuses_at_the_reader() {
    let (_root, project) = mutated_project(|root| {
        let fixture = root.join("fixtures/records.yaml");
        let contents = std::fs::read_to_string(&fixture).unwrap();
        let edited = contents
            .lines()
            .filter(|line| {
                let line = line.trim_start();
                !(line.starts_with("provenance:")
                    || line.starts_with("reference:")
                    || line.starts_with("type: documented"))
            })
            .collect::<Vec<_>>()
            .join("\n");
        std::fs::write(&fixture, edited).unwrap();
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.missing-key");
}

/// A fixture naming no declared intercept endpoint refuses with the core
/// code.
#[test]
fn a_fixture_with_an_unknown_intercept_refuses_with_the_core_code() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("fixtures/records.yaml"),
            "endpoint: case-api",
            "endpoint: ghost-endpoint",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.fixture.unknown-intercept");
}

/// A project file that cannot be read is an operational failure, not a
/// domain refusal.
#[test]
fn an_unreadable_project_is_an_operational_failure() {
    let missing = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/minimal/nowhere.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    let (exit, report, _) = run_json(&["check", &missing]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    assert_eq!(report["status"], "operational-failure", "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.io-failure");
}

/// A fixtures path that cannot be read as a directory is an operational
/// failure, never a silently empty fixture set: a check that read no
/// fixtures must not pass as one that needed none.
#[test]
fn an_unreadable_fixtures_directory_is_an_operational_failure() {
    let (_root, project) = mutated_project(|root| {
        let fixtures = root.join("fixtures");
        std::fs::remove_dir_all(&fixtures).expect("drop the copied fixtures directory");
        std::fs::write(&fixtures, "not a directory\n").expect("write fixtures file");
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    assert_eq!(report["status"], "operational-failure", "{report}");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "adapterctl.io-failure");
    assert!(
        diagnostic["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("/fixtures")),
        "{report}"
    );
}

/// The human format prints the verdict line and the findings on stderr,
/// and stdout stays empty.
#[test]
fn the_human_refusal_names_the_code_on_stderr() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "routeTemplate: fetch-page",
            "routeTemplate: ghost",
        );
    });
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = registry_adapterctl::main_entry_from(
        ["adapterctl", "check", project.as_str()],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::from(1));
    assert!(stdout.is_empty(), "{}", String::from_utf8_lossy(&stdout));
    let text = String::from_utf8_lossy(&stderr);
    assert!(
        text.contains("adapterctl check refused the input."),
        "{text}"
    );
    assert!(
        text.contains("[adapter.project.unknown-template]"),
        "{text}"
    );
    assert!(text.contains("2 errors, 0 warnings in 6 files"), "{text}");
}

/// The human format of a passing check keeps stdout for the verdict and
/// stderr clean.
#[test]
fn the_human_success_prints_the_verdict_on_stdout() {
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = registry_adapterctl::main_entry_from(
        ["adapterctl", "check", minimal_project().as_str()],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::SUCCESS);
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    let text = String::from_utf8_lossy(&stdout);
    assert!(text.starts_with("Authoring check passed."), "{text}");
}

/// A passing check says what its fixture pass covered: the contracts
/// only, never a send-by-send replay, so a green pass is not read as a
/// route test.
#[test]
fn the_check_pass_names_the_fixture_scope() {
    let (_root, project) = mutated_project(|_| {});
    let (exit, report, _) = run_json(&["check", &project]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(
        report["fixtures"],
        json!("contracts only, replay not run"),
        "{report}"
    );
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = registry_adapterctl::main_entry_from(
        ["adapterctl", "check", project.as_str()],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::SUCCESS);
    let text = String::from_utf8_lossy(&stdout);
    assert!(
        text.contains("fixtures: contracts only, replay not run"),
        "{text}"
    );
}

/// A fixture path given by `--fixtures` that does not exist refuses: a
/// silently empty fixture set would read as a clean pass.
#[test]
fn check_refuses_a_missing_explicit_fixture_path() {
    let (_root, project) = mutated_project(|_| {});
    let missing = _root.path().join("nope/fixtures.yaml");
    let (exit, report, _) = run_json(&["check", &project, "--fixtures", missing.to_str().unwrap()]);
    assert_refused(exit, &report, "adapterctl.fixture-path-missing");
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapterctl.fixture-path-missing")
        .unwrap();
    assert_eq!(diagnostic["path"], missing.to_str().unwrap(), "{report}");
    assert_eq!(
        diagnostic["message"], "the fixture file does not exist",
        "{diagnostic}"
    );
}

/// `schemas` writes the closed set of thirteen generated files into any
/// directory it is given.
#[test]
fn schemas_writes_thirteen_files_into_the_given_directory() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("schemas").to_str().unwrap().to_owned();
    let (exit, report, stderr) = run_json(&["schemas", "--output-dir", &output]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["command"], "schemas");
    let expected = BTreeSet::from([
        "job-runtime.v1alpha1.schema.json".to_owned(),
        "job.v1alpha1.schema.json".to_owned(),
        "mapping.v1alpha1.schema.json".to_owned(),
        "preview-expectations.v1alpha1.schema.json".to_owned(),
        "effective-contract.v1alpha1.schema.json".to_owned(),
        "fixture.v1alpha1.schema.json".to_owned(),
        "pack.v1alpha1.schema.json".to_owned(),
        "payment-provider-fixture.v1alpha1.schema.json".to_owned(),
        "payment-provider-pack.v1alpha1.schema.json".to_owned(),
        "payments.v1alpha1.schema.json".to_owned(),
        "profile.v1alpha1.schema.json".to_owned(),
        "project.v1alpha1.schema.json".to_owned(),
        "runtime.v1alpha1.schema.json".to_owned(),
    ]);
    let reported = report["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|file| file.as_str().unwrap().to_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(reported, expected);
    let written = std::fs::read_dir(&output)
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect::<BTreeSet<_>>();
    assert_eq!(written, expected, "the output directory is the closed set");
    let effective: Value = serde_json::from_slice(
        &std::fs::read(Path::new(&output).join("effective-contract.v1alpha1.schema.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(
        effective["$id"],
        "https://id.registrystack.org/schemas/adapter/effective-contract/effective-contract.v1alpha1.schema.json"
    );
    assert_eq!(effective["additionalProperties"], false);
}

/// `schemas --check` refuses on a hand-edited committed file.
#[test]
fn schemas_check_refuses_a_hand_edited_file() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("schemas").to_str().unwrap().to_owned();
    let (_, _, _) = run_json(&["schemas", "--output-dir", &output]);
    let profile = Path::new(&output).join("profile.v1alpha1.schema.json");
    let contents = std::fs::read_to_string(&profile).unwrap();
    std::fs::write(
        &profile,
        contents.replacen("Registry Adapter facade profile", "Hand edited", 1),
    )
    .unwrap();
    let (exit, report, _) = run_json(&["schemas", "--check", "--output-dir", &output]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.schemas.drift");
}

/// The minimal fixture project's directory.
fn minimal_project_directory() -> String {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/minimal")
        .to_str()
        .unwrap()
        .to_owned()
}

/// The sha256 uri of one file's bytes as read.
fn pinned_digest(path: &Path) -> String {
    registry_platform_config::sha256_uri(&std::fs::read(path).unwrap())
}

// --- the project argument accepts the directory form ---

/// The project argument accepts the project's directory: `project.yaml`
/// and the files beside it are read from there, exactly as for the file
/// form.
#[test]
fn check_accepts_the_project_directory() {
    let (exit, report, stderr) = run_json(&["check", &minimal_project_directory()]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["filesChecked"], 6);
    assert_eq!(report["diagnostics"], json!([]));
}

/// A directory that carries no `project.yaml` is the same operational
/// failure as a missing project file: the file the run needs is absent.
#[test]
fn a_directory_without_a_project_yaml_is_an_operational_failure() {
    let root = tempfile::tempdir().unwrap();
    let empty = root.path().join("empty");
    std::fs::create_dir(&empty).unwrap();
    let (exit, report, _) = run_json(&["check", empty.to_str().unwrap()]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    assert_eq!(report["status"], "operational-failure", "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.io-failure");
    assert!(
        report["diagnostics"][0]["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("empty/project.yaml")),
        "{report}"
    );
}

// --- `project lock` ---

/// The directory of one copied project path.
fn directory_of(project: &str) -> String {
    Path::new(project)
        .parent()
        .unwrap()
        .to_str()
        .unwrap()
        .to_owned()
}

/// The project text after one lock run over its directory.
fn lock_directory(directory: &str) -> (ExitCode, Value, Vec<u8>) {
    run_json(&["project", "lock", directory])
}

/// `project lock` rewrites a stale digest pin from the files beside the
/// project, reports the pin it rewrote, and the repaired project then
/// checks green under the same reader and checks as `check`.
#[test]
fn project_lock_repairs_a_stale_digest_pin_and_the_project_then_checks_green() {
    let pack = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/pack.yaml");
    let stale = format!("  digest: {}", pinned_digest(&pack));
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            &stale,
            "  digest: sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
    });
    let directory = directory_of(&project);
    let (exit, report, stderr) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["command"], "project lock");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["profile"], "unchanged");
    assert_eq!(report["pack"], "updated");
    let rewritten = std::fs::read_to_string(&project).unwrap();
    assert!(
        rewritten.contains(&stale),
        "the lock must restore the pack digest pin: {rewritten}"
    );
    let (exit, report, _) = run_json(&["check", &project]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["filesChecked"], 6);
}

/// A lock over an already pinned project reports both artifacts unchanged
/// and writes nothing.
#[test]
fn project_lock_of_a_fresh_project_writes_nothing() {
    let (_root, project) = mutated_project(|_| {});
    let directory = directory_of(&project);
    let before = std::fs::read(&project).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["profile"], "unchanged");
    assert_eq!(report["pack"], "unchanged");
    assert_eq!(
        std::fs::read(&project).unwrap(),
        before,
        "a fresh project must not be rewritten"
    );
}

/// A built-in Consultation project has no authored profile to read or pin.
/// Its project-owned transformation and schema inventories are still locked
/// from the files beside `project.yaml` in the same one-command workflow.
#[test]
fn project_lock_repins_consultation_artifacts_without_a_profile() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let source = repository.join("products/adapter/examples/dhis2-consultation");
    let pack = repository.join("products/adapter/packs/dhis2-tracker/pack.yaml");
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("dhis2-consultation");
    copy_fs(&source, &copy);
    let script = copy.join("scripts/person-public.rhai");
    let contents = std::fs::read_to_string(&script).unwrap();
    std::fs::write(
        &script,
        format!("{contents}\n// reviewed projection edit\n"),
    )
    .unwrap();
    let expected = registry_platform_config::sha256_uri(&std::fs::read(&script).unwrap());
    edit(
        &copy.join("project.yaml"),
        "digest: sha256:01dd14474a575c32abbd207e291741e7f791a2ed3aa8c5255e525b7cb238ca00",
        "digest: sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );

    let (exit, report, stderr) = run_json(&[
        "project",
        "lock",
        copy.join("project.yaml").to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["profile"], "unchanged", "{report}");
    assert_eq!(report["inventory"], "updated", "{report}");
    let project = std::fs::read_to_string(copy.join("project.yaml")).unwrap();
    assert!(
        project.contains(&format!("digest: {expected}")),
        "the edited project script must be repinned: {project}"
    );
}

/// The maintained OpenCRVS project uses valid indentless YAML sequences.
/// Locking preserves that layout and repins every selected script and schema.
#[test]
fn project_lock_preserves_indentless_consultation_artifact_lists() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("opencrvs-consultation");
    let pack_directory = root.path().join("opencrvs-events");
    copy_fs(
        &repository.join("products/adapter/examples/opencrvs-consultation"),
        &copy,
    );
    copy_fs(
        &repository.join("products/adapter/packs/opencrvs-events"),
        &pack_directory,
    );
    let project = copy.join("project.yaml");
    let pack = pack_directory.join("pack.yaml");
    let before = std::fs::read_to_string(&project).unwrap();
    assert!(before.contains("  scripts:\n  - id:"));
    assert!(before.contains("  schemas:\n  - id:"));
    let arguments = [
        "project",
        "lock",
        project.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
    ];
    let (exit, report, stderr) = run_json(&arguments);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["inventory"], "unchanged", "{report}");
    assert_eq!(std::fs::read_to_string(&project).unwrap(), before);

    let mut expected = before;
    for artifact in [
        "scripts/birth-summary.rhai",
        "schemas/birth-summary.schema.json",
        "schemas/tracking-id.schema.json",
    ] {
        let path = copy.join(artifact);
        let mut bytes = std::fs::read(&path).unwrap();
        let original = registry_platform_config::sha256_uri(&bytes);
        bytes.push(b'\n');
        std::fs::write(&path, &bytes).unwrap();
        let updated = registry_platform_config::sha256_uri(&bytes);
        assert!(expected.contains(&original), "the artifact is pinned");
        expected = expected.replace(&original, &updated);
    }
    let (exit, report, stderr) = run_json(&arguments);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["inventory"], "updated", "{report}");
    assert_eq!(std::fs::read_to_string(&project).unwrap(), expected);
    let (exit, report, stderr) = run_json(&arguments);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["inventory"], "unchanged", "{report}");
    assert_eq!(std::fs::read_to_string(&project).unwrap(), expected);
    let (exit, report, stderr) = run_json(&[
        "check",
        project.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
}

/// A pin is a byte digest: the lock pins whatever bytes the artifact
/// carries, even bytes the reader would refuse, because deciding whether
/// an artifact is a good one is `check`'s business. The repinned project
/// then refuses with the reader's code alone, no pin diagnostic beside it.
#[test]
fn project_lock_pins_bytes_a_reader_would_refuse() {
    let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/profile.yaml");
    let stale = format!("  digest: {}", pinned_digest(&profile));
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("profile.yaml"),
            "problemEnvelope:",
            "conformanceUnknown: x\nproblemEnvelope:",
        );
        edit(
            &root.join("project.yaml"),
            &stale,
            "  digest: sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
    });
    let directory = directory_of(&project);
    let (exit, report, _) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["profile"], "updated");
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.unknown-key");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics.len(),
        1,
        "the pin must not add a diagnostic beside the reader's: {report}"
    );
}

/// The lock accepts the `project.yaml` file form as well as the directory
/// form.
#[test]
fn project_lock_accepts_the_project_file_form() {
    let pack = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/pack.yaml");
    let stale = format!("  digest: {}", pinned_digest(&pack));
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            &stale,
            "  digest: sha256:0000000000000000000000000000000000000000000000000000000000000000",
        );
    });
    let (exit, report, _) = lock_directory(&project);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["pack"], "updated");
}

/// A lock whose pack file is missing is an operational failure naming the
/// absent file, and nothing is written.
#[test]
fn project_lock_with_a_missing_pack_is_an_operational_failure() {
    let (_root, project) = mutated_project(|root| {
        std::fs::remove_file(root.join("pack.yaml")).unwrap();
    });
    let directory = directory_of(&project);
    let before = std::fs::read(&project).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    assert_eq!(report["status"], "operational-failure", "{report}");
    assert_eq!(report["diagnostics"][0]["code"], "adapterctl.io-failure");
    assert!(
        report["diagnostics"][0]["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("pack.yaml")),
        "{report}"
    );
    assert_eq!(std::fs::read(&project).unwrap(), before);
}

/// A project folder that holds no pack or profile beside it refuses with
/// the missing file named and the flag to pass, from every command that
/// reads the pair: the project does not say where its pack lives.
#[test]
fn a_missing_pack_or_profile_names_the_file_and_the_flag() {
    for (file, flag) in [("pack.yaml", "--pack"), ("profile.yaml", "--profile")] {
        let (_root, project) = mutated_project(|root| {
            std::fs::remove_file(root.join(file)).unwrap();
        });
        for command in [
            vec!["check", project.as_str()],
            vec!["compile", project.as_str()],
            vec!["fixtures", "replay", project.as_str()],
            vec!["project", "lock", project.as_str()],
        ] {
            let (exit, report, _) = run_json(&command);
            assert_eq!(exit, ExitCode::from(3), "{command:?}: {report}");
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], "adapterctl.io-failure");
            assert!(
                diagnostic["path"]
                    .as_str()
                    .is_some_and(|path| path.ends_with(file)),
                "{command:?}: {report}"
            );
            let message = diagnostic["message"].as_str().unwrap_or_default();
            assert!(
                message.contains(file) && message.contains(flag),
                "{command:?}: {report}"
            );
        }
    }
}

/// The committed example folder holds only the project: a bare `check` names
/// the missing pack and the flag, and with the maintained pair it passes.
#[test]
fn the_example_folder_needs_its_pack_and_profile_by_flag() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let example = root.join("products/adapter/examples/dhis2-tracker/project.yaml");
    let example = example.to_str().unwrap();

    let (exit, report, _) = run_json(&["check", example]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        message.contains("profile.yaml") && message.contains("--profile"),
        "{report}"
    );

    let profile = root.join("products/adapter/profiles/breg-records/profile.yaml");
    let (exit, report, _) = run_json(&["check", example, "--profile", profile.to_str().unwrap()]);
    assert_eq!(exit, ExitCode::from(3), "{report}");
    let message = report["diagnostics"][0]["message"]
        .as_str()
        .unwrap_or_default();
    assert!(
        message.contains("pack.yaml") && message.contains("--pack"),
        "{report}"
    );

    let pack = root.join("products/adapter/packs/dhis2-tracker/pack.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        example,
        "--profile",
        profile.to_str().unwrap(),
        "--pack",
        pack.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
}

/// A project the reader refuses is a domain refusal carrying the reader's
/// findings, and nothing is written.
#[test]
fn project_lock_refuses_a_project_that_does_not_decode_and_writes_nothing() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            "kind: AdapterProject",
            "kind: AdapterImagine",
        );
    });
    let directory = directory_of(&project);
    let before = std::fs::read(&project).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_refused(exit, &report, "config.wrong-kind");
    assert_eq!(std::fs::read(&project).unwrap(), before);
}

/// A project whose pinned artifact blocks are not in the line form the
/// lock rewrites refuses with the layout code at the pin, and nothing is
/// written.
#[test]
fn project_lock_refuses_a_project_it_cannot_rewrite() {
    let profile = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/profile.yaml");
    let pinned = pinned_digest(&profile);
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("project.yaml"),
            &format!("profile:\n  id: case-api\n  version: 1.0.0\n  digest: {pinned}"),
            &format!("profile: {{id: case-api, version: 1.0.0, digest: {pinned}}}"),
        );
    });
    let directory = directory_of(&project);
    let before = std::fs::read(&project).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_refused(exit, &report, "adapterctl.project-lock-layout");
    assert_eq!(report["diagnostics"][0]["path"], "/profile/digest");
    assert_eq!(std::fs::read(&project).unwrap(), before);
}

/// A lock pins the profile and pack given by `--profile` and `--pack` even
/// when neither sits beside the project, and the project then checks green
/// when check reads the same artifacts.
#[test]
fn project_lock_pins_the_artifacts_given_by_flag() {
    let root = tempfile::tempdir().unwrap();
    let project_dir = root.path().join("project");
    copy_fs(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal"),
        &project_dir,
    );
    let elsewhere = root.path().join("elsewhere");
    std::fs::create_dir(&elsewhere).unwrap();
    std::fs::rename(
        project_dir.join("profile.yaml"),
        elsewhere.join("profile.yaml"),
    )
    .unwrap();
    // The pack moves with its digest-pinned scripts: a pin resolves beside
    // the pack document, wherever the flag names it.
    std::fs::rename(project_dir.join("pack.yaml"), elsewhere.join("pack.yaml")).unwrap();
    std::fs::rename(project_dir.join("scripts"), elsewhere.join("scripts")).unwrap();
    let project = project_dir
        .join("project.yaml")
        .to_str()
        .unwrap()
        .to_owned();
    let pack_file = elsewhere.join("pack.yaml");
    let profile_file = elsewhere.join("profile.yaml");
    let stale = format!("  digest: {}", pinned_digest(&pack_file));
    edit(
        Path::new(&project),
        &stale,
        "  digest: sha256:0000000000000000000000000000000000000000000000000000000000000000",
    );
    let (exit, report, _) = run_json(&[
        "project",
        "lock",
        &project,
        "--profile",
        profile_file.to_str().unwrap(),
        "--pack",
        pack_file.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["profile"], "unchanged");
    assert_eq!(report["pack"], "updated");
    let rewritten = std::fs::read_to_string(&project).unwrap();
    assert!(
        rewritten.contains(&stale),
        "the lock must pin the flagged pack's digest: {rewritten}"
    );
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--profile",
        profile_file.to_str().unwrap(),
        "--pack",
        pack_file.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
}

/// An edited script is repinned by `project lock`: the pack's inventory
/// digest line is rewritten from the file beside the pack, the project's
/// pack pin follows the rewritten pack bytes, and the project then checks
/// green. One edit, one command, no hand-pasted digests.
#[test]
fn project_lock_repins_an_edited_script_and_the_project_then_checks_green() {
    let fixture_script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/scripts/map.rhai");
    let old_line = format!("    digest: {}", pinned_digest(&fixture_script));
    let mut edited_digest = String::new();
    let (_root, project) = mutated_project(|root| {
        let script = root.join("scripts/map.rhai");
        let contents = std::fs::read_to_string(&script).unwrap();
        std::fs::write(&script, format!("{contents}\n// edited after pinning\n")).unwrap();
        edited_digest = registry_platform_config::sha256_uri(&std::fs::read(&script).unwrap());
    });
    let copy = Path::new(&project).parent().unwrap().to_path_buf();
    let directory = directory_of(&project);
    let (exit, report, stderr) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["profile"], "unchanged", "{report}");
    assert_eq!(report["inventory"], "updated", "{report}");
    assert_eq!(report["pack"], "updated", "{report}");
    let rewritten = std::fs::read_to_string(copy.join("pack.yaml")).unwrap();
    assert!(
        rewritten.contains(&format!("    digest: {edited_digest}")),
        "the lock must repin the script: {rewritten}"
    );
    assert!(
        !rewritten.contains(&old_line),
        "the stale script pin must be gone: {rewritten}"
    );
    // The project's pack pin follows the pack bytes as they now sit, so
    // the check after the lock is green.
    let pin = format!("  digest: {}", pinned_digest(&copy.join("pack.yaml")));
    let rewritten = std::fs::read_to_string(&project).unwrap();
    assert!(
        rewritten.contains(&pin),
        "the pack pin must follow the rewritten pack: {rewritten}"
    );
    let (exit, report, _) = run_json(&["check", &project]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["filesChecked"], 6);
}

/// A lock whose pack pins a file that is missing refuses with the pack's
/// digest-pin code at the inventory entry and writes nothing: there is
/// nothing to hash, so no pin can follow.
#[test]
fn project_lock_with_a_missing_script_file_refuses_and_writes_nothing() {
    let (_root, project) = mutated_project(|root| {
        std::fs::remove_file(root.join("scripts/map.rhai")).unwrap();
    });
    let copy = Path::new(&project).parent().unwrap().to_path_buf();
    let directory = directory_of(&project);
    let before_project = std::fs::read(&project).unwrap();
    let before_pack = std::fs::read(copy.join("pack.yaml")).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapter.pack.digest-pin-required")
        .unwrap();
    assert_eq!(diagnostic["path"], "/scripts/0", "{report}");
    assert_eq!(
        diagnostic["message"], "the pinned file is missing",
        "{diagnostic}"
    );
    assert_eq!(std::fs::read(&project).unwrap(), before_project);
    assert_eq!(std::fs::read(copy.join("pack.yaml")).unwrap(), before_pack);
}

/// An inventory whose digest pins are not in the block form the lock
/// rewrites refuses at the section and writes nothing, even though the
/// project's own pins could be rewritten: a run is all-or-nothing.
#[test]
fn project_lock_refuses_an_inventory_it_cannot_rewrite() {
    let fixture_script =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal/scripts/map.rhai");
    let pinned = pinned_digest(&fixture_script);
    let (_root, project) = mutated_project(|root| {
        let script = root.join("scripts/map.rhai");
        let contents = std::fs::read_to_string(&script).unwrap();
        std::fs::write(&script, format!("{contents}\n// edited after pinning\n")).unwrap();
        let flow = format!("  - {{path: scripts/map.rhai, digest: {pinned}}}");
        edit(
            &root.join("pack.yaml"),
            &format!("  - path: scripts/map.rhai\n    digest: {pinned}"),
            &flow,
        );
    });
    let copy = Path::new(&project).parent().unwrap().to_path_buf();
    let directory = directory_of(&project);
    let before_project = std::fs::read(&project).unwrap();
    let before_pack = std::fs::read(copy.join("pack.yaml")).unwrap();
    let (exit, report, _) = lock_directory(&directory);
    assert_refused(exit, &report, "adapterctl.project-lock-layout");
    let diagnostic = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapterctl.project-lock-layout")
        .unwrap();
    assert_eq!(diagnostic["path"], "/scripts", "{report}");
    assert_eq!(std::fs::read(&project).unwrap(), before_project);
    assert_eq!(std::fs::read(copy.join("pack.yaml")).unwrap(), before_pack);
}

/// A pack that does not decode cannot name its inventory, so the lock
/// warns that the inventory pins were not rewritten and still pins the
/// pack bytes the project names: judging the pack is `check`'s business,
/// and the pins stay honest about the bytes on disk.
#[test]
fn project_lock_warns_when_the_pack_does_not_decode_and_still_pins_the_bytes() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("pack.yaml"),
            "kind: AdapterPack",
            "kind: AdapterPack\nconformanceUnknown: x",
        );
    });
    let copy = Path::new(&project).parent().unwrap().to_path_buf();
    let directory = directory_of(&project);
    let (exit, report, _) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["inventory"], "unchanged", "{report}");
    assert_eq!(report["pack"], "updated", "{report}");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic["code"] == "adapterctl.pack-not-decoded"
                && diagnostic["severity"] == "warning"
        }),
        "{report}"
    );
    let pin = format!("  digest: {}", pinned_digest(&copy.join("pack.yaml")));
    let rewritten = std::fs::read_to_string(&project).unwrap();
    assert!(
        rewritten.contains(&pin),
        "the pack bytes must be pinned as they sit: {rewritten}"
    );
}

/// A full runtime configuration for the minimal project's operation, with
/// one `${NAME}` expression at `oidc.audience` (a plain text member) and
/// another at `audit.retentionDays` when `retention` says so.
fn runtime_with_expressions(retention: &str) -> String {
    format!(
        "apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: case-deployment
endpoints:
  - endpoint: case-api
    baseUrl: https://cases.example.invalid
    credential:
      type: oauth2-client-credentials
      tokenEndpoint: https://token.example.invalid/token
      clientIdRef: secret:env/CASE_API_CLIENT_ID
      clientSecretRef: secret:env/CASE_API_CLIENT_SECRET
      credentialPlacement: basic-header
      maximumCacheSeconds: 3600
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
database:
  runtimeUrlRef: secret:env/CASE_DB_RUNTIME
  migrationUrlRef: secret:env/CASE_DB_MIGRATION
oidc:
  issuers:
    primary:
      issuer: https://issuer.example.invalid
      audience: ${{ADAPTERCTL_TEST_AUDIENCE:-case-api}}
      allowedClients:
      - case-portal
allowedPrivateCidrs:
  - 10.0.0.0/8
audit:
  hashKeyRef: secret:env/CASE_AUDIT_KEY
  path: /var/lib/registry-adapter/audit/audit.jsonl
  retentionDays: {retention}
"
    )
}

/// Write the runtime file beside the copied project and return its path.
fn write_runtime(root: &Path, retention: &str) -> String {
    let path = root.join("runtime.yaml");
    std::fs::write(&path, runtime_with_expressions(retention)).unwrap();
    path.to_str().unwrap().to_owned()
}

/// `anonymousHttps` is a named security acknowledgement. Omission remains
/// closed at the policy layer, while null, booleans, and unknown strings are
/// refused by the shared configuration reader with its typed diagnostics.
#[test]
fn anonymous_https_acknowledgement_has_strict_reader_diagnostics() {
    for (yaml, code) in [
        ("    anonymousHttps: null\n", "config.null-value"),
        ("    anonymousHttps: false\n", "config.expected-string"),
        ("    anonymousHttps: accepted\n", "config.unknown-variant"),
    ] {
        let (_root, project) = mutated_project(|root| {
            let runtime = runtime_with_expressions("90").replace(
                "    baseUrl: https://cases.example.invalid\n",
                &format!("    baseUrl: https://cases.example.invalid\n{yaml}"),
            );
            std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
        });
        let runtime = _root.path().join("minimal").join("runtime.yaml");
        let (exit, report, _) = run_json(&[
            "check",
            &project,
            "--runtime-config",
            runtime.to_str().unwrap(),
        ]);
        assert_refused(exit, &report, code);
        let diagnostic = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|diagnostic| diagnostic["code"] == code)
            .unwrap();
        assert_eq!(diagnostic["path"], "/endpoints/0/anonymousHttps");
    }
}

const CALL_CONTEXT: &str = "authentication:
  callContext:
    trustDomain: https://session.example.invalid
    jwksSource:
      type: static
      documentRef: secret:file/context-jwks
";

fn check_runtime_with(extra: &str) -> (ExitCode, Value) {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(&runtime, runtime_with_expressions("90") + extra).unwrap();
    let (exit, report, stderr) = run_json(&[
        "check",
        &minimal_project(),
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert!(stderr.is_empty());
    (exit, report)
}

#[test]
fn check_requires_the_file_provider_for_call_context() {
    let results = ["", "secretProviders: {environment: {}}\n"]
        .map(|providers| check_runtime_with(&format!("{providers}{CALL_CONTEXT}")));
    assert_eq!(
        results.each_ref().map(|(exit, _)| *exit),
        [ExitCode::from(1); 2],
        "omitted and environment-only providers"
    );
    for (exit, report) in results {
        let code = "config.secret-provider-disabled";
        assert_refused(exit, &report, code);
        assert_eq!(
            diagnostic_path(&report, code),
            "/authentication/callContext/jwksSource/documentRef"
        );
    }
}

#[test]
fn check_refuses_a_database_reference_the_runtime_could_not_resolve() {
    let root = tempfile::tempdir().unwrap();
    let runtime = root.path().join("runtime.yaml");
    for (reference, code) in [
        ("planted-marker", "config.invalid-value"),
        (
            "secret:file/planted-marker",
            "config.secret-provider-disabled",
        ),
    ] {
        let text =
            runtime_with_expressions("90").replace("secret:env/CASE_DB_MIGRATION", reference);
        std::fs::write(&runtime, text).unwrap();
        let (exit, report, _) = run_json(&[
            "check",
            &minimal_project(),
            "--runtime-config",
            runtime.to_str().unwrap(),
        ]);
        assert_refused(exit, &report, code);
        assert_eq!(
            diagnostic_path(&report, code),
            "/database/migrationUrlRef",
            "{reference}"
        );
        assert!(!report.to_string().contains("planted-marker"));
    }
}

#[test]
fn check_validates_call_context_without_mounted_keys() {
    let root = tempfile::tempdir().unwrap();
    let providers = format!(
        "secretProviders:\n  environment: {{}}\n  file:\n    root: '{}'\n",
        root.path().display()
    );
    let (exit, report) = check_runtime_with(&format!("{providers}{CALL_CONTEXT}"));
    assert_eq!(exit, ExitCode::SUCCESS);
    assert_eq!(report["diagnostics"], json!([]));

    for (authentication, code, path) in [
        (
            "authentication: null\n".to_owned(),
            "config.null-value",
            "/authentication",
        ),
        (
            "authentication: {callContext: null}\n".to_owned(),
            "config.null-value",
            "/authentication/callContext",
        ),
        (
            CALL_CONTEXT.replace("secret:file/context-jwks", "secret:env/CONTEXT_JWKS"),
            "config.invalid-value",
            "/authentication/callContext/jwksSource/documentRef",
        ),
    ] {
        let (exit, report) = check_runtime_with(&format!("{providers}{authentication}"));
        assert_refused(exit, &report, code);
        assert_eq!(diagnostic_path(&report, code), path);
    }
}

#[cfg(unix)]
fn assert_runtime_write_policy(runtime: &Path, arguments: &[&str]) {
    for (mode, posture, remedy) in [
        (0o600, "development", None),
        (0o602, "development", Some("o-w")),
        (0o620, "development", None),
        (0o620, "production", Some("g-w")),
    ] {
        std::fs::set_permissions(runtime, std::fs::Permissions::from_mode(mode)).unwrap();
        let mut args = arguments.to_vec();
        args.extend(["--posture", posture]);
        let (exit, report, stderr) = run_json(&args);
        assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
        if let Some(permission) = remedy {
            assert_refused(exit, &report, "platform.runtime-config.unsafe-file");
            let action = report["diagnostics"][0]["suggestedAction"]
                .as_str()
                .unwrap();
            assert!(
                action.contains(&format!("chmod {permission} -- '{}'", runtime.display())),
                "{action}"
            );
        } else {
            assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        }
    }
}

#[cfg(unix)]
#[test]
fn check_refuses_a_runtime_file_writable_by_others() {
    let (root, project) = mutated_project(|_| {});
    let directory = root.path().canonicalize().unwrap().join("minimal");
    std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = write_runtime(&directory, "90");
    assert_runtime_write_policy(
        Path::new(&runtime),
        &["check", &project, "--runtime-config", &runtime],
    );
}

/// `.` never changes which file opens, so `--runtime-config ./runtime.yaml`
/// passes, while a `..` component is still refused as the operator wrote it.
#[test]
fn check_drops_dot_components_and_refuses_parent_components_in_the_runtime_path() {
    let (root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let directory = root.path().join("minimal");
    for (spelling, expected) in [("./runtime.yaml", 0), ("./missing/../runtime.yaml", 1)] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .current_dir(&directory)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args([
                "--format=json",
                "check",
                &project,
                "--runtime-config",
                spelling,
            ])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(output.status.code(), Some(expected), "{report}");
        if expected == 0 {
            assert_eq!(report["diagnostics"], json!([]), "{report}");
        } else {
            let finding = &report["diagnostics"][0];
            assert_eq!(finding["code"], "platform.runtime-config.path", "{report}");
            assert_eq!(finding["source"]["file"], spelling, "{report}");
        }
    }
}

/// Without `--environment` the runtime file is checked the way the runtime
/// reads it before the environment exists: an expression is checked by
/// syntax and position only, and the text member it fills accepts the
/// stand-in (CFG-CHECK-1). No variable is read, so no diagnostic names one.
#[test]
fn the_runtime_file_without_environment_accepts_a_deferred_expression() {
    let (_root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    assert_eq!(report["filesChecked"], 7);
}

/// An expression at `audit.path` defers the path rules without
/// `--environment` (CFG-CHECK-1), and with it the substituted path answers
/// the rules `adapter serve` applies.
#[test]
fn a_deferred_audit_path_is_checked_only_with_the_environment() {
    let (root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let runtime = root.path().join("minimal").join("runtime.yaml");
    let with_path = |path: &str| {
        let text = std::fs::read_to_string(&runtime).unwrap().replace(
            "  path: /var/lib/registry-adapter/audit/audit.jsonl\n",
            &format!("  path: \"{path}\"\n"),
        );
        std::fs::write(&runtime, text).unwrap();
    };
    with_path("${ADAPTERCTL_TEST_AUDIT_PATH}");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["diagnostics"], json!([]), "{report}");

    std::fs::write(&runtime, runtime_with_expressions("90")).unwrap();
    with_path("${ADAPTERCTL_TEST_AUDIT_PATH:-relative/audit.jsonl}");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--environment",
    ]);
    assert_ne!(exit, ExitCode::SUCCESS, "{report}");
    let codes: Vec<(&str, &str)> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            (
                finding["code"].as_str().unwrap(),
                finding["path"].as_str().unwrap(),
            )
        })
        .collect();
    assert_eq!(
        codes,
        [("adapter.runtime.invalid-audit", "/audit/path")],
        "{report}"
    );
}

/// Check the minimal project against a runtime file whose `listener` block is
/// `listener`, one member per line.
fn check_listener(listener: &str) -> (ExitCode, Value) {
    let (root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let block = "  bind: 127.0.0.1:8080\n  tlsTermination: loopback-plaintext\n";
    let text = std::fs::read_to_string(&runtime).unwrap();
    assert!(text.contains(block), "{text}");
    std::fs::write(&runtime, text.replace(block, listener)).unwrap();
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    (exit, report)
}

#[test]
fn a_listener_without_tls_termination_is_refused_at_the_listener() {
    let (exit, report) = check_listener("  bind: 127.0.0.1:8080\n");
    assert_refused(exit, &report, "config.missing-key");
    let finding = &report["diagnostics"][0];
    assert_eq!(finding["path"], "/listener", "{report}");
    assert_eq!(finding["suggestedAction"], "Add `tlsTermination`.");
    assert_eq!(finding["source"]["line"], 14, "{report}");
}

#[test]
fn a_listener_address_its_placement_does_not_allow_is_refused() {
    for (bind, termination) in [
        ("203.0.113.10:8080", "operator-controlled-upstream"),
        ("0.0.0.0:8080", "operator-controlled-upstream"),
        ("10.0.0.10:8080", "loopback-plaintext"),
        ("10.0.0.10:8080", "development-loopback"),
    ] {
        let (exit, report) = check_listener(&format!(
            "  bind: {bind}\n  tlsTermination: {termination}\n"
        ));
        assert_refused(exit, &report, "adapter.runtime.public-bind");
        let [finding] = report["diagnostics"].as_array().unwrap().as_slice() else {
            panic!("{bind} {termination}: {report}");
        };
        assert_eq!(finding["path"], "/listener/bind", "{report}");
        assert_eq!(finding["source"]["line"], 15, "{report}");
        assert!(
            !finding["message"].as_str().unwrap().contains(bind),
            "{report}"
        );
    }
}

#[test]
fn a_listener_address_its_placement_allows_is_accepted() {
    for (bind, placement) in [
        ("127.0.0.1:8080", "loopback-plaintext"),
        ("127.0.0.1:8080", "development-loopback"),
        ("10.0.0.10:8080", "operator-controlled-upstream"),
        (
            "0.0.0.0:8080",
            "operator-controlled-upstream\n  networkExposure: container-private",
        ),
    ] {
        let (exit, report) =
            check_listener(&format!("  bind: {bind}\n  tlsTermination: {placement}\n"));
        assert_eq!(exit, ExitCode::SUCCESS, "{bind} {placement}: {report}");
        assert_eq!(report["diagnostics"], json!([]), "{report}");
    }
}

/// An unfilled expression in any member the address rule reads stops the
/// offline check at that member with a warning, as in `metricsListener`. The
/// public address beside it is not reported.
#[test]
fn an_unfilled_listener_expression_defers_the_address_rule() {
    for (listener, path) in [
        (
            "  bind: ${LISTENER_BIND}\n  tlsTermination: loopback-plaintext\n",
            "/listener/bind",
        ),
        (
            "  bind: 203.0.113.10:8080\n  tlsTermination: ${LISTENER_TLS}\n",
            "/listener/tlsTermination",
        ),
        (
            "  bind: 0.0.0.0:8080\n  tlsTermination: operator-controlled-upstream\n  networkExposure: ${LISTENER_EXPOSURE}\n",
            "/listener/networkExposure",
        ),
    ] {
        let (exit, report) = check_listener(listener);
        assert_eq!(exit, ExitCode::SUCCESS, "{report}");
        let [finding] = report["diagnostics"].as_array().unwrap().as_slice() else {
            panic!("{listener}: {report}");
        };
        assert_eq!(
            finding["code"],
            "platform.runtime-config.check-incomplete",
            "{report}"
        );
        assert_eq!(finding["path"], path, "{report}");
    }
}

/// A v0.60.0 runtime file kept its audit block as `retentionDays` alone.
/// Upgrading, `check` names each member to add, in the order an operator
/// meets them: first `hashKeyRef`, then, with the key added, `path`.
#[test]
fn a_v060_runtime_audit_block_is_refused_naming_the_member_to_add() {
    let (root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let runtime = root.path().join("minimal").join("runtime.yaml");
    let current = std::fs::read_to_string(&runtime).unwrap();
    let audit_block = "audit:\n  hashKeyRef: secret:env/CASE_AUDIT_KEY\n  path: /var/lib/registry-adapter/audit/audit.jsonl\n  retentionDays: 90\n";
    assert!(current.contains(audit_block), "{current}");
    let check = |block: &str| {
        std::fs::write(&runtime, current.replace(audit_block, block)).unwrap();
        let (exit, report, _) = run_json(&[
            "check",
            &project,
            "--runtime-config",
            runtime.to_str().unwrap(),
        ]);
        assert_ne!(exit, ExitCode::SUCCESS, "{report}");
        let diagnostics = report["diagnostics"].as_array().unwrap().clone();
        assert_eq!(diagnostics.len(), 1, "{report}");
        diagnostics[0].clone()
    };

    let missing_key = check("audit:\n  retentionDays: 90\n");
    assert_eq!(missing_key["code"], "config.missing-key");
    assert_eq!(missing_key["path"], "/audit");
    assert_eq!(
        missing_key["message"],
        "the required member `hashKeyRef` is missing"
    );
    assert_eq!(missing_key["suggestedAction"], "Add `hashKeyRef`.");

    let missing_path =
        check("audit:\n  hashKeyRef: secret:env/CASE_AUDIT_KEY\n  retentionDays: 90\n");
    assert_eq!(missing_path["code"], "adapter.runtime.invalid-audit");
    assert_eq!(missing_path["path"], "/audit");
    assert_eq!(
        missing_path["message"],
        "audit.path is required when audit.destination is file or omitted"
    );
    assert_eq!(
        missing_path["suggestedAction"],
        "Add audit.path, the absolute path of the active audit file, or set audit.destination: stdout."
    );
}

/// Without `--environment` an expression in a non-text member is still
/// refused: substitution fills text values only, and the refusal's fix is
/// to write the value or template the whole file (CFG-SEC-2).
#[test]
fn the_runtime_file_without_environment_refuses_an_expression_in_an_integer_member() {
    let (_root, project) = mutated_project(|root| {
        write_runtime(root, "\"${ADAPTERCTL_TEST_RETENTION}\"");
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "config.expected-integer");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let integer = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.expected-integer")
        .unwrap();
    assert_eq!(integer["path"], "/audit/retentionDays", "{report}");
    assert_eq!(
        integer["suggestedAction"],
        "Write the value, or template the whole file."
    );
}

/// A member ending in `Ref` carries a secret reference, so an expression
/// there is refused by position before any variable is read, with or
/// without `--environment` (CFG-SEC-2).
#[test]
fn the_runtime_file_refuses_an_expression_in_a_reference_member() {
    let (_root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "      clientSecretRef: secret:env/CASE_API_CLIENT_SECRET\n",
            "      clientSecretRef: \"${ADAPTERCTL_TEST_CA}\"\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "config.substitution-not-allowed");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let reference = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.substitution-not-allowed")
        .unwrap();
    assert_eq!(
        reference["path"], "/endpoints/0/credential/clientSecretRef",
        "{report}"
    );
}

/// A runtime file carrying the removed `caBundleRef` key is refused with
/// the reader's removed-key diagnostic at the key, naming the
/// `tlsTrustProfile` replacement (CFG-CHANGE-2).
#[test]
fn the_runtime_file_refuses_the_removed_ca_bundle_ref_key() {
    let (_root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "    baseUrl: https://cases.example.invalid\n",
            "    baseUrl: https://cases.example.invalid\n    caBundleRef: secret:file/households-ca.pem\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "config.removed-key");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let removed = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.removed-key")
        .unwrap();
    assert_eq!(removed["path"], "/endpoints/0/caBundleRef", "{report}");
    assert!(
        removed["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains("tlsTrustProfile")),
        "{report}"
    );
}

/// Adapter sources are https or loopback only. A credential bound to a
/// plain-HTTP source beyond loopback is refused once at `baseUrl`, inside a
/// declared private range too, naming the way out. A binding has no
/// `transport` member, so `transport: private-network-plaintext` is refused
/// by the reader at the member, as the runtime's own read refuses it.
#[test]
fn the_runtime_file_refuses_plain_http_beyond_loopback() {
    let (_root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "    baseUrl: https://cases.example.invalid\n",
            "    baseUrl: http://10.0.0.7:8080\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "adapter.runtime.insecure-origin");
    let refused = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|diagnostic| diagnostic["code"] == "adapter.runtime.insecure-origin")
        .collect::<Vec<_>>();
    assert_eq!(refused.len(), 1, "{report}");
    assert_eq!(refused[0]["path"], "/endpoints/0/baseUrl", "{report}");
    assert_eq!(
        refused[0]["suggestedAction"], "Serve the source over https, or reach it on loopback through a sidecar that carries the connection over TLS.",
        "{report}"
    );

    let (_root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "    baseUrl: https://cases.example.invalid\n",
            "    baseUrl: http://10.0.0.7:8080\n    transport: private-network-plaintext\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "config.unknown-key");
    let unknown = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.unknown-key")
        .unwrap();
    assert_eq!(unknown["path"], "/endpoints/0/transport", "{report}");
}

/// A project binding still writing the renamed `asyncCompletion.mode` is
/// refused with the reader's removed-key diagnostic at the key, naming the
/// `type` replacement (CFG-CHANGE-2).
#[test]
fn the_project_refuses_the_renamed_async_completion_mode_key() {
    let (_root, project) = mutated_project(|root| {
        let path = root.join("project.yaml");
        let text = std::fs::read_to_string(&path).unwrap().replace(
            "    route: createCase\n    maximumUpstreamCalls: 5\n",
            "    route: createCase\n    maximumUpstreamCalls: 5\n    asyncCompletion:\n      mode: status-link\n",
        );
        std::fs::write(path, text).unwrap();
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.removed-key");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let removed = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.removed-key")
        .unwrap();
    assert_eq!(
        removed["path"], "/bindings/1/asyncCompletion/mode",
        "{report}"
    );
    assert!(
        removed["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains("type: status-link")),
        "{report}"
    );
}

/// With `--environment` an expression naming an unset variable is refused
/// at the member, naming the variable and never its value (CFG-SEC-2,
/// CFG-SEC-3).
#[test]
fn the_runtime_file_with_environment_refuses_an_unset_variable() {
    let (_root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "${ADAPTERCTL_TEST_AUDIENCE:-case-api}",
            "${ADAPTERCTL_TEST_UNSET}",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--environment",
    ]);
    assert_refused(exit, &report, "config.substitution");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    let substitution = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == "config.substitution")
        .unwrap();
    assert_eq!(
        substitution["path"], "/oidc/issuers/primary/audience",
        "{report}"
    );
    assert_eq!(
        substitution["message"],
        "the environment variable ADAPTERCTL_TEST_UNSET is unset or empty"
    );
    assert_eq!(
        substitution["suggestedAction"],
        "Set ADAPTERCTL_TEST_UNSET in the runtime's environment, or write a fallback as ${ADAPTERCTL_TEST_UNSET:-fallback}."
    );
}

/// With `--environment` a set variable fills the member and the check
/// reads every value (CFG-CHECK-1); the value itself is never printed.
#[test]
fn the_runtime_file_with_environment_fills_a_set_variable() {
    let (_root, project) = mutated_project(|root| {
        write_runtime(root, "90");
    });
    let runtime = _root.path().join("minimal").join("runtime.yaml");
    std::env::set_var("ADAPTERCTL_TEST_AUDIENCE", "resolved-audience");
    let (exit, report, stderr) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--environment",
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(!stderr.contains("resolved-audience"), "{stderr}");
}

/// Assert a parser usage refusal in JSON mode: exit 2, empty stderr,
/// `usage-error`, the expected message, and no echoed path value (CFG-SEC-3).
fn assert_usage_refusal(
    exit: ExitCode,
    report: &Value,
    stderr: &[u8],
    expected_message: &str,
    sentinel: &str,
) {
    assert_eq!(exit, ExitCode::from(2), "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(stderr));
    assert_eq!(report["command"], "usage", "{report}");
    assert_eq!(report["status"], "usage-error", "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"], "adapterctl.usage-invalid",
        "{report}"
    );
    assert!(
        report["diagnostics"][0]["message"]
            .as_str()
            .is_some_and(|message| message.starts_with(expected_message)),
        "{report}"
    );
    let rendered = report.to_string();
    assert!(
        !rendered.contains(sentinel),
        "refusal must not repeat file path values: {rendered}"
    );
}

/// The retired `--runtime` flag on `check` is refused with exit 2 and no
/// hidden alias (CFG-CHANGE-1, CFG-CLI-1).
#[test]
fn check_refuses_retired_runtime_flag() {
    let sentinel = "sentinel-check-runtime-7f3a9c";
    let missing = format!("/nonexistent/{sentinel}.yaml");
    let (exit, report, stderr) = run_json(&["check", &minimal_project(), "--runtime", &missing]);
    assert_usage_refusal(
        exit,
        &report,
        &stderr,
        "unexpected argument --runtime",
        sentinel,
    );
}

/// `--environment` without a runtime file to read is a usage error: there
/// is nothing to fill.
#[test]
fn environment_without_a_runtime_file_is_a_usage_error() {
    let (exit, report, stderr) = run_json(&["check", &minimal_project(), "--environment"]);
    assert_eq!(exit, ExitCode::from(2));
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["status"], "usage-error");
    assert!(
        report["diagnostics"][0]["message"].as_str().is_some_and(
            |message| message.starts_with("missing required argument --runtime-config")
        ),
        "{report}"
    );
}

/// An environment expression in an authored file is refused where it is
/// written (CFG-SEC-2): the pin the project carries for the profile adds
/// no diagnostic beside the reader's refusal, and the lock still pins the
/// refused bytes, so the repair is the value, not the pin.
#[test]
fn an_expression_in_an_authored_file_is_refused_where_it_is_written() {
    let (_root, project) = mutated_project(|root| {
        edit(
            &root.join("profile.yaml"),
            "version: ",
            "version: \"${ADAPTERCTL_TEST_VERSION}\" # ",
        );
    });
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "config.substitution-not-allowed");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics.len(),
        1,
        "the pin must not add a diagnostic beside the reader's: {report}"
    );
    assert_eq!(diagnostics[0]["path"], "/version", "{report}");
    assert_eq!(
        diagnostics[0]["suggestedAction"],
        "Write the value in the authored file directly."
    );
    let directory = directory_of(&project);
    let (exit, report, _) = lock_directory(&directory);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert_eq!(report["profile"], "updated");
}

// ------------------------------------------------------------------------
// GraphQL query files: the pinned file parses and the endpoint's
// operation is one it declares.

/// The valid pinned query the graphql tests use, and its sha256 digest.
const CASES_QUERY: &str =
    "query casesByType($type: String!) {\n  cases(type: $type) {\n    id\n  }\n}\n";
const CASES_QUERY_DIGEST: &str =
    "sha256:47c99d9134c4cd899c5e62082c182d1e396ecde75885af5c1907887c638ce24a";

const CASES_MUTATION: &str =
    "mutation casesByType($type: String!) {\n  cases(type: $type) {\n    id\n  }\n}\n";

/// A query document no parser accepts, and its sha256 digest.
const BROKEN_QUERY: &str = "query casesByType($type: String!) {\n  cases(type: $type)\n";
const BROKEN_QUERY_DIGEST: &str =
    "sha256:107613ff0621aaf624701eca66619eb1cc81c3ba9cc97b3cc7e08e382aa337d2";

/// A copy of the minimal fixture turned into a graphql pack: the pinned
/// query file, a graphql endpoint naming `operation_name`, and the
/// graphql capability, repinned so the project's pack digest matches the
/// edited pack.
fn graphql_project(query: &str, digest: &str, operation_name: &str) -> (tempfile::TempDir, String) {
    let root = tempfile::tempdir().unwrap();
    let copy = root.path().join("minimal");
    copy_fs(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/minimal"),
        &copy,
    );
    let query_file = copy.join("queries/cases-by-type.graphql");
    std::fs::create_dir_all(query_file.parent().unwrap()).unwrap();
    std::fs::write(&query_file, query).unwrap();
    edit(
        &copy.join("pack.yaml"),
        "queryFiles: []",
        &format!("queryFiles:\n  - path: queries/cases-by-type.graphql\n    digest: {digest}"),
    );
    edit(
        &copy.join("pack.yaml"),
        "      - id: cases-create\n        idempotentUpstream: true\nrouteTemplates:\n",
        &format!(
            "      - id: cases-create\n        idempotentUpstream: true\n  - id: case-graphql\n    component: graphql\n    authentication:\n      type: none\n    attemptTimeoutMilliseconds: 10000\n    maximumResponseBytes: 1048576\n    operationName: {operation_name}\n    queryFile: queries/cases-by-type.graphql\n    operations:\n      - id: cases-by-type\n        idempotentUpstream: true\n        graphql: query\nrouteTemplates:\n"
        ),
    );
    edit(
        &copy.join("pack.yaml"),
        "    - http\n",
        "    - http\n    - graphql\n",
    );
    let directory = directory_of(copy.join("project.yaml").to_str().unwrap());
    let (exit, report, stderr) = lock_directory(&directory);
    assert_eq!(
        exit,
        ExitCode::SUCCESS,
        "the edited pack must repin: {report} {}",
        String::from_utf8_lossy(&stderr)
    );
    (root, copy.join("project.yaml").to_str().unwrap().to_owned())
}

/// A graphql pack whose pinned query parses and whose endpoint names an
/// operation the file declares checks green, one file more than the
/// minimal fixture.
#[test]
fn a_graphql_pack_whose_operation_is_declared_checks_green() {
    let (_root, project) = graphql_project(CASES_QUERY, CASES_QUERY_DIGEST, "casesByType");
    let (exit, report, stderr) = run_json(&["check", &project]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    assert_eq!(report["filesChecked"], 7, "{report}");
    assert_eq!(report["diagnostics"], json!([]));
}

/// A pinned query file no GraphQL parser accepts refuses at its
/// inventory entry.
#[test]
fn a_query_file_that_does_not_parse_refuses_with_the_query_code() {
    let (_root, project) = graphql_project(BROKEN_QUERY, BROKEN_QUERY_DIGEST, "casesByType");
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.graphql-query-invalid");
    assert_eq!(
        diagnostic_path(&report, "adapter.pack.graphql-query-invalid"),
        "/queryFiles/0",
        "{report}"
    );
}

#[test]
fn an_oversized_sparse_query_file_is_refused_without_reading_its_length() {
    let (_root, project) = graphql_project(CASES_QUERY, CASES_QUERY_DIGEST, "casesByType");
    let query = Path::new(&project)
        .parent()
        .expect("the project has a directory")
        .join("queries/cases-by-type.graphql");
    std::fs::OpenOptions::new()
        .write(true)
        .open(query)
        .expect("the query file opens")
        .set_len(1024 * 1024 * 1024)
        .expect("the sparse length is set");

    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.digest-pin-required");
    assert_eq!(
        diagnostic_path(&report, "adapter.pack.digest-pin-required"),
        "/queryFiles/0",
        "{report}"
    );
}

/// An endpoint naming an operation the pinned query file does not
/// declare refuses at the endpoint's operationName member.
#[test]
fn an_operation_the_query_file_does_not_declare_refuses_with_the_operation_code() {
    let (_root, project) = graphql_project(CASES_QUERY, CASES_QUERY_DIGEST, "missingOperation");
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.graphql-operation-unknown");
    assert_eq!(
        diagnostic_path(&report, "adapter.pack.graphql-operation-unknown"),
        "/endpoints/1/operationName",
        "{report}"
    );
}

#[test]
fn a_graphql_endpoint_without_an_operation_name_is_refused() {
    let (_root, project) = graphql_project(CASES_QUERY, CASES_QUERY_DIGEST, "casesByType");
    let pack = Path::new(&project).with_file_name("pack.yaml");
    edit(&pack, "    operationName: casesByType\n", "");
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(exit, &report, "adapter.pack.graphql-operation-required");
    assert_eq!(
        diagnostic_path(&report, "adapter.pack.graphql-operation-required"),
        "/endpoints/1/operationName",
        "{report}"
    );
}

#[test]
fn a_declared_graphql_kind_must_match_the_pinned_operation() {
    let digest = registry_platform_config::sha256_uri(CASES_MUTATION.as_bytes());
    let (_root, project) = graphql_project(CASES_MUTATION, &digest, "casesByType");
    let (exit, report, _) = run_json(&["check", &project]);
    assert_refused(
        exit,
        &report,
        "adapter.pack.graphql-operation-kind-mismatch",
    );
    assert_eq!(
        diagnostic_path(&report, "adapter.pack.graphql-operation-kind-mismatch"),
        "/endpoints/1/operations/0/graphql",
        "{report}"
    );
}

/// A passing `job check` report carries the same `diagnostics` list every
/// other check report does, empty when nothing was found, so a consumer
/// reads one report shape across commands.
#[test]
fn a_passing_job_check_reports_an_empty_diagnostics_list() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job")
        .canonicalize()
        .unwrap();
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let (exit, report, stderr) = run_json(&[
        "job",
        "check",
        &path("pack.yaml"),
        &path("job.yaml"),
        "--runtime-config",
        &path("job-runtime.yaml"),
        "--profile",
        &path("profile.yaml"),
        "--project-file",
        &path("project.yaml"),
    ]);
    assert_eq!(
        exit,
        ExitCode::SUCCESS,
        "{report} {}",
        String::from_utf8_lossy(&stderr)
    );
    assert_eq!(report["diagnostics"], json!([]), "{report}");
    assert_eq!(report["filesChecked"], 5, "{report}");
}

#[cfg(unix)]
#[test]
fn job_check_refuses_a_runtime_file_writable_by_others() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let root = tempfile::tempdir().unwrap();
    std::fs::set_permissions(root.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let runtime = root.path().canonicalize().unwrap().join("job-runtime.yaml");
    std::fs::write(&runtime, base_job_text("job-runtime.yaml")).unwrap();
    assert_runtime_write_policy(
        &runtime,
        &[
            "job",
            "check",
            &path("pack.yaml"),
            &path("job.yaml"),
            "--runtime-config",
            runtime.to_str().unwrap(),
            "--profile",
            &path("profile.yaml"),
            "--project-file",
            &path("project.yaml"),
        ],
    );
}

fn job_directory_without_runtime() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    // Keep the pack separate so a lookup beside the job cannot pass by accident.
    let pack = root.path().join("pack");
    std::fs::create_dir(&pack).unwrap();
    #[cfg(unix)]
    for directory in [root.path(), pack.as_path()] {
        std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    for name in ["pack.yaml", "profile.yaml", "project.yaml"] {
        std::fs::write(pack.join(name), base_job_text(name)).unwrap();
    }
    for name in ["job.yaml", "map.rhai"] {
        std::fs::write(root.path().join(name), base_job_text(name)).unwrap();
    }
    root
}

fn job_check_in(directory: &Path, pack: &str, flags: &[&str], expected: u8) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .current_dir(directory)
        .env_remove("REGISTRY_STACK_POSTURE")
        .args(["--format=json", "job", "check", pack, "job.yaml"])
        .args(flags)
        .output()
        .unwrap();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(i32::from(expected)),
        "{pack} {flags:?}: {report}"
    );
    assert_envelope(&output.stdout, &report, ExitCode::from(expected));
    report
}

#[test]
fn job_check_rejects_parent_components_before_looking_for_the_runtime() {
    let root = job_directory_without_runtime();
    for (pack, flags, runtime) in [
        (
            "pack/pack.yaml",
            &["--runtime-config", "missing/../job-runtime.yaml"][..],
            "missing/../job-runtime.yaml",
        ),
        (
            "./pack/pack.yaml",
            &["--runtime-config", "./missing/../job-runtime.yaml"][..],
            "./missing/../job-runtime.yaml",
        ),
    ] {
        let report = job_check_in(root.path(), pack, flags, 1);
        let finding = &report["diagnostics"][0];
        assert_eq!(finding["code"], "platform.runtime-config.path", "{report}");
        assert_eq!(finding["source"]["file"], runtime, "{report}");
    }
}

fn assert_job_runtime_unavailable(directory: &Path) {
    for flags in [&["--runtime-config", "pack/job-runtime.yaml"][..], &[]] {
        let report = job_check_in(directory, "pack/pack.yaml", flags, 3);
        assert_eq!(report["status"], "operational-failure", "{report}");
        if !flags.is_empty() {
            assert!(
                !report["diagnostics"][0]["message"]
                    .as_str()
                    .unwrap()
                    .contains("no runtime config was given"),
                "{report}"
            );
        }
    }
}

#[test]
fn job_check_reports_an_absent_runtime_as_unavailable() {
    let root = job_directory_without_runtime();
    assert_job_runtime_unavailable(root.path());
}

/// `.` never changes which file opens, so a pack typed as `./pack/pack.yaml`
/// or a runtime typed as `./pack/job-runtime.yaml` reaches the file itself.
#[test]
fn job_check_drops_dot_components_before_looking_for_the_runtime() {
    let root = job_directory_without_runtime();
    for flags in [
        &["--runtime-config", "./pack/job-runtime.yaml"][..],
        &["--runtime-config", "pack/./job-runtime.yaml"][..],
        &[],
    ] {
        let report = job_check_in(root.path(), "./pack/pack.yaml", flags, 3);
        assert_eq!(report["status"], "operational-failure", "{report}");
        assert_ne!(
            report["diagnostics"][0]["code"], "platform.runtime-config.path",
            "{report}"
        );
    }
}

#[cfg(unix)]
#[test]
fn job_check_reports_an_unreadable_runtime_as_unavailable() {
    let root = job_directory_without_runtime();
    let runtime = root.path().join("pack/job-runtime.yaml");
    std::fs::write(&runtime, base_job_text("job-runtime.yaml")).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o000)).unwrap();
    // Root and privileged test runners may still be able to read this file.
    match std::fs::File::open(&runtime) {
        Ok(_) => return,
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied),
    }
    assert_job_runtime_unavailable(root.path());
}

#[cfg(unix)]
#[test]
fn job_check_refuses_a_directory_or_dangling_link_as_an_unsafe_runtime() {
    let root = job_directory_without_runtime();
    std::fs::create_dir(root.path().join("pack/job-runtime.yaml")).unwrap();
    let linked = job_directory_without_runtime();
    std::os::unix::fs::symlink("missing.yaml", linked.path().join("pack/job-runtime.yaml"))
        .unwrap();
    for directory in [root.path(), linked.path()] {
        for flags in [&["--runtime-config", "pack/job-runtime.yaml"][..], &[]] {
            let report = job_check_in(directory, "pack/pack.yaml", flags, 1);
            let finding = &report["diagnostics"][0];
            assert_eq!(
                finding["code"], "platform.runtime-config.unsafe-file",
                "{report}"
            );
            assert_eq!(
                finding["source"]["file"], "pack/job-runtime.yaml",
                "{report}"
            );
        }
    }
}

/// The retired `--runtime` flag on `job check` is refused in isolation with
/// exit 2 and no value leakage (CFG-CHANGE-1, CFG-SEC-3).
#[test]
fn job_check_refuses_retired_runtime_flag() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let sentinel = "sentinel-job-runtime-7f3a9c";
    let missing = format!("/nonexistent/{sentinel}.yaml");
    let (exit, report, stderr) = run_json(&[
        "job",
        "check",
        &path("pack.yaml"),
        &path("job.yaml"),
        "--runtime",
        &missing,
    ]);
    assert_usage_refusal(
        exit,
        &report,
        &stderr,
        "unexpected argument --runtime",
        sentinel,
    );
}

/// The retired `--project` flag on `job check` (paired with `--profile` in an
/// otherwise valid invocation) is refused with exit 2 and no value leakage
/// (CFG-CLI-1, CFG-SEC-3).
#[test]
fn job_check_refuses_retired_project_flag() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();
    let sentinel = "sentinel-job-project-7f3a9c";
    let missing = format!("/nonexistent/{sentinel}.yaml");
    let (exit, report, stderr) = run_json(&[
        "job",
        "check",
        &path("pack.yaml"),
        &path("job.yaml"),
        "--profile",
        &path("profile.yaml"),
        "--project",
        &missing,
    ]);
    assert_usage_refusal(
        exit,
        &report,
        &stderr,
        "unexpected argument --project",
        sentinel,
    );
}

/// `--project-file` and `--profile` on `job check` are required together:
/// passing either one alone is a usage error naming the missing partner.
#[test]
fn job_check_requires_project_file_and_profile_together() {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job");
    let path = |name: &str| base.join(name).to_str().unwrap().to_owned();

    let profile_sentinel = "sentinel-job-profile-7f3a9c";
    let missing_profile = format!("/nonexistent/{profile_sentinel}.yaml");
    let (exit, report, stderr) = run_json(&[
        "job",
        "check",
        &path("pack.yaml"),
        &path("job.yaml"),
        "--profile",
        &missing_profile,
    ]);
    assert_usage_refusal(
        exit,
        &report,
        &stderr,
        "missing required argument --project-file",
        profile_sentinel,
    );

    let project_sentinel = "sentinel-job-project-file-7f3a9c";
    let missing_project = format!("/nonexistent/{project_sentinel}.yaml");
    let (exit, report, stderr) = run_json(&[
        "job",
        "check",
        &path("pack.yaml"),
        &path("job.yaml"),
        "--project-file",
        &missing_project,
    ]);
    assert_usage_refusal(
        exit,
        &report,
        &stderr,
        "missing required argument --profile",
        project_sentinel,
    );
}

/// Run `job check` over the base job with one artifact replaced by
/// `text`; the other artifacts stay where the fixture keeps them.
fn job_check_with(replaced: &str, text: &str, extra: &[&str]) -> (ExitCode, Value, Vec<u8>) {
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job")
        .canonicalize()
        .unwrap();
    let root = tempfile::tempdir().unwrap();
    std::fs::write(root.path().join(replaced), text).unwrap();
    if replaced == "job.yaml" {
        std::fs::write(root.path().join("map.rhai"), base_job_text("map.rhai")).unwrap();
    }
    let path = |name: &str| {
        let chosen = if name == replaced {
            root.path().join(name)
        } else {
            base.join(name)
        };
        chosen.to_str().unwrap().to_owned()
    };
    let (pack, job, runtime, profile, project) = (
        path("pack.yaml"),
        path("job.yaml"),
        path("job-runtime.yaml"),
        path("profile.yaml"),
        path("project.yaml"),
    );
    let mut arguments = vec![
        "job",
        "check",
        pack.as_str(),
        job.as_str(),
        "--runtime-config",
        runtime.as_str(),
        "--profile",
        profile.as_str(),
        "--project-file",
        project.as_str(),
    ];
    arguments.extend_from_slice(extra);
    run_json(&arguments)
}

fn base_job_text(name: &str) -> String {
    std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/fixtures/corpus/base-job")
            .join(name),
    )
    .unwrap()
}

/// The located findings of a refusal, as (code, path, line) tuples.
fn located(report: &Value) -> Vec<(String, String, Option<u64>)> {
    report["diagnostics"]
        .as_array()
        .unwrap_or_else(|| panic!("no diagnostics list: {report}"))
        .iter()
        .map(|diagnostic| {
            (
                diagnostic["code"].as_str().unwrap_or_default().to_owned(),
                diagnostic["path"].as_str().unwrap_or_default().to_owned(),
                diagnostic["source"]["line"].as_u64(),
            )
        })
        .collect()
}

/// A job the reader refuses reports the reader's own located finding,
/// including the code, pointer, and source line an author fixes, not one
/// folded root refusal.
#[test]
fn a_job_the_reader_refuses_reports_the_located_finding() {
    let base = base_job_text("job.yaml");
    let line = base.lines().count() as u64 + 1;
    let text = format!("{base}conformanceFirst: 1\n");
    let (exit, report, _) = job_check_with("job.yaml", &text, &[]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    let found = located(&report);
    assert!(
        found.contains(&(
            "config.unknown-key".to_owned(),
            "/conformanceFirst".to_owned(),
            Some(line)
        )),
        "{report}"
    );
    assert!(
        !found
            .iter()
            .any(|(code, _, _)| code == "adapter.artifact.refused"),
        "{report}"
    );
}

/// A job runtime config the loader refuses reports the loader's located
/// finding, including code, pointer, and source line, not one folded
/// runtime refusal.
#[test]
fn a_job_runtime_the_loader_refuses_reports_the_located_finding() {
    let base = base_job_text("job-runtime.yaml");
    let line = base.lines().count() as u64 + 1;
    let text = format!("{base}conformanceFirst: 1\n");
    let root = job_directory_without_runtime();
    std::fs::write(root.path().join("job-runtime.yaml"), text).unwrap();
    let report = job_check_in(
        root.path(),
        "pack/pack.yaml",
        &[
            "--runtime-config",
            "job-runtime.yaml",
            "--profile",
            "pack/profile.yaml",
            "--project-file",
            "pack/project.yaml",
        ],
        1,
    );
    assert_eq!(
        report["diagnostics"][0]["source"],
        json!({"file": "job-runtime.yaml", "line": line, "column": 1}),
        "{report}"
    );
    let found = located(&report);
    assert!(
        found.contains(&(
            "config.unknown-key".to_owned(),
            "/conformanceFirst".to_owned(),
            Some(line)
        )),
        "{report}"
    );
    assert!(
        !found
            .iter()
            .any(|(code, _, _)| code == "platform.runtime-config.refused"),
        "{report}"
    );
}

#[test]
fn the_job_runtime_refuses_facade_caller_members() {
    let base = base_job_text("job-runtime.yaml");
    for (member, value) in [("oidc", "{}"), ("allowedClients", "[case-portal]")] {
        let text = format!("{base}{member}: {value}\n");
        let (exit, report, _) = job_check_with("job-runtime.yaml", &text, &[]);
        assert_eq!(exit, ExitCode::from(1), "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| {
                    item["code"] == "config.unknown-key" && item["path"] == format!("/{member}")
                }),
            "{report}"
        );
    }
}

/// `job check` takes `--deny-warnings` like every checking command, and a
/// job with no warning still passes with it.
#[test]
fn job_check_accepts_deny_warnings() {
    let (exit, report, stderr) =
        job_check_with("job.yaml", &base_job_text("job.yaml"), &["--deny-warnings"]);
    assert_eq!(
        exit,
        ExitCode::SUCCESS,
        "{report} {}",
        String::from_utf8_lossy(&stderr)
    );
}

/// The refusal target is a path in the mapping's target syntax, a bounded
/// plain string, not an identifier another system issues.
#[test]
fn the_expectation_target_is_a_bounded_plain_string_in_the_target_syntax() {
    let root = tempfile::tempdir().unwrap();
    let output = root.path().join("schemas").to_str().unwrap().to_owned();
    let (exit, report, _) = run_json(&["schemas", "--output-dir", &output]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let text = std::fs::read_to_string(
        root.path()
            .join("schemas/preview-expectations.v1alpha1.schema.json"),
    )
    .unwrap();
    let schema: serde_json::Value = serde_json::from_str(&text).unwrap();
    let target = &schema["$defs"]["SampleExpectation"]["oneOf"][1]["properties"]["target"];
    assert!(target.get("$ref").is_none(), "{target}");
    assert_eq!(target["maxLength"], 256, "{target}");
    assert!(
        target["description"].as_str().unwrap().contains("target"),
        "{target}"
    );
}

#[test]
fn check_reports_default_explicit_and_invalid_postures() {
    let project = minimal_project();
    let (_, report, _) = run_json(&["check", &project]);
    assert_eq!(
        report["posture"],
        json!({"value": "production", "source": "default"})
    );
    let (_, report, _) = run_json(&["check", &project, "--posture", "development"]);
    assert_eq!(
        report["posture"],
        json!({"value": "development", "source": "flag"})
    );
    let (exit, report, _) = run_json(&["check", &project, "--posture", "invalid"]);
    assert_eq!(exit, ExitCode::from(2));
    assert_eq!(report["status"], "usage-error");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "platform.posture.invalid-value"
    );
}

#[test]
fn check_reports_insecure_issuer_http_in_both_postures() {
    let (root, project) = mutated_project(|root| {
        let runtime = runtime_with_expressions("90").replace(
            "      issuer: https://issuer.example.invalid\n",
            "      issuer: http://issuer.example.invalid\n      allowInsecureHttp: true\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    for (flags, expected_exit, severity) in [
        (&[][..], ExitCode::from(1), "error"),
        (
            &["--deny-warnings", "--posture", "development"][..],
            ExitCode::SUCCESS,
            "warning",
        ),
    ] {
        let mut args = vec![
            "check",
            &project,
            "--runtime-config",
            runtime.to_str().unwrap(),
        ];
        args.extend_from_slice(flags);
        let (exit, report, _) = run_json(&args);
        assert_eq!(exit, expected_exit, "{report}");
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| {
                    finding["code"] == "platform.posture.insecure-issuer-http"
                        && finding["path"] == "/oidc/issuers/primary/allowInsecureHttp"
                        && finding["severity"] == severity
                }),
            "{report}"
        );
    }
}

fn assert_unknown_foreign_block(report: &Value, expected_path: &str, forbidden_transport: &str) {
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics array");
    assert!(
        diagnostics
            .iter()
            .any(|item| item["code"] == "config.unknown-key" && item["path"] == expected_path)
            && diagnostics.iter().all(|item| {
                item["code"] != "config.removed-key"
                    && !item["suggestedAction"]
                        .as_str()
                        .unwrap_or_default()
                        .contains(forbidden_transport)
            }),
        "expected config.unknown-key at {expected_path} without mislabeling {forbidden_transport}"
    );
}

fn assert_retired_plaintext_report(
    report: &Value,
    stderr: &[u8],
    label: &str,
    (block, foreign_block): (&str, &str),
    expected_line: usize,
    canary: &str,
) {
    let pointer = format!("/{block}/testOnlyPlaintext");
    let expected_transport = format!("{block}.transport");
    let forbidden_prefix = format!("{foreign_block}.");
    let report_text = report.to_string();
    let stderr_text = String::from_utf8_lossy(stderr);
    assert!(
        !report_text.contains(canary) && !stderr_text.contains(canary),
        "{label}: refusal leaked canary"
    );
    let finding = report["diagnostics"]
        .as_array()
        .expect("diagnostics array")
        .iter()
        .find(|item| item["path"] == pointer)
        .unwrap_or_else(|| panic!("{label}: missing diagnostic at {pointer}"));
    let message = finding["message"].as_str().expect("diagnostic message");
    let action = finding["suggestedAction"]
        .as_str()
        .expect("diagnostic suggestedAction");
    assert!(
        finding["code"] == "config.removed-key"
            && finding["source"]["line"] == json!(expected_line)
            && finding["source"]["column"] == json!(3)
            && action.contains(&expected_transport),
        "{label}: unexpected removed-key diagnostic at {pointer}"
    );
    assert!(
        [canary, forbidden_prefix.as_str()]
            .iter()
            .all(|forbidden| !message.contains(forbidden) && !action.contains(forbidden)),
        "{label}: diagnostic leaked canary or mislabeled {forbidden_prefix}"
    );
}

#[test]
fn check_points_to_the_retired_database_key() {
    let (root, project) = mutated_project(|_| {});
    let runtime = root.path().join("minimal/runtime.yaml");
    let runtime_str = runtime.to_str().unwrap();

    std::fs::write(
        &runtime,
        format!(
            "{}store:\n  testOnlyPlaintext: true\n",
            runtime_with_expressions("90")
        ),
    )
    .unwrap();
    let (exit, report, _) = run_json(&["check", &project, "--runtime-config", runtime_str]);
    assert_eq!(exit, ExitCode::from(1), "facade check must refuse /store");
    assert_unknown_foreign_block(&report, "/store", "store.transport");

    let canary = "SYNTHETIC_FACADE_CHECK_CANARY";
    for (label, transport, scalar) in [
        (
            "loopback/canary",
            "  transport: loopback-plaintext\n",
            canary,
        ),
        ("omitted/true", "", "true"),
    ] {
        let text = runtime_with_expressions("90").replace(
            "database:\n",
            &format!("database:\n{transport}  testOnlyPlaintext: {scalar}\n"),
        );
        let expected_line = text
            .lines()
            .position(|entry| entry.starts_with("  testOnlyPlaintext:"))
            .expect("retired key line")
            + 1;
        std::fs::write(&runtime, text).unwrap();

        let (exit, report, stderr) =
            run_json(&["check", &project, "--runtime-config", runtime_str]);
        assert_eq!(exit, ExitCode::from(1), "{label}: check expected exit 1");
        assert_retired_plaintext_report(
            &report,
            &stderr,
            label,
            ("database", "store"),
            expected_line,
            canary,
        );

        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .args([
                "--format=json",
                "provision",
                "--runtime-config",
                runtime_str,
                "--print-sql",
            ])
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "{label}: provision expected exit 1"
        );
        let stdout_text = String::from_utf8(output.stdout).unwrap();
        assert!(!stdout_text.contains(canary), "{label}: provision leaked");
        let provision_report: Value = serde_json::from_str(&stdout_text).unwrap();
        assert_eq!(
            provision_report["executed"],
            json!(false),
            "{label}: provision must not execute"
        );
        assert_retired_plaintext_report(
            &provision_report,
            &output.stderr,
            label,
            ("database", "store"),
            expected_line,
            canary,
        );
    }
}

#[test]
fn job_check_points_to_the_retired_store_key() {
    let base = base_job_text("job-runtime.yaml");

    let with_database = format!("{base}database:\n  testOnlyPlaintext: true\n");
    let (exit, report, _) = job_check_with("job-runtime.yaml", &with_database, &[]);
    assert_eq!(exit, ExitCode::from(1), "job check must refuse /database");
    assert_unknown_foreign_block(&report, "/database", "database.transport");

    let canary = "SYNTHETIC_JOB_CHECK_CANARY";
    for (label, transport, scalar) in [
        (
            "loopback/canary",
            "  transport: loopback-plaintext\n",
            canary,
        ),
        ("omitted/false", "", "false"),
    ] {
        let text = format!(
            "{base}store:\n  runtimeUrlRef: secret:env/JOB_DB\n{transport}  testOnlyPlaintext: {scalar}\n"
        );
        let expected_line = text.lines().count();
        let (exit, report, stderr) = job_check_with("job-runtime.yaml", &text, &[]);
        assert_eq!(
            exit,
            ExitCode::from(1),
            "{label}: job check expected exit 1"
        );
        assert_retired_plaintext_report(
            &report,
            &stderr,
            label,
            ("store", "database"),
            expected_line,
            canary,
        );
    }
}

#[test]
fn check_reports_explicit_anonymous_https() {
    let (root, project) = mutated_project(|root| {
        let pack = root.join("pack.yaml");
        let text = std::fs::read_to_string(&pack).unwrap();
        let old_digest = registry_platform_config::sha256_uri(text.as_bytes());
        let text = text.replace("type: oauth2-client-credentials", "type: none");
        let new_digest = registry_platform_config::sha256_uri(text.as_bytes());
        std::fs::write(pack, text).unwrap();
        let project = root.join("project.yaml");
        let text = std::fs::read_to_string(&project).unwrap();
        std::fs::write(project, text.replace(&old_digest, &new_digest)).unwrap();
        let mut runtime = runtime_with_expressions("90");
        let start = runtime.find("    credential:\n").unwrap();
        let end = runtime.find("listener:\n").unwrap();
        runtime.replace_range(
            start..end,
            "    anonymousHttps: operator-approved\n    credential: {type: none}\n",
        );
        std::fs::write(root.join("runtime.yaml"), runtime).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--deny-warnings",
    ]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert_eq!(settings.len(), 1, "{report}");
    let setting = &settings[0];
    assert_eq!(setting["code"], "adapter.posture.anonymous-https");
    assert_eq!(setting["pointer"], "/endpoints/0/anonymousHttps");
    assert_eq!(setting["file"], runtime.to_str().unwrap());
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .all(|finding| { finding["code"] != "adapter.posture.anonymous-https" }),
        "{report}"
    );
}

#[test]
fn job_check_lists_private_transport_in_development_and_refuses_it_in_production() {
    let runtime = format!(
        "{}store:\n  runtimeUrlRef: secret:env/JOB_DB\n  transport: private-network-plaintext\n",
        base_job_text("job-runtime.yaml")
    );
    let root = job_directory_without_runtime();
    std::fs::write(root.path().join("job-runtime.yaml"), &runtime).unwrap();
    for (flags, expected_exit, severity) in [
        (&[][..], 1, "error"),
        (&["--posture", "production"][..], 1, "error"),
        (
            &["--deny-warnings", "--posture", "development"][..],
            0,
            "warning",
        ),
    ] {
        let mut args = vec!["--runtime-config", "job-runtime.yaml"];
        args.extend_from_slice(flags);
        let report = job_check_in(root.path(), "pack/pack.yaml", &args, expected_exit);
        assert_eq!(
            report["posture"],
            serde_json::json!({
                "value": flags.last().copied().unwrap_or("production"),
                "source": if flags.is_empty() { "default" } else { "flag" }
            }),
            "{report}"
        );
        let finding = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["code"] == "platform.posture.database-private-plaintext")
            .unwrap_or_else(|| panic!("{report}"));
        assert_eq!(finding["severity"], severity, "{report}");
        assert_eq!(finding["path"], "/store/transport", "{report}");
        assert_eq!(
            finding["source"],
            json!({"file": "job-runtime.yaml", "line": runtime.lines().count(), "column": 14}),
            "{report}"
        );
        if severity == "error" {
            assert_eq!(finding["message"], "store.transport selects an unencrypted connection to a private network; it is accepted only when the process declares development", "{report}");
            let action = finding["suggestedAction"].as_str().unwrap();
            assert!(action.contains("store.transport"), "{action}");
            assert!(action.contains("--posture development"), "{action}");
            assert!(
                action.contains("REGISTRY_STACK_POSTURE=development"),
                "{action}"
            );
        }
    }
}

#[test]
fn job_check_refuses_a_non_loopback_plaintext_postgres_source() {
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/postgres-source");
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("job-runtime.yaml");
    let yaml = std::fs::read_to_string(fixture.join("job-runtime.example.yaml")).unwrap();
    for (host, expected) in [
        ("localhost", ExitCode::SUCCESS),
        ("192.0.2.1", ExitCode::from(1)),
    ] {
        std::fs::write(
            &runtime,
            yaml.replace("source-db.example.invalid", host)
                .replace("type: system-roots", "type: loopback-plaintext"),
        )
        .unwrap();
        let (exit, report, _) = run_json(&[
            "job",
            "check",
            fixture.join("pack.yaml").to_str().unwrap(),
            fixture.join("job.yaml").to_str().unwrap(),
            "--runtime-config",
            runtime.to_str().unwrap(),
        ]);
        assert_eq!(exit, expected, "{report}");
        if expected != ExitCode::SUCCESS {
            assert_eq!(
                diagnostic_path(&report, "platform.database.transport-host-mismatch"),
                "/sources/postgres/households/tls",
                "{report}"
            );
        }
    }
}

#[test]
fn a_refused_check_keeps_the_position_of_the_explicit_jwt_setting() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90")
            .replace("${ADAPTERCTL_TEST_AUDIENCE:-case-api}", "case-api")
            .replace(
                "      allowedClients:",
                "      accessTokenType: JWT\n      allowedClients:",
            )
            .replace(
                "allowedPrivateCidrs:\n",
                "    partner: {issuer: 'https://partner.example.invalid', audience: partner-api, allowedClients: [partner-client]}\nallowedPrivateCidrs:\n",
            );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_refused(exit, &report, "platform.oidc.audiences-differ");
    let settings = report["explicitProductionSettings"]
        .as_array()
        .expect("settings");
    assert_eq!(settings.len(), 1, "{report}");
    let setting = &settings[0];
    assert_eq!(
        setting["pointer"], "/oidc/issuers/primary/accessTokenType",
        "{report}"
    );
    assert_eq!(setting["file"], runtime.to_str().unwrap(), "{report}");
    assert!(
        setting["line"].is_number() && setting["column"].is_number(),
        "{report}"
    );
}

#[test]
fn issuer_entries_with_different_audiences_are_refused_offline() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90")
            .replace("${ADAPTERCTL_TEST_AUDIENCE:-case-api}", "case-api")
            .replace(
                "allowedPrivateCidrs:\n",
                "    partner: {issuer: 'https://partner.example.invalid', audience: partner-api, allowedClients: [partner-client]}\nallowedPrivateCidrs:\n",
            );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "platform.oidc.audiences-differ"
                    && diagnostic["message"]
                        .as_str()
                        .unwrap()
                        .contains("published effective contract")
            }),
        "{report}"
    );
}

#[test]
fn deferred_issuer_does_not_hide_a_client_conflict() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90").replace(
            "allowedPrivateCidrs:\n",
            "    partner: {issuer: '${ADAPTERCTL_TEST_UNSET_ISSUER}', audience: case-api, allowedClients: [case-portal]}\nallowedPrivateCidrs:\n",
        );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == "platform.oidc.client-in-two-issuers"
                    && diagnostic["path"] == "/oidc/issuers/primary/allowedClients/0"
            }),
        "{report}"
    );
}

#[test]
fn a_deferred_client_keeps_other_issuer_rules_enabled() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90")
            .replace("${ADAPTERCTL_TEST_AUDIENCE:-case-api}", "case-api")
            .replace(
                "allowedPrivateCidrs:\n",
                "    partner: {issuer: 'https://partner.example.invalid', audience: partner-api, allowedClients: ['${ADAPTERCTL_TEST_UNSET_CLIENT}']}\n    third: {issuer: 'https://third.example.invalid', audience: case-api, allowedClients: [case-portal]}\nallowedPrivateCidrs:\n",
            );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic["code"] == "platform.oidc.audiences-differ"),
        "{report}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic["code"] == "platform.oidc.client-in-two-issuers"),
        "{report}"
    );
}

#[test]
fn check_writes_explicit_production_settings_after_posture() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90").replace(
            "      allowedClients:",
            "      accessTokenType: JWT\n      allowedClients:",
        );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
        .args([
            "--format=json",
            "check",
            &project,
            "--runtime-config",
            runtime.to_str().unwrap(),
        ])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(
        text.find("\"posture\":").unwrap() < text.find("\"explicitProductionSettings\":").unwrap(),
        "{text}"
    );
}

#[test]
fn a_refused_scope_claim_is_absent_from_explicit_production_settings() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90").replace(
            "      allowedClients:",
            "      scopeClaim: sub\n      allowedClients:",
        );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    let (exit, report, _) = run_json(&[
        "check",
        &project,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ]);
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| { diagnostic["code"] == "platform.oidc.scope-claim-reserved" }),
        "{report}"
    );
    assert_eq!(report["explicitProductionSettings"], json!([]), "{report}");
}

#[test]
fn check_requires_development_for_a_test_issuer_key_source() {
    let (root, project) = mutated_project(|root| {
        let text = runtime_with_expressions("90").replace(
            "      allowedClients:",
            "      jwksSource: {type: test-issuer, documentRef: 'secret:env/TEST_JWKS'}\n      allowedClients:",
        );
        std::fs::write(root.join("runtime.yaml"), text).unwrap();
    });
    let runtime = root.path().join("minimal/runtime.yaml");
    for posture in ["production", "development"] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .args([
                "--format=json",
                "check",
                &project,
                "--runtime-config",
                runtime.to_str().unwrap(),
            ])
            .env("REGISTRY_STACK_POSTURE", posture)
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            output.status.success(),
            posture == "development",
            "{report}"
        );
        if posture == "production" {
            assert!(
                report["diagnostics"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|finding| finding["code"] == "platform.posture.test-issuer"
                        && finding["path"] == "/oidc/issuers/primary/jwksSource"),
                "{report}"
            );
        }
    }
}

#[test]
fn check_names_the_destination_of_every_moved_facade_key() {
    assert_moved_facade_key_reports(false);
}

#[test]
fn provision_names_the_destination_of_every_moved_facade_key() {
    assert_moved_facade_key_reports(true);
}

fn assert_moved_facade_key_reports(provision: bool) {
    let (root, project) = mutated_project(|_| {});
    let runtime = root.path().join("minimal/runtime.yaml");
    for removed in registry_adapter_core::ADAPTER_FACADE_REMOVED_KEYS {
        let text = runtime_with_expressions("90");
        let (text, pointer) = if removed.path == "endpoints.*.caBundleRef" {
            (
                text.replace(
                    "    baseUrl: https://cases.example.invalid\n",
                    "    baseUrl: https://cases.example.invalid\n    caBundleRef: secret:file/legacy-ca.pem\n",
                ),
                "/endpoints/0/caBundleRef".to_owned(),
            )
        } else if let Some(member) = removed.path.strip_prefix("database.") {
            (
                text.replace("database:\n", &format!("database:\n  {member}: legacy\n")),
                format!("/database/{member}"),
            )
        } else {
            let (prefix, member) = removed.path.rsplit_once('.').unwrap_or(("", removed.path));
            let fragment = if prefix.is_empty() {
                format!("{member}: legacy\n")
            } else {
                format!("{prefix}:\n  {member}: legacy\n")
            };
            let start = text.find("oidc:\n").unwrap();
            let end = text.find("allowedPrivateCidrs:\n").unwrap();
            (
                format!("{}{fragment}{}", &text[..start], &text[end..]),
                format!("/{}", removed.path.replace('.', "/")),
            )
        };
        std::fs::write(&runtime, text).unwrap();
        let runtime = runtime.to_str().unwrap();
        let args = if provision {
            vec!["provision", "--runtime-config", runtime, "--print-sql"]
        } else {
            vec!["check", &project, "--runtime-config", runtime]
        };
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .arg("--format=json")
            .args(args)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap();
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            output.status.code(),
            Some(1),
            "expected refusal exit code for moved facade key {}",
            removed.path
        );
        assert!(
            report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["code"] == "config.removed-key"
                    && finding["path"] == pointer
                    && finding["suggestedAction"]
                        .as_str()
                        .is_some_and(|action| action.contains(removed.replacement))),
            "missing config.removed-key replacement diagnostic for moved facade key {}",
            removed.path
        );
    }
}

#[test]
fn check_reports_an_operational_error_when_its_report_cannot_be_written() {
    struct FailedOutput;
    impl std::io::Write for FailedOutput {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("synthetic output failure"))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let (root, project) = mutated_project(|root| {
        std::fs::write(root.join("runtime.yaml"), runtime_with_expressions("90")).unwrap();
    });
    let mut stderr = Vec::new();
    let args = [
        OsString::from("adapterctl"),
        OsString::from("--format=json"),
        OsString::from("check"),
        OsString::from(project),
        OsString::from("--runtime-config"),
        root.path().join("minimal/runtime.yaml").into_os_string(),
    ];
    let exit = registry_adapterctl::main_entry_from(args, &mut FailedOutput, &mut stderr);
    assert_eq!(
        exit,
        ExitCode::from(3),
        "{}",
        String::from_utf8_lossy(&stderr)
    );
    assert!(
        String::from_utf8_lossy(&stderr).contains("output"),
        "{stderr:?}"
    );
}

#[test]
fn conflict_with_environment_names_the_production_flag() {
    for arguments in [
        &[
            "--format",
            "json",
            "check",
            "/nonexistent/project",
            "--production",
        ][..],
        &[
            "--format",
            "json",
            "payments",
            "check",
            "/nonexistent/payments.yaml",
            "--production",
        ][..],
    ] {
        let output = std::process::Command::new(env!("CARGO_BIN_EXE_adapterctl"))
            .args(arguments)
            .env("REGISTRY_STACK_POSTURE", "development")
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"], "platform.posture.conflict",
            "{report}"
        );
        assert_eq!(
            report["diagnostics"][0]["message"],
            "--production and REGISTRY_STACK_POSTURE declare different postures",
            "{report}"
        );
    }
}

const MINIMAL_DATABASE: &str = "database:
  runtimeUrlRef: secret:env/CASE_DB_RUNTIME
  migrationUrlRef: secret:env/CASE_DB_MIGRATION
";

/// The minimal project with its write binding removed: it serves reads only.
fn read_only_minimal(root: &Path) {
    let path = root.join("project.yaml");
    let text = std::fs::read_to_string(&path).unwrap();
    let text = text
        .replace(
            "  - routeTemplate: create-case\n    routeId: createCase\n    parameters:\n      record-type: case\n",
            "",
        )
        .replace(
            "  - id: create-case\n    operation: cases-create\n    recordType: case\n    route: createCase\n    maximumUpstreamCalls: 5\n",
            "",
        )
        .replace("      - cases-create\n", "");
    assert!(!text.contains("cases-create"), "{text}");
    std::fs::write(&path, text).unwrap();
    // The fixture suites exercise the write; the read-only copy has none.
    std::fs::remove_dir_all(root.join("fixtures")).unwrap();
}

/// Check `project` with `runtime` written beside it, plus `extra` arguments.
fn check_with_runtime(
    root: &Path,
    project: &str,
    runtime: &str,
    extra: &[&str],
) -> (ExitCode, Value) {
    let path = root.join("runtime-under-check.yaml");
    std::fs::write(&path, runtime).unwrap();
    let mut arguments = vec!["check", project, "--runtime-config", path.to_str().unwrap()];
    arguments.extend_from_slice(extra);
    let (exit, report, stderr) = run_json(&arguments);
    assert!(stderr.is_empty(), "{}", String::from_utf8_lossy(&stderr));
    (exit, report)
}

/// The synthetic payment configuration of the maintained example, copied
/// into `root` so the shared loader's ownership check reads a private file.
fn payments_config(root: &Path) -> String {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/payment-collections/payments.example.yaml");
    let path = root.join("payments.yaml");
    std::fs::copy(source, &path).unwrap();
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    path.to_str().unwrap().to_owned()
}

fn database_finding(report: &Value) -> Value {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|diagnostic| diagnostic["code"] == "adapter.runtime.database-required")
        .cloned()
        .unwrap_or_else(|| panic!("expected adapter.runtime.database-required: {report}"))
}

/// A project that serves a write keeps state in PostgreSQL. `check` refuses
/// a runtime without a `database` block with the refusal `adapter serve`
/// gives at startup, word for word.
#[test]
fn check_refuses_a_served_write_without_a_database_as_serve_does() {
    let (root, project) = mutated_project(|_| {});
    let runtime = runtime_with_expressions("90").replace(MINIMAL_DATABASE, "");
    let (exit, report) = check_with_runtime(root.path(), &project, &runtime, &[]);
    assert_refused(exit, &report, "adapter.runtime.database-required");
    let finding = database_finding(&report);
    assert_eq!(finding["path"], "/database", "{finding}");
    assert_eq!(
        finding["message"],
        registry_adapter_core::DatabaseRequired::ServedWrite.message(),
        "{finding}"
    );
}

/// A payment host keeps payment state in PostgreSQL even when its project
/// serves only reads. The flag reads the file `adapter serve` reads.
#[test]
fn check_with_a_payments_configuration_requires_a_database() {
    let (root, project) = mutated_project(read_only_minimal);
    let payments = payments_config(root.path());
    let runtime = runtime_with_expressions("90").replace(MINIMAL_DATABASE, "");
    let (exit, report) = check_with_runtime(
        root.path(),
        &project,
        &runtime,
        &["--payments-config", &payments, "--posture", "development"],
    );
    assert_refused(exit, &report, "adapter.runtime.database-required");
    assert_eq!(
        database_finding(&report)["message"],
        registry_adapter_core::DatabaseRequired::Payments.message()
    );

    let (exit, report) = check_with_runtime(
        root.path(),
        &project,
        &runtime_with_expressions("90"),
        &[
            "--payments-config",
            &payments,
            "--posture",
            "development",
            "--deny-warnings",
        ],
    );
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(
        report.get("database").is_none(),
        "the block is used: {report}"
    );
}

/// The payments file is checked as `adapter serve` reads it: a file it
/// would refuse is refused here too.
#[test]
fn check_refuses_a_payments_configuration_serve_would_refuse() {
    let (root, project) = mutated_project(read_only_minimal);
    let payments = root.path().join("payments.yaml");
    std::fs::write(
        &payments,
        "apiVersion: id.registrystack.org/formats/adapter/payments/v1alpha1\nkind: AdapterPayments\nconnections: []\nunknownMember: 1\n",
    )
    .unwrap();
    let (exit, report) = check_with_runtime(
        root.path(),
        &project,
        &runtime_with_expressions("90"),
        &["--payments-config", payments.to_str().unwrap()],
    );
    assert_eq!(exit, ExitCode::from(1), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| diagnostic["severity"] == "error"),
        "{report}"
    );
}

/// A read-only project that declares a `database` block passes, even under
/// `--deny-warnings`, and the report notes that the block is unused unless
/// the deployment also hosts payments.
#[test]
fn check_notes_a_declared_database_a_read_only_project_does_not_use() {
    let (root, project) = mutated_project(read_only_minimal);
    let runtime = runtime_with_expressions("90");
    let (exit, report) = check_with_runtime(root.path(), &project, &runtime, &["--deny-warnings"]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let note = report["database"].as_str().expect("a database note");
    assert_eq!(note, registry_adapter_core::DATABASE_UNUSED_NOTE);
    assert!(note.contains("--payments-config"), "{note}");
    assert!(
        report["diagnostics"].as_array().unwrap().is_empty(),
        "a note, not a finding: {report}"
    );

    let path = root.path().join("runtime-under-check.yaml");
    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let exit = registry_adapterctl::main_entry_from(
        [
            "adapterctl",
            "check",
            project.as_str(),
            "--runtime-config",
            path.to_str().unwrap(),
        ],
        &mut stdout,
        &mut stderr,
    );
    assert_eq!(exit, ExitCode::SUCCESS);
    let text = String::from_utf8_lossy(&stdout);
    assert!(text.contains(&format!("database: {note}")), "{text}");

    // Without the block there is nothing to note.
    let (exit, report) = check_with_runtime(
        root.path(),
        &project,
        &runtime.replace(MINIMAL_DATABASE, ""),
        &["--deny-warnings"],
    );
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    assert!(report.get("database").is_none(), "{report}");
}

#[test]
fn init_beside_a_service_says_how_to_join_it_and_leaves_agent_rules() {
    let service = tempfile::tempdir().unwrap();
    std::fs::write(service.path().join("service.yaml"), "").unwrap();
    let project = service.path().join("source");
    let (exit, report, _) = run_json(&["init", project.to_str().unwrap()]);
    assert_eq!(exit, ExitCode::SUCCESS, "{report}");
    let note = report["existingService"].as_str().unwrap();
    assert!(
        note.contains("write `adapter: {path: source}` under `products`"),
        "{note}"
    );
    let rules = std::fs::read_to_string(project.join("AGENTS.md")).unwrap();
    assert!(rules.contains("Run `adapterctl check .`"), "{rules}");

    let (exit, report, _) = run_json(&["init", service.path().to_str().unwrap()]);
    assert_ne!(exit, ExitCode::SUCCESS);
    let message = report["diagnostics"][0]["message"].as_str().unwrap();
    assert!(message.contains("a new directory inside"), "{message}");
}
