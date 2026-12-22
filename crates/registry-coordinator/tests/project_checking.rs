// SPDX-License-Identifier: Apache-2.0
//! The public check command checks root companions without entering runtime custody.
use serde_json::Value;
use std::{fs, path::Path, process::Command};

const WORKFLOW: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/workflow.yaml");
const PROCEDURE: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/procedure.bpmn");
const FUNCTIONS: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/functions.rhai");
const RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml");
const FIXTURE: &str = include_str!(
    "../../../products/coordinator/examples/delayed-follow-up/fixtures/notice-accepted-after-virtual-wait.yaml"
);

fn project(path: &Path) {
    fs::write(path.join("workflow.yaml"), WORKFLOW).unwrap();
    fs::write(path.join("procedure.bpmn"), PROCEDURE).unwrap();
    fs::write(path.join("functions.rhai"), FUNCTIONS).unwrap();
}

fn check(path: &Path, extra: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check", path.to_str().unwrap()])
        .args(extra)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .env_remove("COORDINATOR_CHECK_PRODUCT")
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).expect("a JSON check report");
    (output.status.code().unwrap(), report)
}

fn hidden_problem_count(diagnostic: &Value) -> usize {
    diagnostic["message"]
        .as_str()
        .and_then(|message| message.split_whitespace().next())
        .and_then(|count| count.parse().ok())
        .expect("the overflow marker starts with its hidden count")
}

#[test]
fn project_check_discovers_companions_and_aggregates_stray_yaml_refusals() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    assert_eq!(check(&root, &[]).0, 0); // Both companions are optional.
    fs::write(
        root.join("runtime.yaml"),
        RUNTIME.replace("namespace: coordinator_demo", "namespace: null"),
    )
    .unwrap();
    fs::create_dir(root.join("fixtures")).unwrap();
    fs::write(
        root.join("fixtures/notice-accepted-after-virtual-wait.yaml"),
        FIXTURE.replace("type: success", "type: unsupported"),
    )
    .unwrap();
    fs::write(root.join("stray.yml"), "apiVersion: id.registrystack.org/formats/scheduling/project/v1alpha1\nkind: SchedulingProject\n").unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    let findings = report["diagnostics"].as_array().unwrap();
    for file in [
        "runtime.yaml",
        "notice-accepted-after-virtual-wait.yaml",
        "stray.yml",
    ] {
        assert!(
            findings.iter().any(|finding| finding["source"]["file"]
                .as_str()
                .is_some_and(|path| path.ends_with(file))),
            "{report}"
        );
    }
}

#[test]
fn project_check_reports_duplicate_display_text_and_deny_warnings_refuses_it() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    let path = root.join("procedure.bpmn");
    let authored = fs::read_to_string(&path)
        .unwrap()
        .replacen(
            "name=\"Wait until send time\"",
            "name=\"Review request\"",
            1,
        )
        .replacen("name=\"Read application\"", "name=\"review request\"", 1);
    fs::write(&path, authored).unwrap();

    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 0, "{report}");
    let warning = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "coordinator.project.duplicate-step-label")
        .expect("the product check reports the duplicate title");
    assert_eq!(warning["path"], "/workflow/bindings/read-application");

    let (exit, denied) = check(&root, &["--deny-warnings"]);
    assert_eq!(exit, 1, "{denied}");
    assert_eq!(
        denied["diagnostics"][0]["code"],
        "coordinator.project.duplicate-step-label"
    );

    let scope = warning["scope"]
        .as_object()
        .expect("a stable warning scope");
    fs::write(
        root.join("check-acceptances.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: coordinator.project.duplicate-step-label\n    scope:\n      file: {}\n      path: {}\n    reason: Operators distinguish these pilot steps by their surrounding stage.\n",
            scope["file"].as_str().unwrap(),
            scope["path"].as_str().unwrap(),
        ),
    )
    .unwrap();
    let (exit, accepted) = check(&root, &["--deny-warnings"]);
    assert_eq!(exit, 0, "{accepted}");
    let warning = accepted["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["code"] == "coordinator.project.duplicate-step-label")
        .unwrap();
    assert_eq!(
        warning["acceptedReason"],
        "Operators distinguish these pilot steps by their surrounding stage."
    );
}

#[test]
fn project_check_never_accepts_an_error() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    let path = root.join("workflow.yaml");
    fs::write(
        &path,
        format!(
            "unknownMember: true\n{}",
            fs::read_to_string(&path).unwrap()
        ),
    )
    .unwrap();
    fs::write(
        root.join("check-acceptances.yaml"),
        "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: config.unknown-key\n    scope:\n      file: workflow.yaml\n      path: /unknownMember\n    reason: Errors remain active even when an entry attempts to accept them.\n",
    )
    .unwrap();
    let (exit, still_refused) = check(&root, &[]);
    assert_eq!(exit, 1, "{still_refused}");
    assert!(still_refused["diagnostics"][0]["acceptedReason"].is_null());
}

#[test]
fn project_check_executes_scenarios_and_checks_unused_step_references() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    fs::create_dir(root.join("fixtures")).unwrap();
    let fixture = root.join("fixtures/notice-accepted-after-virtual-wait.yaml");
    fs::write(&fixture, FIXTURE).unwrap();
    assert_eq!(check(&root, &[]).0, 0);
    let tested = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "test", root.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(tested.status.success());
    let tested: Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(tested["diagnostics"], serde_json::json!([]));
    fs::write(
        &fixture,
        FIXTURE.replacen("state: completed", "state: refused", 1),
    )
    .unwrap();
    assert_eq!(check(&root, &[]).0, 1);
    fs::write(
        &fixture,
        FIXTURE.replacen(
            "replies:\n",
            "replies:\n  missing-step: [{type: success, value: null}]\n",
            1,
        ),
    )
    .unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["code"] == "coordinator.scenarios.unknown-reference"),
        "{report}"
    );
    for (old, new, pointer) in [
        ("- read-application", "- missing-step", "/expect/path/1"),
        (
            "value: message-accepted",
            "value: missing-outcome",
            "/expect/outcome/value",
        ),
    ] {
        fs::write(&fixture, FIXTURE.replacen(old, new, 1)).unwrap();
        let (exit, report) = check(&root, &[]);
        assert_eq!(exit, 1, "{report}");
        let findings = report["diagnostics"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{report}");
        assert_eq!(findings[0]["path"], pointer);
        assert!(findings[0]["source"]["line"].as_u64().is_some());
    }
}

#[test]
fn discovered_runtime_checks_bindings_and_substitutes_only_when_requested() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    fs::write(
        root.join("runtime.yaml"),
        RUNTIME.replace("  notices:", "  other-notices:"),
    )
    .unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    assert!(report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["code"] == "coordinator.runtime.workflow-binding"));
    fs::write(
        root.join("runtime.yaml"),
        RUNTIME.replace(
            "namespace: coordinator_demo",
            "namespace: ${COORDINATOR_CHECK_PRODUCT}",
        ),
    )
    .unwrap();
    assert_eq!(check(&root, &[]).0, 0);
    // The environment flag reaches the discovered file too. No variable is
    // available in this controlled child, so substitution truthfully refuses.
    assert_eq!(check(&root, &["--environment"]).0, 1);
}

#[test]
fn runtime_semantics_and_workflow_binding_share_one_file_budget() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    let (runtime_prefix, _) = RUNTIME.split_once("connections:\n").unwrap();
    let mut runtime = format!("{runtime_prefix}connections:\n");
    for index in 0..16 {
        runtime.push_str(&format!(
            concat!(
                "  connection-{:02}:\n",
                "    type: messaging\n",
                "    baseUrl: http://example.test/a//b\n",
                "    authorization:\n",
                "      tokenEndpoint: http://example.test/token\n",
                "      clientId: ' '\n",
                "      clientAssertionAudience: not a URI\n",
                "      signingKeyRef: secret:env/MISSING\n",
                "      resource: not a URI\n",
                "      scopes: [bad scope]\n",
            ),
            index
        ));
    }
    let path = root.join("runtime.yaml");
    fs::write(&path, runtime).unwrap();

    let runtime_only = registry_coordinator::runtime::RuntimeConfig::check_file(&path, false);
    assert_eq!(
        runtime_only.diagnostics.len(),
        registry_platform_yaml::MAXIMUM_DIAGNOSTICS_PER_FILE + 1
    );
    let runtime_marker = runtime_only.diagnostics.last().unwrap();
    assert_eq!(runtime_marker.code, "config.too-many-problems");
    let runtime_hidden = runtime_marker
        .message
        .split_whitespace()
        .next()
        .unwrap()
        .parse::<usize>()
        .unwrap();

    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1, "{report}");
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(
        diagnostics.len(),
        registry_platform_yaml::MAXIMUM_DIAGNOSTICS_PER_FILE + 1
    );
    let binding = diagnostics
        .iter()
        .position(|diagnostic| {
            diagnostic["code"] == "coordinator.runtime.workflow-binding"
                && diagnostic["path"] == "/connections/applications"
        })
        .expect("the workflow binding remains visible inside the file budget");
    let marker = diagnostics.last().unwrap();
    assert!(binding < diagnostics.len() - 1);
    assert_eq!(marker["code"], "config.too-many-problems");
    assert_eq!(marker["severity"], "error");
    assert_eq!(hidden_problem_count(marker), runtime_hidden + 1);
    assert!(diagnostics[..diagnostics.len() - 1]
        .windows(2)
        .all(|pair| pair[0]["source"]["line"].as_u64() <= pair[1]["source"]["line"].as_u64()));
}

#[test]
fn relative_project_selection_resolves_discovered_runtime_files() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    fs::write(root.join("runtime.yaml"), RUNTIME).unwrap();
    fs::create_dir(root.join("fixtures")).unwrap();
    fs::write(
        root.join("fixtures/notice-accepted-after-virtual-wait.yaml"),
        FIXTURE,
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .current_dir(&root)
        .args(["--format", "json", "check", "./"])
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["diagnostics"], serde_json::json!([]));
}

#[test]
fn missing_appointment_task_authority_is_located_in_the_runtime_binding() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    fs::write(
        root.join("workflow.yaml"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/workflow.yaml"),
    )
    .unwrap();
    fs::write(
        root.join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/procedure.bpmn"),
    )
    .unwrap();
    fs::write(
        root.join("functions.rhai"),
        include_str!("../../../products/coordinator/examples/deferred-appointment/functions.rhai"),
    )
    .unwrap();
    let mut runtime: Value = registry_coordinator::runtime::RuntimeConfig::loader()
        .parse_str::<Value>(
            include_str!(
                "../../../products/coordinator/examples/deferred-appointment/runtime.yaml"
            ),
            |_| None,
        )
        .unwrap()
        .config;
    runtime["connections"]["bookings"]["authorization"]
        .as_object_mut()
        .unwrap()
        .remove("taskAuthority");
    runtime["connections"]["bookings"]
        .as_object_mut()
        .unwrap()
        .remove("observationAuthorization");
    fs::write(
        root.join("runtime.yaml"),
        serde_norway::to_string(&runtime).unwrap(),
    )
    .unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    let finding = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["code"] == "coordinator.runtime.workflow-binding")
        .unwrap();
    assert_eq!(
        finding["path"],
        "/connections/bookings/authorization/taskAuthority"
    );
    assert!(finding["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("runtime.yaml"));
    assert!(finding["source"]["line"]
        .as_u64()
        .is_some_and(|line| line > 0));
}

#[test]
fn missing_external_binding_names_its_runtime_container_and_repair() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    fs::write(
        root.join("workflow.yaml"),
        include_str!("../../../products/coordinator/examples/external-directory/workflow.yaml"),
    )
    .unwrap();
    fs::write(
        root.join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/external-directory/procedure.bpmn"),
    )
    .unwrap();
    fs::write(
        root.join("functions.rhai"),
        include_str!("../../../products/coordinator/examples/external-directory/functions.rhai"),
    )
    .unwrap();
    let runtime =
        include_str!("../../../products/coordinator/examples/external-directory/runtime.yaml");
    fs::write(
        root.join("runtime.yaml"),
        runtime.replace("  directory:", "  unbound-directory:"),
    )
    .unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    let findings = report["diagnostics"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{report}");
    assert_eq!(findings[0]["code"], "coordinator.runtime.workflow-binding");
    assert_eq!(findings[0]["path"], "/connections/directory");
    assert!(findings[0]["source"]["line"]
        .as_u64()
        .is_some_and(|line| line > 2));
    assert!(findings[0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("same logical name"));
    assert!(findings
        .iter()
        .all(|finding| finding["code"] != "config.too-many-problems"));
    fs::write(root.join("runtime.yaml"), runtime).unwrap();
    assert_eq!(check(&root, &[]).0, 0);
}

#[test]
fn project_check_skips_custody_warns_for_children_and_deduplicates_explicit_runtime() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    fs::create_dir(root.join(".coordinator")).unwrap();
    fs::write(
        root.join(".coordinator/runtime.yaml"),
        "PRIVATE-CUSTODY-CANARY",
    )
    .unwrap();
    assert_eq!(check(&root, &[]).0, 0);
    fs::create_dir(root.join("child")).unwrap();
    fs::write(root.join("child/stray.yaml"), "PRIVATE-CHILD-CANARY").unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 0);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.project.unread-directory"
    );
    assert_eq!(check(&root, &["--deny-warnings"]).0, 1);
    assert!(!report.to_string().contains("PRIVATE-"));
    fs::write(
        root.join("runtime.yaml"),
        RUNTIME.replace("type: breg", "type: ${COORDINATOR_CHECK_PRODUCT}"),
    )
    .unwrap();
    let runtime = root.join("runtime.yaml");
    let (exit, report) = check(&root, &["--runtime-config", runtime.to_str().unwrap()]);
    assert_eq!(exit, 0);
    assert_eq!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|finding| finding["path"] == "/connections/applications/type")
            .count(),
        1,
        "{report}"
    );
}

#[test]
fn project_check_refuses_misplaced_kinds_links_and_excess_entries() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    project(&root);
    fs::write(root.join("extra.yaml"), RUNTIME).unwrap();
    let (exit, report) = check(&root, &[]);
    assert_eq!(exit, 1);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.project.misplaced-kind"
    );
    fs::remove_file(root.join("extra.yaml")).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(root.join("workflow.yaml"), root.join("extra.yaml")).unwrap();
        assert_eq!(
            check(&root, &[]).1["diagnostics"][0]["code"],
            "coordinator.project.not-a-regular-file"
        );
        fs::remove_file(root.join("extra.yaml")).unwrap();
    }
    for index in 0..1023 {
        fs::write(root.join(format!("entry-{index}")), "").unwrap();
    }
    assert_eq!(
        check(&root, &[]).1["diagnostics"][0]["code"],
        "coordinator.project.too-many-files"
    );
}

#[test]
fn declared_contract_and_code_directories_are_checked_without_hiding_other_companions() {
    let temporary = tempfile::tempdir().unwrap();
    let root = temporary.path().canonicalize().unwrap();
    fs::create_dir(root.join("generated")).unwrap();
    fs::create_dir(root.join("code")).unwrap();
    fs::write(
        root.join("generated/facilities.json"),
        include_str!("fixtures/breg-contracts/facilities.contract.json"),
    )
    .unwrap();
    fs::write(root.join("code/functions.rhai"), FUNCTIONS).unwrap();
    fs::write(root.join("procedure.bpmn"), PROCEDURE).unwrap();
    fs::write(
        root.join("workflow.yaml"),
        format!(
            "{}\ncontracts:\n  facilities: {{type: breg, source: generated/facilities.json}}\n",
            WORKFLOW.replace("source: functions.rhai", "source: code/functions.rhai")
        ),
    )
    .unwrap();
    let (exit, report) = check(&root, &["--deny-warnings"]);
    assert_eq!(exit, 0, "{report}");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    fs::create_dir(root.join("code/unrelated")).unwrap();
    fs::write(
        root.join("code/unrelated/extra.yaml"),
        "PRIVATE-UNREAD-CANARY",
    )
    .unwrap();
    let (exit, report) = check(&root, &["--deny-warnings"]);
    assert_eq!(exit, 1, "{report}");
    assert_eq!(
        report["diagnostics"][0]["code"],
        "coordinator.project.unread-directory"
    );
    assert!(report["diagnostics"][0]["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("/code"));
    assert!(!report.to_string().contains("PRIVATE-UNREAD-CANARY"));
}

fn run_coordinatorctl(args: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json"])
        .args(args)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .env_remove("COORDINATOR_CHECK_PRODUCT")
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).expect("a JSON coordinatorctl report");
    (output.status.code().unwrap(), report)
}

#[test]
fn fixtures_path_handling_agrees_across_check_test_and_package() {
    let assert_all_refuse = |root: &Path, label: &str| {
        let project_arg = root.to_str().unwrap();
        let (check_exit, check_report) = check(root, &[]);
        assert_ne!(check_exit, 0, "{label}: check accepted: {check_report}");

        let (test_exit, test_report) = run_coordinatorctl(&["test", project_arg]);
        assert_ne!(test_exit, 0, "{label}: test accepted: {test_report}");

        let package_dir = root.parent().unwrap().join(format!("pkg-{label}"));
        let (pkg_exit, pkg_report) = run_coordinatorctl(&[
            "package",
            project_arg,
            "--output",
            package_dir.to_str().unwrap(),
        ]);
        assert_ne!(pkg_exit, 0, "{label}: package accepted: {pkg_report}");
        assert!(
            !package_dir.exists(),
            "{label}: refused package must not create output directory"
        );
        (check_report, test_report, pkg_report)
    };

    // 1. Empty fixtures/ directory.
    {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap().join("proj");
        fs::create_dir(&root).unwrap();
        project(&root);
        fs::create_dir(root.join("fixtures")).unwrap();
        let (check_report, _, _) = assert_all_refuse(&root, "empty-fixtures");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.scenario.missing"));
    }

    // 2. Regular file at project/fixtures.
    {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap().join("proj");
        fs::create_dir(&root).unwrap();
        project(&root);
        fs::write(root.join("fixtures"), FIXTURE).unwrap();
        let (check_report, _, _) = assert_all_refuse(&root, "regular-file-fixtures");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.not-a-directory"));
    }

    // 3. Symlink at project/fixtures.
    #[cfg(unix)]
    {
        let temporary = tempfile::tempdir().unwrap();
        let base = temporary.path().canonicalize().unwrap();
        let shared = base.join("shared-fixtures");
        fs::create_dir(&shared).unwrap();
        fs::write(shared.join("case.yaml"), FIXTURE).unwrap();
        let root = base.join("proj");
        fs::create_dir(&root).unwrap();
        project(&root);
        std::os::unix::fs::symlink(&shared, root.join("fixtures")).unwrap();
        let (check_report, _, _) = assert_all_refuse(&root, "symlink-fixtures");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.not-a-directory"));
    }

    // 4. Nested subdirectory under fixtures/ (both alone and beside a valid fixture).
    {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap().join("proj");
        fs::create_dir(&root).unwrap();
        project(&root);
        fs::create_dir_all(root.join("fixtures/regression")).unwrap();
        fs::write(root.join("fixtures/regression/case.yaml"), FIXTURE).unwrap();
        let (check_report, _, _) = assert_all_refuse(&root, "nested-only");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.unread-directory"));

        fs::write(root.join("fixtures/valid.yaml"), FIXTURE).unwrap();
        let (check_report, test_report, _) = assert_all_refuse(&root, "nested-with-valid");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.unread-directory"));
        assert!(test_report
            .to_string()
            .contains("coordinator.project.unread-directory"));
    }

    // 5. Over-limit directory entries (> 1024) inside fixtures/.
    {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap().join("proj");
        fs::create_dir(&root).unwrap();
        project(&root);
        fs::create_dir(root.join("fixtures")).unwrap();
        fs::write(root.join("fixtures/valid.yaml"), FIXTURE).unwrap();
        for index in 0..1024 {
            fs::write(root.join(format!("fixtures/entry-{index}.txt")), "").unwrap();
        }
        let (check_report, test_report, _) = assert_all_refuse(&root, "too-many-entries");
        assert!(check_report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["code"] == "coordinator.project.too-many-files"));
        assert!(test_report
            .to_string()
            .contains("coordinator.project.too-many-files"));
    }
}
