// SPDX-License-Identifier: Apache-2.0
//! First project journey through the public executable, entirely offline.
use serde_json::Value;
use std::{fs, process::Command};

fn cli(arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(arguments)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap()
}

fn cli_in(cwd: &std::path::Path, arguments: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(arguments)
        .current_dir(cwd)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap()
}

fn usage_error(arguments: &[&str]) -> (String, String) {
    let cwd = tempfile::tempdir().unwrap();
    let output = cli_in(cwd.path(), &[&["--format", "json"], arguments].concat());
    assert_eq!(output.status.code(), Some(2), "{arguments:?}");
    assert!(
        output.stderr.is_empty(),
        "{arguments:?}: unexpected stderr ({} bytes)",
        output.stderr.len()
    );
    assert!(
        fs::read_dir(cwd.path()).unwrap().next().is_none(),
        "{arguments:?}: usage error wrote into working directory"
    );
    let report: Value = serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{arguments:?}: expected JSON usage report ({} bytes): {error}",
            output.stdout.len()
        )
    });
    assert_eq!(
        report["status"], "usage-error",
        "{arguments:?}: unexpected status {}",
        report["status"]
    );
    let finding = &report["diagnostics"][0];
    assert_eq!(
        finding["code"], "coordinator.cli.usage",
        "{arguments:?}: unexpected code {}",
        finding["code"]
    );
    let text = format!("{finding}");
    assert!(
        !text.contains("value-canary"),
        "{arguments:?}: usage diagnostic leaked input value"
    );
    (
        finding["message"].as_str().unwrap().to_owned(),
        finding["suggestedAction"].as_str().unwrap().to_owned(),
    )
}

#[test]
fn serve_help_documents_the_runtime_file_and_stream_requirements() {
    let output = cli(&["serve", "--help"]);
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    let help = String::from_utf8(output.stdout).unwrap();
    assert!(help.contains("Supply `--runtime-config <FILE>`"), "{help}");
    assert!(help.contains("Omit `--format`"), "{help}");

    for (arguments, diagnostic) in [
        (&["serve"][..], "serve requires --runtime-config"),
        (
            &[
                "serve",
                "--runtime-config",
                "unused.yaml",
                "--format",
                "human",
            ],
            "--format does not apply to serve",
        ),
    ] {
        let output = cli(arguments);
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        assert!(
            String::from_utf8_lossy(&output.stderr).contains(diagnostic),
            "{output:?}"
        );
    }
}

#[test]
fn runtime_check_is_offline_until_environment_is_explicitly_requested() {
    let root = tempfile::tempdir().unwrap();
    let file = root.path().canonicalize().unwrap().join("runtime.yaml");
    let text =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml")
            .replace(
                "namespace: coordinator_demo",
                "namespace: ${COORDINATOR_CHECK_NAMESPACE}",
            );
    fs::write(&file, text).unwrap();
    let arguments = [
        "--format",
        "json",
        "--runtime-config",
        file.to_str().unwrap(),
        "check",
    ];
    let unchecked = cli(&arguments);
    assert!(
        unchecked.status.success(),
        "{}",
        String::from_utf8_lossy(&unchecked.stdout)
    );
    let report: Value = serde_json::from_slice(&unchecked.stdout).unwrap();
    assert_eq!(report["kind"], "CoordinatorCtlReport");
    assert_eq!(report["ok"], true);
    // A valid stand-in permits the surrounding document to be checked.
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    let denied = cli(&[arguments.as_slice(), &["--deny-warnings"]].concat());
    assert!(denied.status.success());
    for (value, exit) in [("coordinator_example", 0), ("PRIVATE-NAMESPACE-CANARY", 1)] {
        let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(arguments)
            .arg("--environment")
            .env("COORDINATOR_CHECK_NAMESPACE", value)
            .output()
            .unwrap();
        assert_eq!(
            output.status.code(),
            Some(exit),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("PRIVATE-NAMESPACE-CANARY"));
    }
    // A product discriminator cannot decode its generic stand-in. The common
    // reader explicitly warns that the remainder could not be checked.
    let text = fs::read_to_string(&file)
        .unwrap()
        .replace("type: breg", "type: ${COORDINATOR_CHECK_PRODUCT}");
    fs::write(&file, text).unwrap();
    let incomplete = cli(&arguments);
    assert!(incomplete.status.success());
    let report: Value = serde_json::from_slice(&incomplete.stdout).unwrap();
    assert_eq!(report["diagnostics"][0]["severity"], "warning");
    assert_eq!(
        report["diagnostics"][0]["path"],
        "/connections/applications/type"
    );
    let denied = cli(&[arguments.as_slice(), &["--deny-warnings"]].concat());
    assert_eq!(denied.status.code(), Some(1));
}

#[test]
fn checking_reports_distinct_refusal_usage_and_unavailable_exits() {
    let empty = cli(&["--format", "json", "check"]);
    assert_eq!(empty.status.code(), Some(2));
    let empty: Value = serde_json::from_slice(&empty.stdout).unwrap();
    assert_eq!(empty["diagnostics"][0]["code"], "coordinator.command.usage");
    assert!(
        !empty["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("--project"),
        "{empty}"
    );
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().canonicalize().unwrap().join("missing.yaml");
    let unavailable = cli(&[
        "--format",
        "json",
        "--runtime-config",
        missing.to_str().unwrap(),
        "check",
    ]);
    assert_eq!(unavailable.status.code(), Some(3));
    let report: Value = serde_json::from_slice(&unavailable.stdout).unwrap();
    assert_eq!(report["status"], "operational-failure");
    let usage = cli(&["--format", "json", "check", "--PRIVATE-ARGUMENT-CANARY"]);
    assert_eq!(usage.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&usage.stdout).contains("PRIVATE-ARGUMENT-CANARY"));
    let invalid = root.path().canonicalize().unwrap().join("runtime.yaml");
    let text =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/runtime.yaml")
            .replace(
                "namespace: coordinator_demo",
                "namespace: coordinator_demo\nunknownRoot: PRIVATE-PRODUCT-CANARY",
            )
            .replace(
                "type: breg",
                "type: breg\n    unknownConnection: PRIVATE-PRODUCT-CANARY",
            );
    fs::write(&invalid, text).unwrap();
    let refusal = cli(&[
        "--format",
        "json",
        "--runtime-config",
        invalid.to_str().unwrap(),
        "check",
    ]);
    assert_eq!(refusal.status.code(), Some(1));
    let bytes = String::from_utf8(refusal.stdout).unwrap();
    assert!(!bytes.contains("PRIVATE-PRODUCT-CANARY"));
    let report: Value = serde_json::from_str(&bytes).unwrap();
    let findings = report["diagnostics"].as_array().unwrap();
    assert!(findings.len() >= 2);
    assert!(findings.iter().all(|finding| finding["source"]["line"]
        .as_u64()
        .is_some_and(|line| line > 0)));
}

#[test]
fn init_check_and_explain_work_without_database_or_signing_keys() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = path.to_str().unwrap();
    let initialized = cli(&["--format", "json", "init", directory]);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let result: Value = serde_json::from_slice(&initialized.stdout).unwrap();
    assert_eq!(result["status"], "complete");
    assert_eq!(result["outcome"], "initialized");
    assert_eq!(
        result["created"],
        serde_json::json!([
            "service.yaml",
            "dev.yaml",
            "dev-journeys.yaml",
            "workflow.yaml",
            "procedure.bpmn",
            "functions.rhai",
            "runtime.yaml",
            ".gitignore",
            "fixtures/expired-receipt-does-not-prove-no-effect.yaml",
            "fixtures/notice-accepted-after-virtual-wait.yaml",
            "fixtures/permission-withdrawn.yaml",
            "fixtures/read-only-reconciliation-after-response-loss.yaml",
            "fixtures/refusal-after-unknown-preserves-unknown.yaml",
            "fixtures/same-command-after-response-loss.yaml"
        ])
    );
    assert_eq!(fs::read_dir(&path).unwrap().count(), 9);
    let workflow = fs::read_to_string(path.join("workflow.yaml")).unwrap();
    assert!(
        workflow.contains("\n  procedure: procedure.bpmn\n"),
        "{workflow}"
    );
    assert!(
        workflow.contains("\n  processId: first-workflow\n"),
        "{workflow}"
    );
    assert!(workflow.contains("\n  bindings:\n"), "{workflow}");
    assert!(!workflow.contains("\n  start:"), "{workflow}");
    assert!(!workflow.contains("\n  steps:"), "{workflow}");
    let procedure = fs::read_to_string(path.join("procedure.bpmn")).unwrap();
    assert!(
        procedure.contains("<bpmn:process id=\"first-workflow\""),
        "{procedure}"
    );
    assert!(
        procedure.contains("<bpmndi:BPMNPlane id=\"Plane\" bpmnElement=\"first-workflow\">"),
        "{procedure}"
    );
    assert!(procedure.contains("<bpmndi:BPMNShape "), "{procedure}");
    assert_eq!(fs::read_dir(path.join("fixtures")).unwrap().count(), 6);
    // Local secrets and caches under `.coordinator/` stay out of version control.
    assert_eq!(
        fs::read_to_string(path.join(".gitignore")).unwrap(),
        ".coordinator/\n"
    );
    let tested = cli(&["--format", "json", "test", directory]);
    assert!(
        tested.status.success(),
        "{}",
        String::from_utf8_lossy(&tested.stdout)
    );
    let runtime = path.join("runtime.yaml");
    let checked = cli(&[
        "--format",
        "json",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "check",
        directory,
    ]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );
    let result: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(result["status"], "complete");
    assert_eq!(result["outcome"], "valid");
    assert!(result["workflowRevision"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    let explained = cli(&["--format", "json", "check", directory, "--explain"]);
    assert!(explained.status.success());
    let result: Value = serde_json::from_slice(&explained.stdout).unwrap();
    assert!(result["transforms"]
        .as_object()
        .unwrap()
        .values()
        .all(|function| function["capabilities"] == serde_json::json!([])));
    assert_eq!(result["limits"]["operations"], 100000);
    assert_eq!(result["steps"].as_array().unwrap().len(), 6);
    let text = cli(&["check", directory]);
    assert!(text.status.success());
    assert!(String::from_utf8(text.stdout)
        .unwrap()
        .contains("Valid workflow"));
    let refused = cli(&["--format", "json", "init", directory]);
    assert!(!refused.status.success());
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert_eq!(result["diagnostics"][0]["code"], "coordinator.project.init");
    let action = result["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap();
    assert!(action.contains("new or empty directory"), "{action}");
    assert!(!action.contains("--directory"), "{action}");
}

#[test]
fn authoring_accepts_v1_and_names_the_replacement_for_v1alpha1() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap().join("follow-up");
    let directory = project.to_str().unwrap();
    let initialized = cli(&["--format", "json", "init", directory]);
    assert!(initialized.status.success(), "{initialized:?}");
    let check = ["check", directory];
    let check_output = cli(&check);
    assert!(check_output.status.success(), "{check_output:?}");
    let test = ["test", directory];
    let test_output = cli(&test);
    assert!(test_output.status.success(), "{test_output:?}");

    for (format, file, schema_uri) in [
        (
            "project",
            "workflow.yaml",
            "https://id.registrystack.org/schemas/coordinator/project/project.v1.schema.json",
        ),
        (
            "runtime",
            "runtime.yaml",
            "https://id.registrystack.org/schemas/coordinator/runtime/runtime.v1.schema.json",
        ),
        (
            "fixture",
            "fixtures/notice-accepted-after-virtual-wait.yaml",
            "https://id.registrystack.org/schemas/coordinator/fixture/fixture.v1.schema.json",
        ),
    ] {
        let path = project.join(file);
        let text = fs::read_to_string(&path).unwrap();
        let current = format!("id.registrystack.org/formats/coordinator/{format}/v1");
        let retired = format!("{current}alpha1");
        let header = format!("apiVersion: {current}");
        assert_eq!(text.lines().nth(1), Some(header.as_str()), "{file}");
        let schema_header = format!("# yaml-language-server: $schema={schema_uri}");
        assert_eq!(text.lines().next(), Some(schema_header.as_str()), "{file}");
        fs::write(
            &path,
            text.replacen(&header, &format!("apiVersion: {retired}"), 1),
        )
        .unwrap();

        let assert_refusal = |args: &[&str]| {
            let output = cli(&[["--format", "json"].as_slice(), args].concat());
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            assert_eq!(output.status.code(), Some(1), "{report}");
            let finding = report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .find(|finding| finding["code"] == "config.retired-api-version")
                .unwrap_or_else(|| panic!("expected a retired apiVersion finding: {report}"));
            assert_eq!(finding["path"], "/apiVersion", "{report}");
            assert_eq!(finding["source"]["file"], path.to_str().unwrap());
            assert_eq!(finding["source"]["line"], 2);
            assert_eq!(finding["source"]["column"], 13);
            let message = finding["message"].as_str().unwrap();
            assert!(message.contains(&format!("`{retired}`")), "{report}");
            assert!(message.contains(&format!("`{current}`")), "{report}");
        };
        assert_refusal(&check);
        if format == "runtime" {
            assert_refusal(&["--runtime-config", path.to_str().unwrap(), "check"]);
        }
        if format == "fixture" {
            assert_refusal(&test);
        }
        fs::write(&path, text).unwrap();
    }
}

#[test]
fn init_names_the_project_after_its_directory_and_writes_runtime_in_reading_order() {
    let root = tempfile::tempdir().unwrap();
    // A parent whose path needs YAML quoting proves the secrets root works anywhere.
    let parent = root.path().canonicalize().unwrap().join("notes #1: drafts");
    fs::create_dir(&parent).unwrap();
    let path = parent.join("claims-follow-up");
    let directory = path.to_str().unwrap();
    let initialized = cli(&["init", directory]);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let workflow = fs::read_to_string(path.join("workflow.yaml")).unwrap();
    assert!(
        workflow.contains("\n  id: claims-follow-up\n"),
        "{workflow}"
    );
    assert!(
        workflow.contains("\n  processId: claims-follow-up\n"),
        "{workflow}"
    );
    let procedure = fs::read_to_string(path.join("procedure.bpmn")).unwrap();
    assert!(
        procedure.contains("<bpmn:process id=\"claims-follow-up\""),
        "{procedure}"
    );
    assert!(
        procedure.contains("bpmnElement=\"claims-follow-up\""),
        "{procedure}"
    );
    let runtime = fs::read_to_string(path.join("runtime.yaml")).unwrap();
    let keys: Vec<_> = runtime
        .lines()
        .filter(|line| line.chars().next().is_some_and(|c| c.is_ascii_alphabetic()))
        .map(|line| line.split(':').next().unwrap())
        .collect();
    assert_eq!(
        keys,
        [
            "apiVersion",
            "kind",
            "secretProviders",
            "database",
            "namespace",
            "connections",
            "deployment"
        ]
    );
    assert!(runtime.contains("# Offline check reads references"));
    let parsed = registry_platform_config::RuntimeConfigLoader::new(
        registry_platform_config::RuntimeEnvelope {
            api_version: registry_coordinator::runtime::API_VERSION,
            kind: registry_coordinator::runtime::KIND,
        },
        registry_coordinator::runtime::DEFAULT_POSTURE,
    )
    .parse_str::<Value>(&runtime, |_| None)
    .unwrap()
    .config;
    assert_eq!(
        parsed["secretProviders"]["file"]["root"],
        path.join(".coordinator/secrets").to_str().unwrap()
    );
    let checked = cli(&[
        "--runtime-config",
        path.join("runtime.yaml").to_str().unwrap(),
        "check",
        directory,
    ]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stdout)
    );
    assert!(String::from_utf8(checked.stdout)
        .unwrap()
        .contains("Valid workflow claims-follow-up version 1"));
    assert!(cli(&["test", directory]).status.success());

    let named = root.path().join("second");
    let initialized = cli(&["init", named.to_str().unwrap(), "--id", "renewal-reminder"]);
    assert!(initialized.status.success());
    let workflow = fs::read_to_string(named.join("workflow.yaml")).unwrap();
    assert!(
        workflow.contains("\n  id: renewal-reminder\n"),
        "{workflow}"
    );
    assert!(
        workflow.contains("\n  processId: renewal-reminder\n"),
        "{workflow}"
    );
    let procedure = fs::read_to_string(named.join("procedure.bpmn")).unwrap();
    assert!(
        procedure.contains("<bpmn:process id=\"renewal-reminder\""),
        "{procedure}"
    );
    assert!(
        procedure.contains("bpmnElement=\"renewal-reminder\""),
        "{procedure}"
    );
}

#[test]
fn a_relative_runtime_config_is_read_from_the_current_directory() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("relative-flow");
    assert!(cli(&["init", path.to_str().unwrap()]).status.success());
    for (directory, runtime) in [
        (root.path().to_path_buf(), "relative-flow/runtime.yaml"),
        (path.clone(), "./runtime.yaml"),
        (path.join(".coordinator"), "../runtime.yaml"),
    ] {
        fs::create_dir_all(&directory).unwrap();
        let checked = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
            .args(["--runtime-config", runtime, "check", path.to_str().unwrap()])
            .current_dir(&directory)
            .env_remove("COORDINATOR_TEST_DATABASE_URL")
            .output()
            .unwrap();
        assert!(
            checked.status.success(),
            "{runtime}: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
        assert!(String::from_utf8(checked.stdout)
            .unwrap()
            .contains("Valid runtime configuration"));
    }
}

#[test]
fn init_fills_an_empty_directory_and_refuses_one_with_content_or_no_project_id() {
    let root = tempfile::tempdir().unwrap();
    let empty = root.path().join("empty");
    fs::create_dir(&empty).unwrap();
    let initialized = cli(&["init", empty.to_str().unwrap()]);
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    assert_eq!(fs::read_dir(&empty).unwrap().count(), 9);

    let occupied = root.path().join("occupied");
    fs::create_dir(&occupied).unwrap();
    fs::write(occupied.join("notes.txt"), "keep me").unwrap();
    let refused = cli(&["--format", "json", "init", occupied.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    let finding = &result["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.project.init");
    assert!(
        finding["message"].as_str().unwrap().contains("not empty"),
        "{finding}"
    );
    let action = finding["suggestedAction"].as_str().unwrap();
    assert!(action.contains("new or empty directory"), "{action}");
    assert!(!action.contains("--directory"), "{action}");
    assert_eq!(fs::read_dir(&occupied).unwrap().count(), 1);
    assert_eq!(
        fs::read_to_string(occupied.join("notes.txt")).unwrap(),
        "keep me"
    );

    let unnamed = root.path().join("My Flow");
    let refused = cli(&["--format", "json", "init", unnamed.to_str().unwrap()]);
    assert_eq!(refused.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    let finding = &result["diagnostics"][0];
    assert!(
        finding["message"].as_str().unwrap().contains("project id"),
        "{finding}"
    );
    assert!(finding["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("--id"));
    assert!(!unnamed.exists());
    let refused = cli(&[
        "--format",
        "json",
        "init",
        unnamed.to_str().unwrap(),
        "--id",
        "My Flow",
    ]);
    assert_eq!(refused.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    assert!(result["diagnostics"][0]["message"]
        .as_str()
        .unwrap()
        .contains("--id"));
    assert!(!unnamed.exists());
}

#[test]
fn human_output_is_the_default_and_explain_reads_the_graph_from_start() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = path.to_str().unwrap();
    let initialized = cli(&["init", directory]);
    assert!(initialized.status.success());
    let created = String::from_utf8(initialized.stdout).unwrap();
    assert!(created.starts_with("created: "), "{created}");
    assert!(created.contains("  workflow.yaml\n"), "{created}");
    assert!(created.contains("  procedure.bpmn\n"), "{created}");
    assert!(created.contains("  .gitignore\n"), "{created}");
    assert!(
        created.contains(&format!("next: coordinatorctl test {directory}\n")),
        "{created}"
    );
    assert!(!created.contains("--project"), "{created}");
    let order = [
        "due",
        "read-application",
        "permission",
        "notify",
        "skipped",
        "accepted",
    ];
    for arguments in [
        vec!["check", directory, "--explain"],
        vec!["--format", "human", "explain", directory],
    ] {
        let explained = cli(&arguments);
        assert!(
            explained.status.success(),
            "{}",
            String::from_utf8_lossy(&explained.stderr)
        );
        let text = String::from_utf8(explained.stdout).unwrap();
        assert!(text.starts_with("Workflow "), "{text}");
        let labels = [
            "Wait until send time",
            "Read application",
            "Notice permitted?",
            "Send notice",
            "No current permission",
            "Message accepted",
        ];
        assert!(text.lines().count() <= 14 + labels.len(), "{text}");
        assert!(
            text.contains("Deadline work list: Applications office (applications)\n"),
            "{text}"
        );
        let (_, listed) = text.split_once("\nSteps from start:\n").unwrap();
        let mut lines = listed.lines().filter_map(|line| line.strip_prefix("  "));
        for (label, id) in labels.into_iter().zip(order) {
            assert_eq!(lines.next(), Some(label), "{text}");
            let step = lines.next().unwrap().split_once(':').unwrap().0;
            assert_eq!(step, id, "{text}");
        }
        assert_eq!(lines.next(), None, "{text}");
        assert!(text.contains("send -> notify"), "{text}");
        assert!(text.contains("notices notices-submit-message"), "{text}");
    }
    let explained = cli(&["--format", "json", "explain", directory]);
    let result: Value = serde_json::from_slice(&explained.stdout).unwrap();
    let steps = result["steps"]
        .as_array()
        .unwrap()
        .iter()
        .map(|step| step["id"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert_eq!(steps, order);
    let runtime = path.join("runtime.yaml");
    let checked = cli(&["--runtime-config", runtime.to_str().unwrap(), "check"]);
    assert!(checked.status.success());
    let text = String::from_utf8(checked.stdout).unwrap();
    assert_eq!(text, "Valid runtime configuration\n");
    let output = root.path().canonicalize().unwrap().join("package");
    let packaged = cli(&["package", directory, "--output", output.to_str().unwrap()]);
    assert!(
        packaged.status.success(),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );
    let text = String::from_utf8(packaged.stdout).unwrap();
    assert!(
        text.starts_with(&format!("created: {}\n", output.display())),
        "{text}"
    );
    assert!(text.contains("package digest: sha256:"), "{text}");
}

#[test]
fn test_without_scenarios_names_the_missing_file_and_how_to_add_it() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = path.to_str().unwrap();
    assert!(cli(&["init", directory]).status.success());
    fs::remove_dir_all(path.join("fixtures")).unwrap();
    let refused = cli(&["--format", "json", "test", directory]);
    assert_eq!(refused.status.code(), Some(1));
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    let finding = &result["diagnostics"][0];
    assert_eq!(finding["code"], "coordinator.scenario.missing");
    assert!(finding["message"].as_str().unwrap().contains("missing"));
    assert!(finding["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("fixtures"));
    let action = finding["suggestedAction"].as_str().unwrap();
    assert!(action.contains("fixtures/"), "{action}");
    assert!(action.contains("--fixtures"), "{action}");
}

#[test]
fn package_into_an_existing_directory_names_it_and_how_to_write_a_new_one() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = path.to_str().unwrap();
    assert!(cli(&["init", directory]).status.success());
    let output = root.path().canonicalize().unwrap().join("package");
    let arguments = ["package", directory, "--output", output.to_str().unwrap()];
    assert!(cli(&arguments).status.success());
    let refused = cli(&arguments);
    assert_eq!(refused.status.code(), Some(1));
    let text = String::from_utf8(refused.stderr).unwrap();
    assert!(
        text.contains(&format!("{} already exists", output.display())),
        "{text}"
    );
    assert!(!text.contains("deployment contract"), "{text}");
    assert!(text.contains("--output"), "{text}");
}

fn fail_notice_fixture(path: &std::path::Path) -> (std::path::PathBuf, String) {
    let fixture = path.join("fixtures/notice-accepted-after-virtual-wait.yaml");
    let text = fs::read_to_string(&fixture).unwrap();
    fs::write(
        &fixture,
        text.replacen("state: completed", "state: refused", 1),
    )
    .unwrap();
    (fixture, text)
}

#[test]
fn package_runs_the_project_scenarios_and_refuses_when_one_fails() {
    let (root, path, _) = init_starter_project();
    let directory = path.to_str().unwrap();
    let (fixture, text) = fail_notice_fixture(&path);
    let output = root.path().canonicalize().unwrap().join("package");
    let refused = cli(&[
        "--format",
        "json",
        "package",
        directory,
        "--output",
        output.to_str().unwrap(),
    ]);
    assert_eq!(refused.status.code(), Some(1));
    assert!(!output.exists(), "a refused package leaves no directory");
    let result: Value = serde_json::from_slice(&refused.stdout).unwrap();
    let findings = result["diagnostics"].as_array().unwrap();
    assert_eq!(findings[0]["code"], "coordinator.package.scenarios-failed");
    assert!(findings[0]["source"]["file"]
        .as_str()
        .unwrap()
        .ends_with("fixtures"));
    let action = findings[0]["suggestedAction"].as_str().unwrap();
    assert!(action.contains("coordinatorctl test"), "{action}");
    assert!(!action.contains("--project"), "{action}");
    assert!(
        findings[1..]
            .iter()
            .any(|finding| finding["code"] == "coordinator.scenario.expectation"),
        "{findings:?}"
    );
    fs::write(&fixture, text).unwrap();
    assert!(
        cli(&["package", directory, "--output", output.to_str().unwrap()])
            .status
            .success()
    );
}

#[test]
fn only_commands_that_call_the_service_take_service_arguments() {
    for command in [
        "init",
        "check",
        "explain",
        "test",
        "package",
        "plan",
        "apply",
        "deployment-status",
        "openapi",
    ] {
        let help = String::from_utf8(cli(&[command, "--help"]).stdout).unwrap();
        assert!(!help.contains("--url"), "{command}: {help}");
        assert!(!help.contains("--token-file"), "{command}: {help}");
    }
    for command in [
        "start",
        "status",
        "list",
        "counts",
        "inspect",
        "history",
        "retry-same",
        "cancel",
        "reconcile",
        "reconcile-reminder",
        "settle-reminder",
        "resolve-follow-up",
        "confirm-follow-up",
        "accept-late-decision",
        "resolve-late-decision",
        "check-now",
        "doctor",
        "restore-hold",
        "release-restore-hold",
        "release-admission-hold",
        "complete-execution-recovery",
        "retain",
    ] {
        let help = String::from_utf8(cli(&[command, "--help"]).stdout).unwrap();
        assert!(help.contains("--url"), "{command}: {help}");
        assert!(help.contains("--token-file"), "{command}: {help}");
    }
}

#[test]
fn a_refused_command_line_names_the_argument_and_the_fix_for_that_mistake() {
    let (message, action) = usage_error(&[
        "package",
        "value-canary",
        "--output",
        "value-canary",
        "--url",
        "https://value-canary.example.org",
    ]);
    assert!(message.contains("--url"), "{message}");
    assert!(action.contains("Remove --url"), "{action}");
    assert!(action.contains("calls no service"), "{action}");
    let (message, action) = usage_error(&[
        "--url",
        "https://value-canary.example.org",
        "status",
        "--run",
        "00000000-0000-4000-8000-000000000001",
    ]);
    assert!(message.contains("--url"), "{message}");
    assert!(action.contains("after status"), "{action}");
    let (message, action) = usage_error(&["package", "value-canary"]);
    assert!(message.contains("--output"), "{message}");
    assert!(action.contains("Add --output"), "{action}");
    assert!(action.contains("coordinatorctl package --help"), "{action}");
    let (message, action) = usage_error(&["status", "--run", "value-canary"]);
    assert!(message.contains("--run"), "{message}");
    assert!(action.contains("coordinatorctl status --help"), "{action}");
    let (_, action) = usage_error(&["pakage"]);
    assert!(action.contains("coordinatorctl package"), "{action}");
}

/// Apply refuses a malformed operator reference before it reads the runtime
/// file, and never echoes the value.
#[test]
fn apply_refuses_a_malformed_operator_reference() {
    for initial in [&[][..], &["--initial-only"][..]] {
        let arguments = [
            &["--runtime-config", "/absent/runtime.yaml", "apply"],
            initial,
        ]
        .concat();
        let malformed = [
            arguments.as_slice(),
            &["--operator-reference", "value-canary with spaces"],
        ]
        .concat();
        let (message, action) = usage_error(&malformed);
        assert_eq!(message, "invalid value for --operator-reference");
        assert_eq!(
            action,
            "Correct the value of --operator-reference; `coordinatorctl apply --help` describes it."
        );
    }
}

#[test]
fn check_locates_a_missing_binding_without_printing_configured_values() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = path.to_str().unwrap();
    assert!(cli(&["init", directory]).status.success());
    let runtime = path.join("runtime.yaml");
    let mut document: Value = registry_platform_config::RuntimeConfigLoader::new(
        registry_platform_config::RuntimeEnvelope {
            api_version: registry_coordinator::runtime::API_VERSION,
            kind: registry_coordinator::runtime::KIND,
        },
        registry_coordinator::runtime::DEFAULT_POSTURE,
    )
    .parse_str::<Value>(&fs::read_to_string(&runtime).unwrap(), |_| None)
    .unwrap()
    .config;
    let original = document["connections"]
        .as_object_mut()
        .unwrap()
        .remove("applications")
        .unwrap();
    document["connections"]["wrong-name"] = original;
    document["connections"]["wrong-name"]["authorization"]["resource"] =
        Value::String("urn:example:configured-value-canary".into());
    fs::write(&runtime, serde_norway::to_string(&document).unwrap()).unwrap();
    let refused = cli(&[
        "--format",
        "json",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "check",
        directory,
    ]);
    assert!(!refused.status.success());
    let report = String::from_utf8(refused.stdout).unwrap();
    assert!(!report.contains("configured-value-canary"));
    let result: Value = serde_json::from_str(&report).unwrap();
    assert_eq!(
        result["diagnostics"][0]["code"],
        "coordinator.runtime.workflow-binding"
    );
    assert_eq!(
        result["diagnostics"][0]["path"],
        "/connections/applications"
    );
    assert!(result["diagnostics"][0]["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("same logical name"));
}

#[path = "support/snapshot_boundary.rs"]
mod snapshot_boundary;

#[test]
fn check_and_package_refuse_oversized_canonical_snapshot_before_writing() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("project");
    snapshot_boundary::project_at_snapshot_size(&project, snapshot_boundary::SNAPSHOT_BOUND + 1);
    let output = root.path().join("package");
    for arguments in [
        vec!["--format", "json", "check", project.to_str().unwrap()],
        vec![
            "--format",
            "json",
            "package",
            project.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ],
    ] {
        let refused = cli(&arguments);
        assert!(
            !refused.status.success(),
            "oversized project must be refused"
        );
        assert!(refused.stderr.is_empty());
        let error: Value = serde_json::from_slice(&refused.stdout).unwrap();
        assert_eq!(
            error["diagnostics"][0]["code"],
            "coordinator.definition.snapshot-limit"
        );
        assert!(error["diagnostics"][0]["suggestedAction"]
            .as_str()
            .unwrap()
            .contains("393216"));
        assert!(!output.exists());
    }
    snapshot_boundary::project_at_snapshot_size(&project, snapshot_boundary::SNAPSHOT_BOUND);
    assert!(cli(&["check", project.to_str().unwrap()]).status.success());
    let packaged = cli(&[
        "--format",
        "json",
        "package",
        project.to_str().unwrap(),
        "--output",
        output.to_str().unwrap(),
    ]);
    assert!(
        packaged.status.success(),
        "{}",
        String::from_utf8_lossy(&packaged.stderr)
    );
    let report: Value = serde_json::from_slice(&packaged.stdout).unwrap();
    assert!(report["packageDigest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
    let bytes = fs::read_to_string(output.join("definition.json")).unwrap();
    assert_eq!(bytes.len(), snapshot_boundary::SNAPSHOT_BOUND);
    registry_coordinator::definition::Definition::from_snapshot(&bytes).unwrap();
}

#[test]
fn check_deny_warnings_still_lists_development_settings() {
    let directory = tempfile::tempdir().unwrap();
    let runtime = directory.path().join("runtime.yaml");
    let text = include_str!("../../../products/coordinator/examples/single-flow-runtime.yaml")
        .replace(
            "database:\n",
            "database:\n  transport: private-network-plaintext\n",
        );
    fs::write(&runtime, text).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .args([
            "--format",
            "json",
            "check",
            "--posture",
            "development",
            "--deny-warnings",
            "--runtime-config",
        ])
        .arg(runtime)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| {
                finding["code"] == "platform.posture.database-private-plaintext"
                    && finding["severity"] == "warning"
            }),
        "{report}"
    );
}

#[test]
fn coordinator_scenarios_kind_and_file_are_refused_and_fixtures_dir_is_checked() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap().join("follow-up");
    fs::create_dir(&project).unwrap();
    fs::write(
        project.join("workflow.yaml"),
        include_str!("../../../products/coordinator/examples/delayed-follow-up/workflow.yaml"),
    )
    .unwrap();
    fs::write(
        project.join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/delayed-follow-up/procedure.bpmn"),
    )
    .unwrap();
    fs::write(
        project.join("functions.rhai"),
        include_str!("../../../products/coordinator/examples/delayed-follow-up/functions.rhai"),
    )
    .unwrap();
    let fixtures_dir = project.join("fixtures");
    fs::create_dir(&fixtures_dir).unwrap();
    let valid_fixture = r#"# yaml-language-server: $schema=https://id.registrystack.org/schemas/coordinator/fixture/fixture.v1.schema.json
apiVersion: id.registrystack.org/formats/coordinator/fixture/v1
kind: CoordinatorFixture
id: permission-withdrawn
admittedAt: '2026-10-09T09:00:00Z'
input:
  applicationId: 00000000-0000-4000-8000-000000000001
  sendAfter: '2026-10-09T09:16:00Z'
replies:
  read-application:
  - type: success
    value:
      meta:
        registryId: applications-registry
        datasetId: applications
        recordTypeId: application
      data:
        recordId: 00000000-0000-4000-8000-000000000001
        revisionId: revision-1
        domainData:
          noticeAllowed: false
expect:
  path:
  - due
  - read-application
  - permission
  - skipped
  state: completed
  outcome:
    type: named
    value: no-current-permission
  output: null
  workflowElapsedSeconds: 960
"#;
    fs::write(
        fixtures_dir.join("permission-withdrawn.yaml"),
        valid_fixture,
    )
    .unwrap();
    let directory = project.to_str().unwrap();

    let checked = cli(&["--format", "json", "check", directory]);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stdout)
    );
    let tested = cli(&["--format", "json", "test", directory]);
    assert!(
        tested.status.success(),
        "{}",
        String::from_utf8_lossy(&tested.stdout)
    );
    let test_report: Value = serde_json::from_slice(&tested.stdout).unwrap();
    assert_eq!(test_report["passed"], 1);
    assert_eq!(test_report["fixtures"][0]["name"], "permission-withdrawn");

    // Old CoordinatorScenarios file at project root is refused.
    let legacy = r#"apiVersion: id.registrystack.org/formats/coordinator/scenarios/v1alpha1
kind: CoordinatorScenarios
cases: []
"#;
    fs::write(project.join("scenarios.yaml"), legacy).unwrap();
    let legacy_root = cli(&["--format", "json", "check", directory]);
    assert_eq!(
        legacy_root.status.code(),
        Some(1),
        "old scenarios.yaml must be refused: {}",
        String::from_utf8_lossy(&legacy_root.stdout)
    );
    let output = root.path().join("package");
    let legacy_package = cli(&[
        "--format",
        "json",
        "package",
        directory,
        "--output",
        output.to_str().unwrap(),
    ]);
    assert_eq!(legacy_package.status.code(), Some(1));
    assert!(
        !output.exists(),
        "a retired offline case file must prevent packaging"
    );
    let report: Value = serde_json::from_slice(&legacy_package.stdout).unwrap();
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| {
                item["code"] == "coordinator.project.misplaced-kind"
                    && item["source"]["file"]
                        .as_str()
                        .unwrap()
                        .ends_with("/scenarios.yaml")
            }),
        "{report}"
    );
    fs::remove_file(project.join("scenarios.yaml")).unwrap();

    // Old CoordinatorScenarios file inside fixtures/ is also refused.
    fs::write(fixtures_dir.join("legacy.yaml"), legacy).unwrap();
    let legacy_fixture = cli(&["--format", "json", "check", directory]);
    assert_eq!(
        legacy_fixture.status.code(),
        Some(1),
        "old CoordinatorScenarios inside fixtures/ must be refused: {}",
        String::from_utf8_lossy(&legacy_fixture.stdout)
    );
}

#[test]
fn check_and_package_agree_on_former_root_fixture_names() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().join("follow-up");
    let directory = project.to_str().unwrap();
    let init = cli(&["--format", "json", "init", directory]);
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stdout)
    );
    let checked = || cli(&["--format", "json", "check", directory]);
    let package = |destination: &std::path::Path| {
        cli(&[
            "--format",
            "json",
            "package",
            directory,
            "--output",
            destination.to_str().unwrap(),
        ])
    };
    let baseline = root.path().join("baseline-package");
    assert!(package(&baseline).status.success());
    let files = |path: &std::path::Path| {
        fs::read_dir(path)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let expected = files(&baseline);
    let journeys =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/dev-journeys.yaml");
    let development =
        include_str!("../../../products/coordinator/examples/delayed-follow-up/dev.yaml");
    let retired = "apiVersion: id.registrystack.org/formats/coordinator/scenarios/v1alpha1\nkind: CoordinatorScenarios\ncases: []\n";
    let malformed = "apiVersion: [\n";
    for extension in ["yml", "yaml"] {
        let input = project.join(format!("scenarios.{extension}"));
        let output = root.path().join(format!("{extension}-package"));
        for (text, code, pointer, line, column) in [
            (retired, "coordinator.project.misplaced-kind", "/kind", 2, 7),
            (malformed, "yaml.unexpected-end", "/apiVersion/0", 2, 1),
            ("", "config.missing-envelope", "", 1, 1),
        ] {
            fs::write(&input, text).unwrap();
            let check = checked();
            let packed = package(&output);
            let check_report: Value = serde_json::from_slice(&check.stdout).unwrap();
            let package_report: Value = serde_json::from_slice(&packed.stdout).unwrap();
            assert_eq!(
                (check.status.code(), packed.status.code()),
                (Some(1), Some(1)),
                "{extension} {code}: {check_report}; {package_report}"
            );
            assert!(!output.exists());
            let diagnostic = &check_report["diagnostics"][0];
            assert_eq!(diagnostic["code"], code, "{check_report}");
            assert_eq!(diagnostic["source"]["file"], input.to_str().unwrap());
            assert_eq!(diagnostic["path"], pointer, "{diagnostic}");
            assert_eq!(diagnostic["source"]["line"], line, "{diagnostic}");
            assert_eq!(diagnostic["source"]["column"], column, "{diagnostic}");
            assert_eq!(package_report["diagnostics"], check_report["diagnostics"]);
        }
        for (kind, text) in [("journeys", journeys), ("development", development)] {
            fs::write(&input, text).unwrap();
            assert!(checked().status.success());
            let output = root.path().join(format!("{extension}-{kind}-package"));
            let packed = package(&output);
            assert!(
                packed.status.success(),
                "{}",
                String::from_utf8_lossy(&packed.stdout)
            );
            assert_eq!(files(&output), expected);
            for name in &expected {
                assert_eq!(
                    fs::read(output.join(name)).unwrap(),
                    fs::read(baseline.join(name)).unwrap()
                );
            }
        }
        fs::remove_file(input).unwrap();
    }
}

#[test]
fn init_creates_the_native_fixture_directory() {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap().join("follow-up");
    let path = project.to_str().unwrap();
    let output = cli(&["--format", "json", "init", path]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let fixture = project.join("fixtures/notice-accepted-after-virtual-wait.yaml");
    assert!(fixture.is_file(), "{}", fixture.display());
    assert!(!project.join("scenarios.yaml").exists());
    let result = cli(&["--format", "json", "test", path]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(report["passed"], 6);
    assert!(report["fixtures"].is_array(), "{report}");
}

const TYPES_REQUIRED_FLAGS: &[&str] = &["--language", "typescript", "--output", "value-canary"];
const PACKAGE_REQUIRED_FLAGS: &[&str] = &["--output", "value-canary"];

fn with_suffix<'a>(prefix: &[&'a str], suffix: &[&'a str]) -> Vec<&'a str> {
    let mut arguments = Vec::with_capacity(prefix.len() + suffix.len());
    arguments.extend_from_slice(prefix);
    arguments.extend_from_slice(suffix);
    arguments
}

fn json_success(arguments: &[&str]) -> Value {
    let output = cli(arguments);
    assert_eq!(
        output.status.code(),
        Some(0),
        "{arguments:?}: expected exit 0 (stdout {} bytes, stderr {} bytes)",
        output.stdout.len(),
        output.stderr.len()
    );
    serde_json::from_slice(&output.stdout).unwrap_or_else(|error| {
        panic!(
            "{arguments:?}: expected JSON report ({} bytes): {error}",
            output.stdout.len()
        )
    })
}

fn init_starter_project() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let root = tempfile::tempdir().unwrap();
    let project = root.path().canonicalize().unwrap().join("first-workflow");
    let directory = project.to_str().unwrap();
    let initialized = cli(&["init", directory]);
    assert_eq!(
        initialized.status.code(),
        Some(0),
        "init starter project failed (stderr {} bytes)",
        initialized.stderr.len()
    );
    let runtime = project.join("runtime.yaml");
    (root, project, runtime)
}

#[test]
fn the_coordinatorctl_entry_installs_the_shared_panic_hook() {
    let (entry, _) = include_str!("../src/ctl.rs")
        .split_once("cli::run(")
        .expect("coordinatorctl calls cli::run");
    assert!(entry.contains("registry_cli_report::install_panic_hook("));
    assert!(entry.contains(r#"binary: "coordinatorctl""#));
    assert!(entry.contains("CTL_REPORT_API_VERSION"));
    assert!(entry.contains("CTL_REPORT_KIND"));
    assert!(entry.contains("DISPLAY_VERSION"));
}

#[test]
fn every_json_report_opens_with_ok_command_status_api_version_kind_then_version() {
    use registry_coordinator::cli::{CTL_REPORT_API_VERSION, CTL_REPORT_KIND};

    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let project = path.to_str().unwrap();
    let types = path.with_extension("ts");
    let package = path.with_extension("package");
    let json = |args: &[&str]| cli(&with_suffix(&["--format", "json"], args));
    for (command, output) in [
        ("init", json(&["init", project])),
        ("check", json(&["check", project])),
        ("test", json(&["test", project])),
        (
            "types",
            json(&[
                "types",
                project,
                "--language",
                "typescript",
                "--output",
                types.to_str().unwrap(),
            ]),
        ),
        (
            "package",
            json(&["package", project, "--output", package.to_str().unwrap()]),
        ),
        ("usage", json(&["init"])),
    ] {
        let ok = command != "usage";
        let status = if ok { "complete" } else { "usage-error" };
        assert_eq!(
            output.status.code(),
            Some(if ok { 0 } else { 2 }),
            "{command}"
        );
        let prefix = format!(
            r#"{{"ok":{ok},"command":"{command}","status":"{status}","apiVersion":"{CTL_REPORT_API_VERSION}","kind":"{CTL_REPORT_KIND}","version":""#
        );
        assert!(output.stdout.starts_with(prefix.as_bytes()), "{command}");
    }
}

#[test]
fn the_report_version_is_the_displayed_binary_version() {
    let output = cli(&["--version"]);
    assert!(output.status.success());
    let displayed = std::str::from_utf8(&output.stdout).unwrap().trim_end();
    let version = displayed.strip_prefix("coordinatorctl ").unwrap();
    let (_root, path, _) = init_starter_project();
    let report = json_success(&["--format", "json", "check", path.to_str().unwrap()]);
    assert_eq!(report["version"], version);
}

#[test]
fn check_and_explain_report_the_authored_version_as_workflow_version() {
    let (_root, path, _) = init_starter_project();
    let project = path.to_str().unwrap();
    for arguments in [
        &["--format", "json", "check", project][..],
        &["--format", "json", "check", project, "--explain"],
        &["--format", "json", "explain", project],
    ] {
        let report = json_success(arguments);
        assert_eq!(report["workflowVersion"], "1");
        assert_eq!(report["status"], "complete");
        assert_eq!(report["outcome"], "valid");
    }
}

#[test]
fn command_words_are_outcomes_and_status_is_the_exit_class() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().canonicalize().unwrap().join("first-workflow");
    let project = path.to_str().unwrap();
    let runtime = path.join("runtime.yaml");
    let types = path.with_extension("ts");
    let facts = path.with_extension("yaml");
    let success = |args: &[&str]| json_success(&with_suffix(&["--format", "json"], args));
    let initialized = success(&["init", project]);
    let valid = success(&["check", project]);
    let exported = success(&[
        "types",
        project,
        "--language",
        "typescript",
        "--output",
        types.to_str().unwrap(),
    ]);
    let generated = success(&[
        "generate",
        "identity-facts",
        "--runtime-config",
        runtime.to_str().unwrap(),
        "--output",
        facts.to_str().unwrap(),
    ]);
    let passed = success(&["test", project]);

    let text = fs::read_to_string(&runtime)
        .unwrap()
        .replace("type: breg", "type: ${COORDINATOR_CHECK_PRODUCT}");
    fs::write(&runtime, text).unwrap();
    let warning = success(&["check", "--runtime-config", runtime.to_str().unwrap()]);
    fail_notice_fixture(&path);
    let failed = cli(&["--format", "json", "test", project]);
    assert_eq!(failed.status.code(), Some(1));
    let failed: Value = serde_json::from_slice(&failed.stdout).unwrap();

    for (report, outcome) in [
        (initialized, "initialized"),
        (valid, "valid"),
        (warning, "valid-with-warnings"),
        (exported, "exported"),
        (generated, "generated"),
        (passed, "passed"),
    ] {
        assert_eq!(report["status"], "complete", "{outcome}");
        assert_eq!(report["outcome"], outcome);
    }
    assert_eq!(failed["ok"], false);
    assert_eq!(failed["status"], "domain-refusal");
    assert_eq!(failed["outcome"], "failed");
}

#[test]
fn a_command_without_a_word_reports_complete_and_no_outcome() {
    let (_root, path, _) = init_starter_project();
    let package = path.with_extension("package");
    for report in [
        json_success(&[
            "--format",
            "json",
            "package",
            path.to_str().unwrap(),
            "--output",
            package.to_str().unwrap(),
        ]),
        json_success(&["--format", "json", "explain", "transforms"]),
    ] {
        assert_eq!(report["status"], "complete");
        assert!(report.get("outcome").is_none());
    }
}

#[test]
fn positional_authoring_grammar_covers_check_combinations_explain_topics_and_types() {
    for (command, positional, retired) in [
        ("init", "<DIRECTORY>", &["--directory", "--project"][..]),
        ("check", "[PROJECT]", &["--project"][..]),
        ("explain", "<PROJECT>", &["--project"][..]),
        ("types", "<PROJECT>", &["--project"][..]),
        ("test", "<PROJECT>", &["--project"][..]),
        ("package", "<PROJECT>", &["--project"][..]),
    ] {
        let output = cli(&[command, "--help"]);
        assert_eq!(
            output.status.code(),
            Some(0),
            "{command} --help failed (stderr {} bytes)",
            output.stderr.len()
        );
        assert!(
            output.stderr.is_empty(),
            "{command} --help wrote unexpected stderr ({} bytes)",
            output.stderr.len()
        );
        let help = String::from_utf8(output.stdout).unwrap();
        assert!(
            help.contains(positional),
            "{command} help missing {positional}"
        );
        for &flag in retired {
            assert!(!help.contains(flag), "{command} help still lists {flag}");
        }
        if command == "explain" {
            assert!(
                help.contains("transforms"),
                "explain help missing transforms"
            );
        }
    }

    let (root, path, runtime_file) = init_starter_project();
    let directory = path.to_str().unwrap();
    let runtime = runtime_file.to_str().unwrap();

    // `check [PROJECT]` keeps runtime-only, project-only, both flag orders, and `--explain`.
    for arguments in [
        &["--format", "json", "--runtime-config", runtime, "check"][..],
        &["--format", "json", "check", "--runtime-config", runtime][..],
    ] {
        let report = json_success(arguments);
        assert_eq!(report["status"], "complete", "{arguments:?}");
        assert_eq!(report["outcome"], "valid", "{arguments:?}");
        assert!(report.get("workflow").is_none(), "{arguments:?}");
    }
    for arguments in [
        &["--format", "json", "check", directory][..],
        &[
            "--format",
            "json",
            "--runtime-config",
            runtime,
            "check",
            directory,
        ][..],
        &[
            "--format",
            "json",
            "check",
            directory,
            "--runtime-config",
            runtime,
        ][..],
        &[
            "--format",
            "json",
            "check",
            "--runtime-config",
            runtime,
            directory,
        ][..],
    ] {
        let report = json_success(arguments);
        assert_eq!(report["status"], "complete", "{arguments:?}");
        assert_eq!(report["outcome"], "valid", "{arguments:?}");
        assert_eq!(report["workflow"], "first-workflow", "{arguments:?}");
    }
    let report = json_success(&[
        "--format",
        "json",
        "--runtime-config",
        runtime,
        "check",
        directory,
        "--explain",
    ]);
    assert_eq!(report["workflow"], "first-workflow");
    assert_eq!(report["steps"].as_array().unwrap().len(), 6);

    // `explain <PROJECT>` preserves topic subcommands.
    let report = json_success(&["--format", "json", "explain", directory]);
    assert_eq!(report["workflow"], "first-workflow");
    assert_eq!(report["steps"].as_array().unwrap().len(), 6);

    let report = json_success(&["--format", "json", "explain", "transforms"]);
    assert!(report["helpers"]
        .as_array()
        .is_some_and(|helpers| !helpers.is_empty()));
    assert!(report["interpreterAbi"].is_string());

    let transforms_human = cli(&["explain", "transforms"]);
    assert_eq!(
        transforms_human.status.code(),
        Some(0),
        "explain transforms failed (stderr {} bytes)",
        transforms_human.stderr.len()
    );
    assert!(
        String::from_utf8(transforms_human.stdout)
            .unwrap()
            .starts_with("Transform helpers"),
        "expected human transform summary"
    );

    // `types <PROJECT>` accepts positional project before or after flags.
    let ts_output = root.path().canonicalize().unwrap().join("follow-up.ts");
    let py_output = root.path().canonicalize().unwrap().join("follow_up.py");
    for (arguments, output_path) in [
        (
            &[
                "--format",
                "json",
                "types",
                directory,
                "--language",
                "typescript",
                "--output",
                ts_output.to_str().unwrap(),
            ][..],
            &ts_output,
        ),
        (
            &[
                "--format",
                "json",
                "types",
                "--language",
                "python",
                "--output",
                py_output.to_str().unwrap(),
                directory,
            ][..],
            &py_output,
        ),
    ] {
        let report = json_success(arguments);
        assert_eq!(report["status"], "complete", "{arguments:?}");
        assert_eq!(report["outcome"], "exported", "{arguments:?}");
        assert_eq!(report["workflow"], "first-workflow", "{arguments:?}");
        assert!(
            report["workflowRevision"]
                .as_str()
                .is_some_and(|revision| revision.starts_with("sha256:")),
            "{arguments:?}"
        );
        let source = fs::read_to_string(output_path).unwrap();
        assert!(source.contains("first-workflow"), "{arguments:?}");
    }
}

#[test]
fn the_retired_project_and_directory_flags_are_refused() {
    for (arguments, flag) in [
        (vec!["init", "--directory", "value-canary"], "--directory"),
        (vec!["check", "--project", "value-canary"], "--project"),
        (vec!["explain", "--project", "value-canary"], "--project"),
        (
            with_suffix(
                &["types", "--project", "value-canary"],
                TYPES_REQUIRED_FLAGS,
            ),
            "--project",
        ),
        (vec!["test", "--project", "value-canary"], "--project"),
        (
            with_suffix(
                &["package", "--project", "value-canary"],
                PACKAGE_REQUIRED_FLAGS,
            ),
            "--project",
        ),
    ] {
        let command = arguments[0];
        let (message, action) = usage_error(&arguments);
        assert!(message.contains(flag), "{command}: {message}");
        assert!(
            action.contains(&format!("Remove {flag}")),
            "{command}: {action}"
        );
        assert!(
            action.contains(&format!("coordinatorctl {command} --help")),
            "{command}: {action}"
        );
    }

    for (arguments, flag) in [
        (&["init", "--directory", "value-canary"][..], "--directory"),
        (&["check", "--project", "value-canary"][..], "--project"),
    ] {
        let cwd = tempfile::tempdir().unwrap();
        let output = cli_in(cwd.path(), arguments);
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(
            output.stdout.is_empty(),
            "{arguments:?}: unexpected stdout ({} bytes)",
            output.stdout.len()
        );
        assert!(
            fs::read_dir(cwd.path()).unwrap().next().is_none(),
            "{arguments:?}: retired flag wrote into working directory"
        );
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.contains(flag),
            "{arguments:?}: stderr missing {flag}"
        );
        assert!(
            !stderr.contains("value-canary"),
            "{arguments:?}: stderr leaked input value"
        );
    }
}

#[test]
fn positional_usage_refuses_missing_extra_and_invalid_check_combinations() {
    for (arguments, expected) in [
        (vec!["init"], "<DIRECTORY>"),
        (vec!["explain"], "<PROJECT>"),
        (with_suffix(&["types"], TYPES_REQUIRED_FLAGS), "<PROJECT>"),
        (vec!["test"], "<PROJECT>"),
        (
            with_suffix(&["package"], PACKAGE_REQUIRED_FLAGS),
            "<PROJECT>",
        ),
    ] {
        let command = arguments[0];
        let (message, action) = usage_error(&arguments);
        assert!(message.contains(expected), "{command}: {message}");
        assert!(
            !message.contains("--project") && !message.contains("--directory"),
            "{command}: {message}"
        );
        assert!(
            action.contains(&format!("coordinatorctl {command} --help")),
            "{command}: {action}"
        );
    }

    for arguments in [
        vec!["init", "value-canary", "value-canary"],
        vec!["check", "value-canary", "value-canary"],
        vec!["explain", "value-canary", "value-canary"],
        vec!["explain", "transforms", "value-canary"],
        vec!["explain", "value-canary", "transforms"],
        with_suffix(
            &["types", "value-canary", "value-canary"],
            TYPES_REQUIRED_FLAGS,
        ),
        vec!["test", "value-canary", "value-canary"],
        with_suffix(
            &["package", "value-canary", "value-canary"],
            PACKAGE_REQUIRED_FLAGS,
        ),
    ] {
        let command = arguments[0];
        let (_message, action) = usage_error(&arguments);
        assert!(
            action.contains(&format!("coordinatorctl {command} --help")),
            "{command}: {action}"
        );
    }

    // `check --explain` still requires positional `PROJECT`, even with a valid `--runtime-config`.
    let (_root, _project, runtime_file) = init_starter_project();
    let runtime = runtime_file.to_str().unwrap();
    for arguments in [
        &["check", "--explain"][..],
        &["--runtime-config", runtime, "check", "--explain"][..],
        &["check", "--runtime-config", runtime, "--explain"][..],
    ] {
        let (message, action) = usage_error(arguments);
        assert!(message.contains("<PROJECT>"), "{arguments:?}: {message}");
        assert!(
            !message.contains("--project") && !action.contains("--project"),
            "{arguments:?}: {message}; {action}"
        );
        assert!(
            action.contains("coordinatorctl check --help"),
            "{arguments:?}: {action}"
        );
    }
}
