// SPDX-License-Identifier: Apache-2.0
//! Hold one committed CLI report to its producing command and validate other
//! current offline commands against the generated, command-tagged report
//! schema. A temporary copy excludes local `.casework` session state.
//!
//! Regenerate the representative report after an intentional change:
//! `CASEWORKCTL_WRITE_REPORT_EXAMPLE=1 cargo test -p registry-caseworkctl --test report_examples`.

use std::path::{Path, PathBuf};

use jsonschema::{Draft, JSONSchema};
use serde_json::Value;

#[path = "support/cli.rs"]
#[allow(dead_code)]
mod cli;

const STANDALONE: &str = "products/casework/examples/standalone-decision";
const ADVANCED: &str = "products/casework/examples/multi-stage-routing-clocks";
const STAGE_OUTCOMES: &str = "products/casework/examples/stage-outcomes";
const CANONICAL: &str = "products/casework/examples/canonical-review";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .expect("repository root resolves")
}

fn stage_project(root: &Path, staging: &Path, project: &str) {
    fn copy(from: &Path, to: &Path) {
        std::fs::create_dir_all(to).expect("staging directory is created");
        for entry in std::fs::read_dir(from).expect("example directory reads") {
            let entry = entry.expect("example entry reads");
            if entry.file_name() == ".casework" {
                continue;
            }
            let target = to.join(entry.file_name());
            if entry.file_type().expect("entry type reads").is_dir() {
                copy(&entry.path(), &target);
            } else {
                std::fs::copy(entry.path(), target).expect("example file is copied");
            }
        }
    }
    copy(&root.join(project), &staging.join(project));
}

fn output(root: &Path, arguments: &[&str], expected_exit: i32) -> (Value, Vec<u8>) {
    let scratch = tempfile::tempdir().expect("temporary directory");
    for project in [STANDALONE, ADVANCED, STAGE_OUTCOMES] {
        stage_project(root, scratch.path(), project);
    }
    let mut args = vec!["--format", "json"];
    args.extend_from_slice(arguments);
    let output = cli::caseworkctl_command(&args)
        .current_dir(scratch.path())
        .output()
        .expect("caseworkctl starts");
    assert_eq!(output.status.code(), Some(expected_exit), "{arguments:?}");
    assert!(
        output.stderr.is_empty(),
        "caseworkctl {arguments:?} wrote stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("report is JSON");
    (report, output.stdout)
}

fn report_validator(root: &Path) -> JSONSchema {
    let schema: Value = serde_json::from_slice(
        &std::fs::read(root.join("products/casework/contracts/cli/report.schema.json"))
            .expect("generated report schema reads"),
    )
    .expect("generated report schema parses");
    JSONSchema::options()
        .with_draft(Draft::Draft202012)
        .compile(&schema)
        .expect("generated report schema compiles")
}

fn assert_report_matches_schema(validator: &JSONSchema, label: &str, report: &Value) {
    if let Err(errors) = validator.validate(report) {
        panic!(
            "{label} report violates schema: {}\n{report}",
            errors
                .map(|error| format!("{} at {}", error, error.instance_path))
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
}

#[test]
fn current_offline_reports_match_the_typed_contract_and_committed_check_example() {
    let root = repo_root();
    let validator = report_validator(&root);
    let commands: [(&[&str], i32, &str); 6] = [
        (&["check", STANDALONE], 0, "check"),
        (&["explain", ADVANCED], 0, "explain"),
        (&["test", ADVANCED], 0, "test"),
        (&["lifecycle"], 0, "lifecycle"),
        (&["package", STANDALONE, "--dry-run"], 0, "package"),
        (&["--not-a-real-argument"], 2, "usage"),
    ];
    for (arguments, exit, command) in commands {
        let (report, bytes) = output(&root, arguments, exit);
        assert_report_matches_schema(&validator, command, &report);
        assert_eq!(report["command"], command);
        assert_eq!(report["ok"], exit == 0);
        assert!(report.get("data").is_none());
        assert!(report["version"]
            .as_str()
            .is_some_and(|version| !version.is_empty()));
        if exit == 0 {
            assert_eq!(report["status"], "complete");
            assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(0));
        } else {
            assert_eq!(report["status"], "usage-error");
            assert!(report["diagnostics"]
                .as_array()
                .is_some_and(|items| !items.is_empty()));
        }
        if command == "check" {
            let path = root.join("products/casework/examples/formats/reports/check-report.json");
            if std::env::var_os("CASEWORKCTL_WRITE_REPORT_EXAMPLE").is_some() {
                std::fs::write(&path, &bytes).expect("representative report is written");
            } else {
                let committed =
                    std::fs::read_to_string(&path).expect("committed check report reads");
                let sample: Value = serde_json::from_str(&committed).unwrap();
                let sample_version = sample["version"]
                    .as_str()
                    .filter(|version| !version.is_empty())
                    .expect("the example carries its writer's displayed version");
                // Preserve the exact bytes of nested policy versions and every other field.
                let written = String::from_utf8(bytes).unwrap();
                let version_line = |version: &str| {
                    format!(
                        "\n  \"version\": {},\n",
                        serde_json::to_string(version).unwrap()
                    )
                };
                let actual = version_line(registry_platform_buildinfo::DISPLAY_VERSION);
                assert_eq!(written.matches(&actual).count(), 1);
                assert_eq!(
                    written.replacen(&actual, &version_line(sample_version), 1),
                    committed,
                    "committed check report drifted; regenerate and review it"
                );
            }
        }
    }
}

#[test]
fn check_keeps_hook_private_range_parameters_distinct_until_rendered() {
    let scratch = tempfile::tempdir().expect("temporary directory");
    stage_project(&repo_root(), scratch.path(), CANONICAL);
    let project = scratch.path().join(CANONICAL);
    let runtime = project.join("runtime.example.yaml");
    let source = std::fs::read_to_string(&runtime).expect("runtime example reads");
    let mut outcomes = Vec::new();
    for (ranges, environment, first, second, duplicate) in [
        (
            r#"["${HOOK_CIDR_A}", "${HOOK_CIDR_B}"]"#,
            false,
            "",
            "",
            false,
        ),
        (r#"[10.0.0.0/8, "${HOOK_CIDR_B}"]"#, false, "", "", false),
        (
            r#"["${HOOK_CIDR_A}", "${HOOK_CIDR_B}"]"#,
            true,
            "10.0.0.0/8",
            "172.16.0.0/12",
            false,
        ),
        (
            r#"[10.0.0.0/8, "${HOOK_CIDR_B}"]"#,
            true,
            "",
            "172.16.0.0/12",
            false,
        ),
        (
            r#"["${HOOK_CIDR_A}", "${HOOK_CIDR_B}"]"#,
            true,
            "10.0.0.0/8",
            "10.0.0.0/8",
            true,
        ),
        (
            r#"[10.0.0.0/8, "${HOOK_CIDR_B}"]"#,
            true,
            "",
            "10.0.0.0/8",
            true,
        ),
        ("[10.0.0.0/8, 10.0.0.0/8]", false, "", "", true),
    ] {
        let authored = format!(
            "{source}\ndestinations:\n  hooks:\n    coordinator:\n      url: https://coordinator.example.test/v1/review-completions\n      hmacSha256KeyRef: secret:file/completion-key\n      allowedPrivateCidrs: {ranges}\n"
        );
        std::fs::write(&runtime, &authored).expect("runtime file is written");
        let mut command = cli::caseworkctl_command(&["--format", "json", "check"]);
        command
            .arg(&project)
            .arg("--runtime-config")
            .arg(&runtime)
            .env("HOOK_CIDR_A", first)
            .env("HOOK_CIDR_B", second);
        if environment {
            command.arg("--environment");
        }
        let output = command.output().expect("caseworkctl starts");
        assert!(output.stderr.is_empty(), "{:?}", output.stderr);
        let report: Value = serde_json::from_slice(&output.stdout).expect("report is JSON");
        if duplicate {
            assert_eq!(output.status.code(), Some(1), "{report}");
            let diagnostic = &report["diagnostics"][0];
            assert_eq!(diagnostic["code"], "config.duplicate-item", "{report}");
            assert_eq!(
                diagnostic["path"], "/destinations/hooks/coordinator/allowedPrivateCidrs/1",
                "{report}"
            );
            assert_eq!(
                diagnostic["source"]["line"],
                authored.lines().count(),
                "{report}"
            );
            assert!(
                diagnostic["source"]["column"].as_u64().is_some(),
                "{report}"
            );
        } else {
            outcomes.push((ranges, environment, output.status.code(), report));
        }
    }
    assert!(
        outcomes.iter().all(|(_, _, exit, report)| {
            *exit == Some(0) && report["diagnostics"] == serde_json::json!([])
        }),
        "{outcomes:#?}"
    );
}

#[test]
fn check_with_a_runtime_file_lists_each_explicit_production_setting_it_states() {
    let root = repo_root();
    let scratch = tempfile::tempdir().expect("temporary directory");
    stage_project(&root, scratch.path(), CANONICAL);
    let project = scratch.path().join(CANONICAL);
    let runtime = project.join("runtime.example.yaml");
    let source = std::fs::read_to_string(&runtime).expect("runtime example reads");
    let anchor = "        allowedClients: [casework-client]\n";
    assert!(source.contains(anchor), "{source}");
    std::fs::write(
        &runtime,
        source.replace(
            anchor,
            // A production file lists its clients; the stated settings follow.
            "        allowedClients: [casework-console]\n        accessTokenType: JWT\n        scopeClaim: scp\n",
        ),
    )
    .expect("runtime file is written");
    let output = cli::caseworkctl_command(&["--format", "json", "check"])
        .arg(&project)
        .arg("--runtime-config")
        .arg(&runtime)
        .current_dir(scratch.path())
        .output()
        .expect("caseworkctl starts");
    assert_eq!(
        output.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: Value = serde_json::from_slice(&output.stdout).expect("report is JSON");
    let validator = report_validator(&root);
    assert_report_matches_schema(&validator, "check", &report);
    // A stated setting is a fact for a reviewer, not a diagnostic.
    assert_eq!(report["diagnostics"].as_array().map(Vec::len), Some(0));
    let lines = report["explicitProductionSettings"]
        .as_array()
        .expect("the check lists the explicit settings");
    let mut listed = lines
        .iter()
        .map(|line| {
            assert!(line["summary"]
                .as_str()
                .is_some_and(|text| !text.is_empty()));
            assert!(line["line"].as_u64().is_some(), "{line}");
            (
                line["code"].as_str().expect("a code"),
                line["pointer"].as_str().expect("a pointer"),
            )
        })
        .collect::<Vec<_>>();
    listed.sort_unstable();
    assert_eq!(
        listed,
        [
            (
                "platform.posture.jwt-access-token",
                "/authentication/oidc/issuers/main/accessTokenType"
            ),
            (
                "platform.posture.scope-claim",
                "/authentication/oidc/issuers/main/scopeClaim"
            ),
        ]
    );
}

#[test]
fn generate_run_source_is_not_a_command() {
    let root = repo_root();
    let (report, _) = output(
        &root,
        &[
            "generate",
            "run-source",
            STANDALONE,
            "--binding",
            "run-source.json",
        ],
        2,
    );
    assert_eq!(report["status"], "usage-error");
    assert_eq!(report["command"], "usage");
}

#[test]
fn advanced_calendar_revision_example_is_readable() {
    let path = repo_root().join(
        "products/casework/examples/multi-stage-routing-clocks/holiday-sets/office-holidays-7.yaml",
    );
    let bytes = std::fs::read(&path).expect("holiday revision example reads");
    let decoded =
        registry_casework_core::CaseworkHolidaySet::read(&path.display().to_string(), &bytes)
            .expect("holiday revision example is valid");
    let document = decoded.value.to_document();
    assert_eq!(document.holiday_set, "office-holidays");
    assert_eq!(document.revision, 7);
}

#[test]
fn explain_reports_policy_usage_and_project_level_resources() {
    let root = repo_root();
    let (report, _) = output(&root, &["explain", ADVANCED], 0);
    let policy = &report["reviewPolicies"][0];

    assert_eq!(policy["label"], "Regional review");
    assert_eq!(policy["stages"][0]["label"], "Technical review");
    assert_eq!(policy["routing"][0]["label"], "Northern requests");
    assert_eq!(
        policy["usedQueues"],
        serde_json::json!(["northern-review", "overdue-review", "signoff", "triage"])
    );
    assert_eq!(
        policy["decidingProfiles"],
        serde_json::json!(["staff", "supervisor"])
    );
    assert_eq!(
        policy["eligibleDecidingProfiles"],
        serde_json::json!(["staff", "supervisor"])
    );
    assert_eq!(report["clocks"].as_array().map(Vec::len), Some(2));
    assert_eq!(report["calendars"].as_array().map(Vec::len), Some(1));
    assert_eq!(report["trustedProducers"].as_array().map(Vec::len), Some(1));

    let (unlabelled, _) = output(&root, &["explain", STANDALONE], 0);
    assert!(unlabelled["reviewPolicies"][0].get("label").is_none());
    assert!(unlabelled["reviewPolicies"][0]["stages"][0]
        .get("label")
        .is_none());
    assert_eq!(
        unlabelled["reviewPolicies"][0]["stages"][0]["outcomes"],
        serde_json::json!(["confirmed", "rejected"]),
        "an omitted stage subset explains every policy outcome"
    );
}

#[test]
fn explain_shows_correctable_inputs_and_what_a_change_to_each_does() {
    let root = repo_root();
    let validator = report_validator(&root);
    let (default, _) = output(&root, &["explain", ADVANCED], 0);
    assert_eq!(
        default["reviewPolicies"][0]["resubmission"],
        serde_json::json!({
            "start": "first-stage",
            "correctable": [],
            "onChange": [],
            "otherwise": "restart-at-first-stage"
        })
    );

    let scratch = tempfile::tempdir().expect("temporary directory");
    stage_project(&root, scratch.path(), ADVANCED);
    let authored = scratch.path().join(ADVANCED).join("casework.yaml");
    let source = std::fs::read_to_string(&authored).expect("example reads");
    std::fs::write(
        &authored,
        source.replacen(
            "  regional-review:\n    label: Regional review\n",
            "  regional-review:\n    label: Regional review\n    resubmission: resume-at-returning-stage\n    correctable: [place-of-birth, child-name]\n",
            1,
        ),
    )
    .expect("example writes");
    let output = cli::caseworkctl_command(&["--format", "json", "explain", ADVANCED])
        .current_dir(scratch.path())
        .output()
        .expect("caseworkctl starts");
    assert_eq!(output.status.code(), Some(0));
    let report: Value = serde_json::from_slice(&output.stdout).expect("report is JSON");
    assert_report_matches_schema(&validator, "explain correctable", &report);
    let resubmission = &report["reviewPolicies"][0]["resubmission"];
    assert_eq!(resubmission["start"], "resume-at-returning-stage");
    assert_eq!(
        resubmission["correctable"],
        serde_json::json!(["place-of-birth", "child-name"])
    );
    assert_eq!(
        resubmission["onChange"],
        serde_json::json!([
            {"input": "place-of-birth", "effect": "resume-carrying-approvals"},
            {"input": "child-name", "effect": "resume-carrying-approvals"}
        ])
    );
    assert_eq!(resubmission["otherwise"], "restart-at-first-stage");
    // The text states when a resubmission resumes and that any other change
    // the producer reports restarts it.
    let text = resubmission["separationOfDuties"]
        .as_str()
        .expect("separation of duties text");
    for condition in [
        "relax",
        "latest round",
        "changes requested",
        "retained",
        "same policy revision",
        "that round is the submission the producer compared with",
        "no later request of this producer and policy was erased",
        "approved by the resubmission's initiator on a stage that excludes the initiator",
        "Any other change the producer reports",
        "first stage",
    ] {
        assert!(text.contains(condition), "{condition}: {text}");
    }
}

#[test]
fn explain_reports_each_stages_effective_outcomes() {
    let root = repo_root();
    let (report, _) = output(&root, &["explain", STAGE_OUTCOMES], 0);
    let stages = report["reviewPolicies"][0]["stages"]
        .as_array()
        .expect("stages are reported");

    assert_eq!(stages[0]["label"], "Local review");
    assert_eq!(
        stages[0]["outcomes"],
        serde_json::json!(["approved", "changes-requested", "rejected"])
    );
    assert_eq!(stages[1]["label"], "Final review");
    assert_eq!(
        stages[1]["outcomes"],
        serde_json::json!(["approved", "rejected"])
    );
}

#[test]
fn stage_outcomes_example_passes_offline_authoring_commands() {
    let root = repo_root();
    for command in ["check", "explain", "test"] {
        let (report, _) = output(&root, &[command, STAGE_OUTCOMES], 0);
        assert_eq!(report["command"], command);
        assert_eq!(report["status"], "complete");
    }
}

#[test]
fn explain_lists_every_access_profile_at_the_top_level() {
    let root = repo_root();
    let (report, _) = output(&root, &["explain", STANDALONE], 0);
    assert_eq!(
        report["accessProfiles"],
        serde_json::json!([
            {"id": "administrator", "principalClaim": "sub"},
            {"id": "requester", "principalClaim": "sub"},
            {"id": "staff", "principalClaim": "sub"},
            {"id": "supervisor", "principalClaim": "sub"}
        ])
    );
}

#[test]
fn explicit_bregctl_launch_failure_identifies_the_helper() {
    let root = repo_root();
    let scratch = tempfile::tempdir().unwrap();
    let helper = scratch.path().join("missing bregctl");
    let output = cli::caseworkctl_command(&["--format", "json", "check"])
        .arg(root.join(CANONICAL))
        .arg("--against-breg-package")
        .arg(scratch.path().join("package"))
        .arg("--bregctl-bin")
        .arg(&helper)
        .env_remove("RSTACK_GENERATION_DIR")
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(output.stderr.is_empty());
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["command"], "check");
    assert_eq!(report["status"], "operational-failure");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["code"], "caseworkctl.io-failure");
    assert_eq!(diagnostic["path"], "--bregctl-bin");
    let message = diagnostic["message"].as_str().unwrap();
    assert!(message.contains("start bregctl"), "{message}");
    assert!(message.contains(helper.to_str().unwrap()), "{message}");
    assert!(message.contains("--bregctl-bin"), "{message}");
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(action.contains("omit --bregctl-bin"), "{action}");
    assert!(action.contains("managed rstack"), "{action}");
    assert!(action.contains("matching helper"), "{action}");
}

const INBOX_CONTINUATION_FLOOR_REASON: &str = "rechecking a current continuation anchor uses one source read and the next current task needs another";

#[test]
fn check_enforces_inbox_continuation_floor_diagnostics() {
    let root = repo_root();
    let validator = report_validator(&root);
    let scratch = tempfile::tempdir().expect("temporary directory");
    stage_project(&root, scratch.path(), STANDALONE);
    let project = scratch.path().join(STANDALONE);
    let project_file = project.join("casework.yaml");
    let base_source = std::fs::read_to_string(&project_file).expect("standalone example reads");
    assert!(
        base_source.ends_with('\n')
            && !base_source.starts_with("inbox:")
            && !base_source.contains("\ninbox:"),
        "staged example should end with a newline and omit inbox"
    );
    let base_lines = base_source.lines().count();
    let expected_file = Path::new(STANDALONE)
        .join("casework.yaml")
        .display()
        .to_string();

    let run_check = |inbox_block: &str, expected_exit: i32| -> Value {
        let authored = format!("{base_source}{inbox_block}");
        std::fs::write(&project_file, &authored).expect("staged project file is written");
        let output = cli::caseworkctl_command(&["--format", "json", "check", STANDALONE])
            .current_dir(scratch.path())
            .output()
            .expect("caseworkctl starts");
        assert_eq!(
            output.status.code(),
            Some(expected_exit),
            "stdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(
            output.stderr.is_empty(),
            "caseworkctl check wrote stderr: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: Value = serde_json::from_slice(&output.stdout).expect("report is JSON");
        assert_report_matches_schema(&validator, "check", &report);
        assert_eq!(report["command"], "check");
        assert!(report.get("data").is_none());
        report
    };

    for (label, inbox_block, expected_pointer, expected_line, expected_column) in [
        (
            "maximumSourceReads=1",
            "inbox:\n  defaultPageSize: 1\n  maximumCandidateScan: 2\n  maximumSourceReads: 1\n",
            "/inbox/maximumSourceReads",
            base_lines + 4,
            23,
        ),
        (
            "maximumCandidateScan=1",
            "inbox:\n  defaultPageSize: 1\n  maximumCandidateScan: 1\n  maximumSourceReads: 2\n",
            "/inbox/maximumCandidateScan",
            base_lines + 3,
            25,
        ),
    ] {
        let report = run_check(inbox_block, 1);
        assert_eq!(report["ok"], false, "{label}: {report}");
        assert_eq!(report["status"], "domain-refusal", "{label}: {report}");
        let diagnostics = report["diagnostics"]
            .as_array()
            .expect("diagnostics is an array");
        assert_eq!(diagnostics.len(), 1, "{label}: {report}");
        let diagnostic = &diagnostics[0];
        assert_eq!(diagnostic["severity"], "error", "{label}: {report}");
        assert_eq!(
            diagnostic["code"], "config.out-of-range",
            "{label}: {report}"
        );
        assert_eq!(diagnostic["path"], expected_pointer, "{label}: {report}");
        assert_eq!(
            diagnostic["source"]["file"], expected_file,
            "{label}: {report}"
        );
        assert_eq!(
            diagnostic["source"]["line"], expected_line,
            "{label}: {report}"
        );
        assert_eq!(
            diagnostic["source"]["column"], expected_column,
            "{label}: {report}"
        );
        let message = diagnostic["message"]
            .as_str()
            .expect("diagnostic message is text");
        assert!(message.contains("from 2 to 10000"), "{label}: {message}");
        assert!(
            message.contains(INBOX_CONTINUATION_FLOOR_REASON),
            "{label}: {message}"
        );
        assert_eq!(
            diagnostic["suggestedAction"], "Write a whole number from 2 to 10000.",
            "{label}: {report}"
        );
    }

    let accepted = run_check(
        "inbox:\n  defaultPageSize: 1\n  maximumCandidateScan: 2\n  maximumSourceReads: 2\n",
        0,
    );
    assert_eq!(accepted["ok"], true, "{accepted}");
    assert_eq!(accepted["status"], "complete", "{accepted}");
    assert_eq!(accepted["diagnostics"], serde_json::json!([]), "{accepted}");
}
