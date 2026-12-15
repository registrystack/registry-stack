// SPDX-License-Identifier: Apache-2.0

use std::{fs, path::Path};

use serde_json::{json, Value};

#[path = "support/cli.rs"]
mod cli;

const PROJECT: &str =
    include_str!("../../../products/casework/examples/standalone-decision/casework.yaml");
const FIXTURE: &str = include_str!(
    "../../../products/casework/examples/standalone-decision/fixtures/standalone-decision.yaml"
);

fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("casework.yaml"), PROJECT).unwrap();
    fs::create_dir(dir.path().join("fixtures")).unwrap();
    fs::write(dir.path().join("fixtures/b.yaml"), FIXTURE).unwrap();
    dir
}

fn run_test(project: &Path, options: &[&str], exit: i32) -> (Value, String) {
    let run = |format: &str| {
        let mut args = vec!["test", project.to_str().unwrap(), "--format", format];
        args.extend_from_slice(options);
        cli::caseworkctl(&args)
    };
    let json = run("json");
    assert_eq!(json.status.code(), Some(exit), "{json:?}");
    assert!(json.stderr.is_empty(), "{json:?}");
    let report: Value = serde_json::from_slice(&json.stdout).unwrap();
    assert_eq!(report["command"], "test");
    assert_eq!(report["ok"], exit == 0);

    let junit = run("junit");
    let stderr = String::from_utf8(junit.stderr).unwrap();
    assert_eq!(junit.status.code(), json.status.code(), "{stderr}");
    assert!(!stderr.trim().is_empty(), "missing human summary");
    assert!(!stderr.contains("<testsuites"), "{stderr}");
    for diagnostic in report["diagnostics"].as_array().unwrap() {
        assert!(
            stderr.contains(diagnostic["code"].as_str().unwrap()),
            "{stderr}"
        );
    }
    let xml = String::from_utf8(junit.stdout).unwrap();
    assert!(
        xml.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
        "{xml}"
    );
    assert_eq!(xml.matches("<testsuites ").count(), 1, "{xml}");
    assert!(xml.ends_with("</testsuites>\n"), "{xml}");
    (report, xml)
}

#[test]
fn junit_test_report_has_one_suite_per_fixture_file() {
    let dir = project();
    fs::write(dir.path().join("fixtures/a.yaml"), FIXTURE).unwrap();
    let (report, xml) = run_test(dir.path(), &[], 0);
    assert_eq!(report["status"], "complete");
    assert_eq!(report["proofBoundary"], "offline-synthetic");
    assert_eq!(
        report["fixtures"],
        json!([
            dir.path().join("fixtures/a.yaml"),
            dir.path().join("fixtures/b.yaml")
        ])
    );
    assert_eq!(
        xml,
        r#"<?xml version="1.0" encoding="UTF-8"?>
<testsuites name="caseworkctl test" tests="3" failures="0" errors="0">
  <testsuite name="check" tests="1" failures="0" errors="0" skipped="0">
    <testcase classname="check" name="caseworkctl check"/>
  </testsuite>
  <testsuite name="fixtures/a.yaml" tests="1" failures="0" errors="0" skipped="0">
    <testcase classname="fixtures/a.yaml" name="fixtures/a.yaml"/>
  </testsuite>
  <testsuite name="fixtures/b.yaml" tests="1" failures="0" errors="0" skipped="0">
    <testcase classname="fixtures/b.yaml" name="fixtures/b.yaml"/>
  </testsuite>
</testsuites>
"#
    );
}

#[test]
fn junit_test_report_fails_the_fixture_a_diagnostic_names() {
    let dir = project();
    let bad = dir.path().join("fixtures/a.yaml");
    fs::write(&bad, FIXTURE.replace("queue: decisions", "queue: unknown")).unwrap();
    let (report, xml) = run_test(dir.path(), &[], 1);
    assert_eq!(report["status"], "domain-refusal");
    let diagnostic = &report["diagnostics"][0];
    assert_eq!(diagnostic["source"]["file"], json!(bad));
    assert_eq!(diagnostic["code"], "casework.fixture.unknown-queue");
    assert!(
        xml.contains(r#"<testsuites name="caseworkctl test" tests="3" failures="1" errors="0">"#),
        "{xml}"
    );
    assert!(
        xml.contains(r#"<testcase classname="check" name="caseworkctl check"/>"#),
        "{xml}"
    );
    assert!(
        xml.contains(r#"<testcase classname="fixtures/b.yaml" name="fixtures/b.yaml"/>"#),
        "{xml}"
    );
    let message = diagnostic["message"].as_str().unwrap();
    let failure = format!(
        r#"<testsuite name="fixtures/a.yaml" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="fixtures/a.yaml" name="fixtures/a.yaml">
      <failure message="{message}">error[casework.fixture.unknown-queue]"#
    );
    assert!(xml.contains(&failure), "{xml}");
    let action = diagnostic["suggestedAction"].as_str().unwrap();
    assert!(xml.contains(&format!("  next: {action}")), "{xml}");
}

#[test]
fn junit_test_report_fails_the_check_suite_for_a_project_error() {
    let dir = project();
    fs::write(dir.path().join("casework.yaml"), "").unwrap();
    let (report, xml) = run_test(dir.path(), &[], 1);
    assert_eq!(report["diagnostics"][0]["code"], "config.missing-envelope");
    assert!(
        xml.contains(
            r#"<testsuite name="check" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="check" name="caseworkctl check">
      <failure message=""#
        ),
        "{xml}"
    );
}

#[test]
fn junit_is_refused_outside_test() {
    let dir = tempfile::tempdir().unwrap();
    let output = cli::caseworkctl(&["--format", "junit", "check", dir.path().to_str().unwrap()]);
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty(), "{output:?}");
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        concat!(
            "error[caseworkctl.format.unsupported] check $.format: The selected Casework command does not provide a JUnit report.\n",
            "  next: Rerun caseworkctl check with --format human or --format json; only caseworkctl test writes JUnit.\n"
        )
    );
}

#[test]
fn junit_test_exit_codes_match_the_json_run() {
    let dir = project();
    fs::write(
        dir.path().join("casework.yaml"),
        PROJECT.replace("label: Return for correction", "label: confirm"),
    )
    .unwrap();
    let (report, xml) = run_test(dir.path(), &[], 0);
    assert_eq!(
        report["diagnostics"][0]["code"],
        "casework.review-policy.duplicate-outcome-label"
    );
    assert_eq!(report["diagnostics"][0]["severity"], "warning");
    assert!(
        xml.contains(r#"<testsuites name="caseworkctl test" tests="2" failures="0" errors="0">"#),
        "{xml}"
    );
    let (denied, xml) = run_test(dir.path(), &["--deny-warnings"], 1);
    assert_eq!(denied["diagnostics"], report["diagnostics"]);
    assert!(
        xml.contains(r#"<testsuite name="check" tests="1" failures="1""#),
        "{xml}"
    );
    assert!(xml.contains("<failure message="), "{xml}");

    let (missing, xml) = run_test(&dir.path().join("missing"), &[], 3);
    assert_eq!(missing["status"], "operational-failure");
    assert_eq!(missing["diagnostics"][0]["code"], "caseworkctl.io-failure");
    assert!(
        xml.contains(
            r#"<testsuites name="caseworkctl test" tests="1" failures="1" errors="0">
  <testsuite name="setup" tests="1" failures="1" errors="0" skipped="0">
    <testcase classname="setup" name="caseworkctl test">
      <failure message=""#
        ),
        "{xml}"
    );
}
