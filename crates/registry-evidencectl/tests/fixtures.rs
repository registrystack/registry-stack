#![cfg(unix)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]

use std::{
    fs,
    os::unix::fs::PermissionsExt as _,
    path::{Path, PathBuf},
    process::{Command, Output},
};

use registry_platform_yaml::Reader;

#[path = "support/executable.rs"]
mod executable;
use executable::{output_waiting_for_busy_binary, retry_while_busy, wait_until_executable};

fn evidencectl() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    command.env_remove("REGISTRY_STACK_POSTURE");
    command
}

#[test]
fn a_busy_binary_is_retried_until_it_runs() {
    let mut attempts = 0;
    let result = retry_while_busy(
        || {
            attempts += 1;
            if attempts < 3 {
                Err(std::io::ErrorKind::ExecutableFileBusy.into())
            } else {
                Ok("ran")
            }
        },
        || true,
    );
    assert_eq!(result.unwrap(), "ran");
    assert_eq!(attempts, 3);
}

#[test]
fn only_a_busy_binary_is_waited_for() {
    let error = retry_while_busy::<()>(
        || Err(std::io::ErrorKind::PermissionDenied.into()),
        || panic!("only an executable-busy failure may wait"),
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);

    let error = retry_while_busy::<()>(
        || Err(std::io::ErrorKind::ExecutableFileBusy.into()),
        || false,
    )
    .unwrap_err();
    assert_eq!(error.kind(), std::io::ErrorKind::ExecutableFileBusy);
}

/// The race [`output_waiting_for_busy_binary`] exists for, made deterministic:
/// hold a copy open for writing exactly as a forked sibling would, and release
/// it only after the first exec has been refused.
///
/// Linux only. macOS executes a file that is open for writing, so the same
/// test there would pass without the retry.
#[cfg(target_os = "linux")]
#[test]
fn a_copy_still_held_open_for_writing_is_waited_for() {
    let dir = tempfile::tempdir().expect("tempdir");
    let ctl = dir.path().join("evidencectl");
    fs::copy(env!("CARGO_BIN_EXE_evidencectl"), &ctl).expect("copy evidencectl");
    let held = fs::OpenOptions::new()
        .write(true)
        .open(&ctl)
        .expect("hold the copy open for writing");
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(200));
        drop(held);
    });

    let output = output_waiting_for_busy_binary(Command::new(&ctl).arg("--version"))
        .expect("run evidencectl");
    assert!(output.status.success(), "{}", stderr_of(&output));
}

fn stdout_of(output: &Output) -> String {
    String::from_utf8(output.stdout.clone()).expect("utf8 stdout")
}

fn stderr_of(output: &Output) -> String {
    String::from_utf8(output.stderr.clone()).expect("utf8 stderr")
}

fn yaml_value(path: &Path) -> serde_json::Value {
    let bytes = fs::read(path).expect("read YAML document");
    Reader::new(path.to_string_lossy().into_owned())
        .scan(&bytes)
        .expect("scan YAML document")
        .expect("YAML document")
        .to_json_value()
}

/// Build a minimal deployment project: `runtime.yaml` at the root and a
/// `bundle/evidence.yaml` whose requirements reference the given
/// bundle-relative fixture paths. The driver only ever parses this file to
/// enumerate fixtures, so its other fields are placeholders.
fn write_project(root: &Path, fixture_paths: &[&str]) -> PathBuf {
    let project = root.join("project");
    fs::create_dir_all(project.join("bundle")).expect("create bundle dir");
    fs::write(project.join("runtime.yaml"), b"placeholder: true\n").expect("write runtime.yaml");

    let mut requirements = String::new();
    for (index, fixture_path) in fixture_paths.iter().enumerate() {
        requirements.push_str(&format!(
            "  - uri: urn:example:fixture:requirement:{index}\n    fixtures: {fixture_path}\n"
        ));
    }
    let evidence_yaml = format!("apiVersion: id.registrystack.org/formats/evidence/bundle/v1\nkind: EvidenceBundle\nrequirements:\n{requirements}");
    fs::write(project.join("bundle").join("evidence.yaml"), evidence_yaml)
        .expect("write bundle evidence.yaml");
    project
}

/// Write a stub `evidence` binary that:
/// - answers the version handshake with this build's own version, or with
///   `$STUB_VERSION` when that is set, and prints nothing at all when
///   `$STUB_VERSION` is empty; the handshake is deliberately absent from
///   `$ARGV_LOG`, which records the steps of the run itself;
/// - appends its argv (one argument per line, `===` between invocations) to
///   the file named by `$ARGV_LOG`;
/// - exits 1 with a fixed diagnostic on stderr or `$STUB_REFUSAL` on stdout
///   when its step name equals `$FAIL_STEP` (`check`, or
///   `evaluate:<fixture path>`), and exits 0 otherwise. A failing step also prints the structured failing-case line
///   the real binary promises when `$FAIL_CASE` is set, with
///   `$FAIL_EXPECTED`/`$FAIL_OBSERVED` as the two classes and no parenthetical
///   when they are unset;
/// - when the invocation asked for `--explain-format json`, prints the trace
///   document with `evaluatedCases` set to `$CASES` (or `null` when unset)
///   and `cases` set to the JSON array in `$STUB_CASES` (or `[]` when unset),
///   whether or not the step is the one named by `$FAIL_STEP`, mirroring the
///   real binary's own trace, which is emitted on both outcomes;
/// - otherwise prints the real `evidence evaluate` summary line, with `$CASES`
///   cases, when `$CASES` is set and the step is an evaluation.
fn write_stub_evidence(dir: &Path) -> PathBuf {
    let path = dir.join("evidence");
    let script = format!(
        r#"#!/bin/sh
set -eu

if [ "${{1:-}}" = "--version" ]; then
  reported="${{STUB_VERSION-{version}}}"
  if [ -n "$reported" ]; then
    printf 'evidence %s\n' "$reported"
  fi
  exit 0
fi

for arg in "$@"; do
  printf '%s\n' "$arg" >> "$ARGV_LOG"
done
printf '===\n' >> "$ARGV_LOG"

fixture=""
prev=""
explain_json="false"
for arg in "$@"; do
  if [ "$prev" = "--fixture" ]; then
    fixture="$arg"
  fi
  prev="$arg"
done
case " $* " in
  *" --explain-format json "*) explain_json="true" ;;
esac

step="check"
for arg in "$@"; do
  case "$arg" in
    evaluate|bundle-evaluate) step="evaluate" ;;
  esac
done
if [ -n "$fixture" ]; then
  step="evaluate:$fixture"
fi

cases_json="null"
if [ -n "${{CASES:-}}" ]; then
  cases_json="$CASES"
fi

if [ "$step" = "${{FAIL_STEP:-}}" ]; then
  if [ "$explain_json" = "true" ]; then
    printf '{{"passed":false,"evaluatedCases":%s,"cases":%s}}\n' "$cases_json" "${{STUB_CASES:-[]}}"
  fi
  if [ -n "${{STUB_REFUSAL:-}}" ]; then
    printf '%s\n' "$STUB_REFUSAL"
  else
    printf 'stub failure for %s\n' "$step" >&2
  fi
  if [ -n "${{FAIL_CASE:-}}" ]; then
    if [ -n "${{FAIL_EXPECTED:-}}" ]; then
      printf 'case %s: stub failure for %s (expected class %s, observed class %s)\n' \
        "$FAIL_CASE" "$step" "$FAIL_EXPECTED" "${{FAIL_OBSERVED:-}}" >&2
    else
      printf 'case %s: stub failure for %s\n' "$FAIL_CASE" "$step" >&2
    fi
  fi
  exit 1
fi

if [ "$explain_json" = "true" ]; then
  printf '{{"passed":true,"evaluatedCases":%s,"cases":%s}}\n' "$cases_json" "${{STUB_CASES:-[]}}"
  exit 0
fi

if [ "$step" = "check" ] && [ -n "${{STUB_CHECK_OUTPUT:-}}" ]; then
  printf '%s\n' "$STUB_CHECK_OUTPUT"
  exit 0
fi
printf 'stub ok for %s\n' "$step"
if [ -n "$fixture" ] && [ -n "${{CASES:-}}" ]; then
  printf 'Evidence fixture passed (%s evaluated cases)\n' "$CASES"
fi
exit 0
"#,
        version = registry_platform_buildinfo::DISPLAY_VERSION
    );
    fs::write(&path, &script).expect("write stub evidence script");
    let mut permissions = fs::metadata(&path).expect("stat stub").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).expect("chmod stub");
    wait_until_executable(&path);
    path
}

/// Parse the argv log into one `Vec<String>` per invocation, in call order.
fn read_argv_log(path: &Path) -> Vec<Vec<String>> {
    let contents = fs::read_to_string(path).unwrap_or_default();
    contents
        .split("===\n")
        .filter(|block| !block.is_empty())
        .map(|block| block.lines().map(str::to_owned).collect())
        .collect()
}

#[test]
fn happy_path_runs_check_then_each_fixture_and_reports_pass() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "5")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("PASS: check"), "{stdout}");
    assert!(stdout.contains("PASS: fixtures/a.yaml"), "{stdout}");
    assert!(stdout.contains("PASS: fixtures/b.yaml"), "{stdout}");
    assert!(stdout.contains("3 passed, 0 failed"), "{stdout}");

    let runtime_path = project.join("runtime.yaml");
    let runtime_path = runtime_path.to_str().expect("runtime path is utf8");
    let invocations = read_argv_log(&argv_log);
    assert_eq!(
        invocations,
        vec![
            vec![
                "check",
                "--runtime-config",
                runtime_path,
                "--format",
                "json",
                "--posture",
                "production"
            ],
            vec![
                "evaluate",
                "--runtime-config",
                runtime_path,
                "--fixture",
                "fixtures/a.yaml",
                "--explain",
                "--explain-format",
                "json",
                "--posture",
                "production"
            ],
            vec![
                "evaluate",
                "--runtime-config",
                runtime_path,
                "--fixture",
                "fixtures/b.yaml",
                "--explain",
                "--explain-format",
                "json",
                "--posture",
                "production"
            ],
        ],
        "unexpected evidence invocations"
    );
}

#[test]
fn failed_development_fixture_reports_failure_before_check_warnings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let warning = registry_platform_yaml::Diagnostic::warning(
        "evidence.posture.local-assurance",
        "/assuranceProfile",
        "Local assurance permits locally held signing keys",
        "Build a production package.",
    );
    let output = evidencectl()
        .args([
            "fixtures",
            "run",
            "--posture",
            "development",
            "--format",
            "json",
        ])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env_remove("REGISTRY_STACK_POSTURE")
        .env("ARGV_LOG", dir.path().join("argv.log"))
        .env("FAIL_STEP", "evaluate:fixtures/a.yaml")
        .env(
            "STUB_CHECK_OUTPUT",
            serde_json::json!({"diagnostics": [warning]}).to_string(),
        )
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidencectl.fixtures.failed"
    );
    assert_eq!(
        report["diagnostics"][1]["code"],
        "evidence.posture.local-assurance"
    );
}

#[test]
fn successful_check_with_malformed_diagnostics_is_a_protocol_fault() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let output = evidencectl()
        .args(["fixtures", "run", "--format", "json"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "1")
        .env("STUB_CHECK_OUTPUT", r#"{"diagnostics":"malformed"}"#)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["check"]["stderr"],
        "Evidence check returned malformed diagnostics"
    );
    assert_eq!(read_argv_log(&argv_log).len(), 1);
}

#[test]
fn fixture_selection_runs_only_one_exact_referenced_fixture() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/ab.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .args(["--fixture", "fixtures/a.yaml"])
        .args(["--case", "positive"])
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "3")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run selected fixture");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    assert_eq!(report["passed"], serde_json::Value::Bool(true));
    assert_eq!(report["evaluatedCases"], serde_json::json!(3));
    assert_eq!(
        report["diagnostics"],
        serde_json::json!([]),
        "a passing run states its empty diagnostics list"
    );
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert_eq!(fixtures.len(), 1);
    assert_eq!(fixtures[0]["path"], "fixtures/a.yaml");

    let runtime_path = project.join("runtime.yaml");
    let runtime_path = runtime_path.to_str().expect("runtime path is utf8");
    assert_eq!(
        read_argv_log(&argv_log),
        vec![
            vec![
                "check",
                "--runtime-config",
                runtime_path,
                "--format",
                "json",
                "--posture",
                "production"
            ],
            vec![
                "evaluate",
                "--runtime-config",
                runtime_path,
                "--fixture",
                "fixtures/a.yaml",
                "--case",
                "positive",
                "--explain",
                "--explain-format",
                "json",
                "--posture",
                "production",
            ],
        ]
    );
}

#[test]
fn fixture_selection_refuses_non_exact_names_without_rendering_them() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let unreferenced = "fixtures/a.yaml-private-canary";

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .args(["--fixture", unreferenced])
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .output()
        .expect("refuse unreferenced fixture");

    assert!(!output.status.success());
    let stdout = stdout_of(&output);
    let stderr = stderr_of(&output);
    assert!(stderr.is_empty(), "--json wrote prose: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("one JSON refusal");
    assert_eq!(
        report["diagnostics"][0]["cause"],
        "selected fixture is not referenced by the project"
    );
    assert!(!stdout.contains(unreferenced), "selector leaked: {stdout}");
    assert!(
        read_argv_log(&argv_log).is_empty(),
        "an invalid selection must not reach Evidence"
    );
}

#[test]
fn editable_sqlite_starter_compiles_and_runs_through_bundle_only_seams() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("sqlite-project");
    let created = evidencectl()
        .args([
            "init",
            project.to_str().expect("project path is UTF-8"),
            "--transport",
            "sqlite-extract",
            "--profile",
            "local",
        ])
        .output()
        .expect("create SQLite starter");
    assert!(created.status.success(), "{}", stderr_of(&created));
    let project = fs::canonicalize(project).expect("canonical SQLite project");

    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "13")
        .output()
        .expect("run editable fixtures");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("PASS: check"), "{stdout}");
    assert!(
        stdout.contains("PASS: fixtures/record-status.yaml (13 cases)"),
        "{stdout}"
    );

    let invocations = read_argv_log(&argv_log);
    assert_eq!(invocations.len(), 3);
    assert_eq!(invocations[0][0], "render-discovery-description");
    assert_eq!(invocations[0][1], "--config");
    assert_eq!(invocations[1][0], "bundle-check");
    assert_eq!(invocations[1][1], "--bundle");
    assert_eq!(invocations[2][0], "bundle-evaluate");
    assert_eq!(invocations[2][1], "--bundle");
    assert_eq!(
        invocations[2][3..11],
        [
            "--fixture",
            "fixtures/record-status.yaml",
            "--explain",
            "--explain-format",
            "json",
            "--posture",
            "production",
            "--authority-document"
        ]
    );
    assert!(
        invocations[2][11].ends_with("/compiled-authority.yaml"),
        "the delegated fixture evaluation must receive the compiled complete authority: {:?}",
        invocations[2]
    );
}

#[test]
fn check_failure_short_circuits_before_any_fixture_evaluation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "check")
        .output()
        .expect("run evidencectl");

    assert!(
        !output.status.success(),
        "expected nonzero exit on check failure"
    );
    let stdout = stdout_of(&output);
    assert!(stdout.contains("FAIL: check"), "{stdout}");
    assert!(stdout.contains("stub failure for check"), "{stdout}");
    assert!(stdout.contains("0 passed, 1 failed"), "{stdout}");
    assert!(
        !stdout.contains("fixtures/a.yaml") && !stdout.contains("fixtures/b.yaml"),
        "no fixture should have been reported: {stdout}"
    );

    let invocations = read_argv_log(&argv_log);
    assert_eq!(
        invocations.len(),
        1,
        "evaluate must never be invoked once check fails: {invocations:?}"
    );
}

#[test]
fn one_failing_fixture_is_reported_with_its_stderr_and_the_rest_still_run() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/b.yaml")
        .output()
        .expect("run evidencectl");

    assert!(
        !output.status.success(),
        "expected nonzero exit on fixture failure"
    );
    let stdout = stdout_of(&output);
    assert!(stdout.contains("PASS: check"), "{stdout}");
    assert!(stdout.contains("PASS: fixtures/a.yaml"), "{stdout}");
    assert!(stdout.contains("FAIL: fixtures/b.yaml"), "{stdout}");
    assert!(
        stdout.contains("stub failure for evaluate:fixtures/b.yaml"),
        "failing step's stderr must be included: {stdout}"
    );
    assert!(stdout.contains("2 passed, 1 failed"), "{stdout}");

    let invocations = read_argv_log(&argv_log);
    assert_eq!(
        invocations.len(),
        3,
        "every fixture must still run despite one failure: {invocations:?}"
    );
}

/// A failing fixture names the case the binary reported, in the JSON report
/// and in the human diagnostics alike, parsed from the structured line the
/// binary promises and never invented by the driver.
#[test]
fn a_failing_fixture_carries_the_case_and_classes_the_binary_named() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let tail = "case positive-mismatch: stub failure for evaluate:fixtures/a.yaml \
                (expected class string, observed class integer)";

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/a.yaml")
        .env("FAIL_CASE", "positive-mismatch")
        .env("FAIL_EXPECTED", "string")
        .env("FAIL_OBSERVED", "integer")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert_eq!(fixtures[0]["passed"], serde_json::Value::Bool(false));
    assert_eq!(
        fixtures[0]["failingCase"],
        serde_json::json!({
            "id": "positive-mismatch",
            "cause": "stub failure for evaluate:fixtures/a.yaml",
            "expectedClass": "string",
            "observedClass": "integer",
        }),
        "the report must carry what the binary said, not a second opinion"
    );
    // This binary never reported a count for the failing step (`$CASES` is
    // unset), so naming the case must not make the driver invent one.
    assert!(
        fixtures[0].get("evaluatedCases").is_none(),
        "a named failing case fabricated a count: {}",
        fixtures[0]
    );
    assert_eq!(report["evaluatedCases"], serde_json::json!(0));

    // The human mode relays the same line through the captured stderr.
    let human = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/a.yaml")
        .env("FAIL_CASE", "positive-mismatch")
        .env("FAIL_EXPECTED", "string")
        .env("FAIL_OBSERVED", "integer")
        .output()
        .expect("run evidencectl for human diagnostics");
    assert!(stdout_of(&human).contains(tail), "{}", stdout_of(&human));
}

/// A failing case whose comparison reached no value class says exactly that:
/// the identifier and the cause, with no class fields to misread.
#[test]
fn a_failing_case_without_classes_carries_no_class_fields() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/a.yaml")
        .env("FAIL_CASE", "expectation-stage")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert_eq!(
        fixtures[0]["failingCase"],
        serde_json::json!({
            "id": "expectation-stage",
            "cause": "stub failure for evaluate:fixtures/a.yaml",
        })
    );
}

/// A binary that fails without the structured line keeps the report honest:
/// no failing case is named, and the captured stderr still says everything
/// the binary did.
#[test]
fn an_unstructured_failure_names_no_case() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/a.yaml")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert!(
        fixtures[0].get("failingCase").is_none(),
        "an unstructured failure named a case anyway: {}",
        fixtures[0]
    );
    assert!(fixtures[0]["stderr"]
        .as_str()
        .expect("failing fixture carries stderr")
        .contains("stub failure for evaluate:fixtures/a.yaml"));
}

#[test]
fn json_output_is_one_parseable_document_on_stdout_with_expected_pass_fail_values() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("FAIL_STEP", "evaluate:fixtures/b.yaml")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let stdout = stdout_of(&output);
    let stdout_lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        stdout_lines.len(),
        1,
        "stdout must carry exactly one JSON document: {stdout}"
    );

    let report: serde_json::Value =
        serde_json::from_str(stdout_lines[0]).expect("parse JSON report");
    assert_eq!(report["passed"], serde_json::Value::Bool(false));
    assert_eq!(report["check"]["passed"], serde_json::Value::Bool(true));
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert_eq!(fixtures.len(), 2);
    assert_eq!(fixtures[0]["path"], "fixtures/a.yaml");
    assert_eq!(fixtures[0]["passed"], serde_json::Value::Bool(true));
    assert_eq!(fixtures[1]["path"], "fixtures/b.yaml");
    assert_eq!(fixtures[1]["passed"], serde_json::Value::Bool(false));
    assert!(fixtures[1]["stderr"]
        .as_str()
        .expect("failing fixture carries stderr")
        .contains("stub failure for evaluate:fixtures/b.yaml"));

    // Under JSON the report is the whole answer; nothing reaches stderr.
    assert!(output.stderr.is_empty(), "{}", stderr_of(&output));
    assert_eq!(report["ok"], serde_json::Value::Bool(false));
    assert_eq!(report["command"], "fixtures run");
    assert_eq!(report["status"], "domain-refusal");
    assert_eq!(report["outcome"], "failed");
}

/// The step counts measure artifacts, and a reader takes the summary line for
/// coverage. Two fixture files holding seven cases each is a fourteen-case run,
/// and reporting it as `3 passed` says nothing about how much was exercised.
#[test]
fn the_summary_totals_the_cases_each_fixture_evaluated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "7")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("PASS: fixtures/a.yaml (7 cases)"),
        "{stdout}"
    );
    assert!(
        stdout.contains("3 passed, 0 failed (14 cases evaluated)"),
        "{stdout}"
    );

    // A failing fixture still reports how many cases it reached, so the total
    // is not short just because one fixture failed.
    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "7")
        .env("FAIL_STEP", "evaluate:fixtures/b.yaml")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    assert_eq!(report["evaluatedCases"], serde_json::json!(14));
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert_eq!(fixtures[0]["evaluatedCases"], serde_json::json!(7));
    assert_eq!(
        fixtures[1]["evaluatedCases"],
        serde_json::json!(7),
        "a failed fixture must still report the count evidence gave it: {}",
        fixtures[1]
    );
}

/// An `evidence` that reports no count at all leaves the total short rather
/// than guessed. The driver makes no semantic decision of its own, and a
/// fabricated case count would be exactly that.
#[test]
fn an_unrecognized_summary_line_is_counted_as_nothing() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env_remove("CASES")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("2 passed, 0 failed (0 cases evaluated)"),
        "{stdout}"
    );
    assert!(
        !stdout.contains("cases)\n") || !stdout.contains("PASS: fixtures/a.yaml ("),
        "an uncounted fixture must not claim a count: {stdout}"
    );
    // Counting nothing is honest; reporting it as success is not.
    assert!(
        !output.status.success(),
        "a run that counted no case reported success: {stdout}"
    );
}

/// The global `--format json` spelling must keep stdout a single JSON
/// document too: an agent parses stdout directly, and the human progress
/// lines belong on stderr where every other JSON writer keeps them.
#[test]
fn the_global_format_json_flag_keeps_test_stdout_one_json_document() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["test", "--format", "json"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "3")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    let stdout = stdout_of(&output);
    let stdout_lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        stdout_lines.len(),
        1,
        "stdout must carry exactly one JSON document: {stdout}"
    );
    assert!(!stdout.contains("PASS:"), "{stdout}");
    let report: serde_json::Value =
        serde_json::from_str(stdout_lines[0]).expect("parse JSON report");
    assert_eq!(report["passed"], serde_json::Value::Bool(true));
    assert_eq!(report["evaluatedCases"], serde_json::json!(3));

    assert!(output.stderr.is_empty(), "{}", stderr_of(&output));
}

/// A run whose steps all pass but whose fixtures evaluated nothing is the one
/// green result that means nothing at all: a reader takes it for proof the
/// deployment answers its questions, and no question was ever asked.
#[test]
fn a_run_that_evaluated_no_case_fails_instead_of_reporting_success() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "0")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success(), "{}", stdout_of(&output));
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    assert_eq!(report["passed"], serde_json::Value::Bool(false));
    assert_eq!(report["evaluatedCases"], serde_json::json!(0));

    // The verdict comes from the empty count, not from a failing step: every
    // step this run took passed, which is exactly what makes it misleading.
    assert_eq!(report["check"]["passed"], serde_json::Value::Bool(true));
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert!(
        fixtures
            .iter()
            .all(|fixture| fixture["passed"] == serde_json::Value::Bool(true)),
        "{report}"
    );

    assert!(output.stderr.is_empty(), "{}", stderr_of(&output));
    assert_eq!(
        report["diagnostics"][0]["code"],
        "evidencectl.fixtures.no-case"
    );
    assert!(
        report["diagnostics"][0]["suggestedAction"]
            .as_str()
            .is_some_and(|action| action.contains("Declare")),
        "the failure must name what to do about it: {report}"
    );
}

/// A binary that answers nothing recognizable to `--version` is not the
/// runtime this driver delegates every semantic decision to, and finding that
/// out after a green run is finding it out too late.
#[test]
fn a_foreign_evidence_binary_is_refused_before_any_step() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("STUB_VERSION", "")
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("did not report an Evidence runtime version"),
        "{stderr}"
    );
    assert!(
        stderr.contains(stub.to_str().expect("stub path is utf8")),
        "the refusal must name the binary it refused: {stderr}"
    );
    assert!(
        !argv_log.exists(),
        "a refused binary must never be asked to run a step"
    );
}

/// A mismatched pair is the same problem one step later: `evidencectl` reads
/// the runtime's own output, so a run against another build reports whatever
/// that build happened to print.
#[test]
fn a_mismatched_evidence_binary_is_refused_naming_both_versions() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let reported = "0.0.1-another-build";

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("STUB_VERSION", reported)
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains(reported), "{stderr}");
    assert!(
        stderr.contains(registry_platform_buildinfo::DISPLAY_VERSION),
        "the refusal must name this evidencectl's own version too: {stderr}"
    );
    assert!(
        stderr.contains("--evidence-bin"),
        "the refusal must name the remedy: {stderr}"
    );
    assert!(
        !argv_log.exists(),
        "a refused binary must never be asked to run a step"
    );
}

/// The documented adopter path has to reach the trace the runtime can print.
///
/// The driver decides nothing about the trace: it asks for one on each
/// evaluation and relays what `evidence` printed. The check step is left alone,
/// because a bundle check has no case to explain.
#[test]
fn explain_is_asked_of_every_evaluation_and_the_trace_is_relayed() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--explain")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "7")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains("\"cases\": []"),
        "the trace never reached the operator: {stdout}"
    );
    // Relaying the trace must not cost the count, which is read from the
    // summary line the runtime prints beside it.
    assert!(
        stdout.contains("3 passed, 0 failed (14 cases evaluated)"),
        "{stdout}"
    );

    let runtime_path = project.join("runtime.yaml");
    let runtime_path = runtime_path.to_str().expect("runtime path is utf8");
    let invocations = read_argv_log(&argv_log);
    assert_eq!(
        invocations,
        vec![
            vec![
                "check",
                "--runtime-config",
                runtime_path,
                "--format",
                "json",
                "--posture",
                "production"
            ],
            vec![
                "evaluate",
                "--runtime-config",
                runtime_path,
                "--fixture",
                "fixtures/a.yaml",
                "--explain",
                "--explain-format",
                "json",
                "--posture",
                "production"
            ],
            vec![
                "evaluate",
                "--runtime-config",
                runtime_path,
                "--fixture",
                "fixtures/b.yaml",
                "--explain",
                "--explain-format",
                "json",
                "--posture",
                "production"
            ],
        ],
        "unexpected evidence invocations"
    );
}

/// A run nobody asked to explain carries no trace, in either output mode.
///
/// The trace is the one thing in this report that can name what a source
/// returned, so it is present only where it was asked for.
#[test]
fn an_unexplained_run_relays_no_trace() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "4")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let report: serde_json::Value =
        serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert!(
        fixtures[0].get("trace").is_none(),
        "an unexplained run reported a trace: {}",
        fixtures[0]
    );
    assert!(
        !stderr_of(&output).contains("stub ok for evaluate:fixtures/a.yaml"),
        "an unexplained run printed the runtime's output"
    );
}

/// An explained JSON run carries each trace in the document it promises.
///
/// The whole point of `--json` is that one document is the report. A trace
/// printed beside it, on a stream the caller is not parsing, is a trace the
/// caller asked for and did not get.
#[test]
fn an_explained_json_run_carries_each_trace_in_its_report() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .arg("--json")
        .arg("--explain")
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "6")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    let stdout_lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        stdout_lines.len(),
        1,
        "stdout must carry exactly one JSON document: {stdout}"
    );
    let report: serde_json::Value =
        serde_json::from_str(stdout_lines[0]).expect("parse JSON report");
    let fixtures = report["fixtures"].as_array().expect("fixtures array");
    assert!(
        fixtures[0]["trace"]["cases"] == serde_json::json!([]),
        "{}",
        fixtures[0]
    );
}

#[test]
fn a_directory_without_a_project_errors_clearly_without_invoking_evidence() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("project");
    fs::create_dir_all(&project).expect("create project dir");
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("evidence.project.not-found"), "{stderr}");
    assert!(
        stderr.contains(project.join("evidence.yaml").to_str().unwrap()),
        "{stderr}"
    );
    assert!(!argv_log.exists(), "evidence must never be invoked");
}

#[test]
fn unresolvable_evidence_binary_errors_clearly() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let missing_bin = dir.path().join("nowhere").join("evidence");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .env_remove("RSTACK_GENERATION_DIR")
        .arg("--evidence-bin")
        .arg(&missing_bin)
        .output()
        .expect("run evidencectl");

    let stderr = stderr_of(&output);
    assert_eq!(output.status.code(), Some(3), "{stderr}");
    assert!(stderr.contains("evidence binary not found"), "{stderr}");
    assert!(
        stderr.contains(missing_bin.to_str().expect("utf8 path")),
        "{stderr}"
    );
}

#[test]
fn fixtures_are_discovered_at_a_relative_package_root_named_in_runtime_yaml() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("project");
    fs::create_dir_all(project.join("custom-bundle")).expect("create custom bundle dir");
    fs::write(
        project.join("runtime.yaml"),
        b"placeholder: true\npackage:\n  root: custom-bundle\n",
    )
    .expect("write runtime.yaml");
    fs::write(
        project.join("custom-bundle").join("evidence.yaml"),
        "apiVersion: id.registrystack.org/formats/evidence/bundle/v1\nkind: EvidenceBundle\nrequirements:\n  - uri: urn:example:fixture:requirement:0\n    fixtures: fixtures/a.yaml\n",
    )
    .expect("write bundle evidence.yaml");

    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "2")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("PASS: fixtures/a.yaml"), "{stdout}");
    assert!(stdout.contains("2 passed, 0 failed"), "{stdout}");
}

#[test]
fn fixtures_are_discovered_at_an_absolute_package_root_named_in_runtime_yaml() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("project");
    fs::create_dir_all(&project).expect("create project dir");
    let bundle_directory = dir.path().join("elsewhere").join("bundle");
    fs::create_dir_all(&bundle_directory).expect("create bundle dir");

    let runtime_yaml = format!(
        "placeholder: true\npackage:\n  root: {}\n",
        bundle_directory.to_str().expect("bundle directory is utf8")
    );
    fs::write(project.join("runtime.yaml"), runtime_yaml).expect("write runtime.yaml");
    fs::write(
        bundle_directory.join("evidence.yaml"),
        "apiVersion: id.registrystack.org/formats/evidence/bundle/v1\nkind: EvidenceBundle\nrequirements:\n  - uri: urn:example:fixture:requirement:0\n    fixtures: fixtures/a.yaml\n",
    )
    .expect("write bundle evidence.yaml");

    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "2")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(stdout.contains("PASS: fixtures/a.yaml"), "{stdout}");
    assert!(stdout.contains("2 passed, 0 failed"), "{stdout}");
}

#[test]
fn a_non_executable_evidence_on_path_is_skipped_with_a_clear_resolution_error() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);

    // Isolate PATH fallback from an installed sibling in Cargo's binary directory.
    let installed = dir.path().join("isolated-bin");
    fs::create_dir(&installed).expect("create isolated binary directory");
    let ctl = installed.join("evidencectl");
    fs::copy(env!("CARGO_BIN_EXE_evidencectl"), &ctl).expect("copy evidencectl");

    let path_dir = dir.path().join("path-entry");
    fs::create_dir(&path_dir).expect("create path entry dir");
    let candidate = path_dir.join("evidence");
    fs::write(&candidate, b"#!/bin/sh\nexit 0\n").expect("write candidate");
    let mut permissions = fs::metadata(&candidate)
        .expect("stat candidate")
        .permissions();
    permissions.set_mode(0o644);
    fs::set_permissions(&candidate, permissions).expect("chmod candidate non-executable");

    let output = output_waiting_for_busy_binary(
        Command::new(ctl)
            .args(["fixtures", "run"])
            .arg(&project)
            .env("PATH", &path_dir)
            .env_remove("EVIDENCE_BIN"),
    )
    .expect("run evidencectl");

    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(
        stderr.contains("evidence binary not found"),
        "a non-executable candidate on PATH must be skipped: {stderr}"
    );
}

#[test]
fn evidence_bin_env_var_is_used_when_the_flag_is_omitted() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .env("EVIDENCE_BIN", &stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "1")
        .output()
        .expect("run evidencectl");

    assert!(output.status.success(), "{}", stderr_of(&output));
    let invocations = read_argv_log(&argv_log);
    assert_eq!(invocations.len(), 2, "check plus one fixture");
}

/// The documented local target journey, end to end: scaffold a project,
/// create a complete target without pre-creating `targets/`, then inspect its
/// authored grants offline and check the deployment closure through Evidence.
#[test]
fn a_fresh_local_target_journey_checks_and_explains_complete_normalized_grants() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).unwrap();
    let project = root.join("project");
    let created = evidencectl()
        .args(["init"])
        .arg(&project)
        .args(["--transport", "sqlite-extract", "--profile", "local"])
        .output()
        .expect("create SQLite starter");
    assert!(created.status.success(), "{}", stderr_of(&created));
    assert!(
        !project.join("targets").exists(),
        "init leaves custom deployment target directories to the operator"
    );

    let target = project.join("targets/local");
    let created = evidencectl()
        .args(["target", "new"])
        .arg(&target)
        .arg("--project")
        .arg(&project)
        .arg("--local")
        .output()
        .expect("create the first local target");
    assert!(created.status.success(), "{}", stderr_of(&created));

    let target_document = yaml_value(&target.join("target.yaml"));
    assert_eq!(target_document["project"], "local-evidence");
    assert_eq!(target_document["authority"], "authority.yaml");
    let public_key = target_document["signer"]["publicJwkFile"]
        .as_str()
        .expect("target names its public signing key");
    assert_eq!(
        fs::read(target.join(public_key)).expect("target public key asset"),
        fs::read(project.join(".generated/secrets/signing-p256-public.jwk.json"))
            .expect("project signing public key"),
        "the target publishes the public half of the generated project key"
    );
    assert!(
        !target
            .join(".generated/secrets/signing-p256-private.jwk.json")
            .exists(),
        "target authoring must never copy the private signing key"
    );

    let authority = yaml_value(&target.join("authority.yaml"));
    let profiles = authority["accessProfiles"]
        .as_object()
        .expect("complete target access profiles");
    assert_eq!(profiles.len(), 1);
    let grant = &profiles.values().next().unwrap()["grants"][0];
    assert_eq!(grant["definition"], "record-status");
    assert_eq!(grant["purpose"], "record-status-check");
    let subject = grant["subjects"][0].as_object().expect("granted subject");
    assert_eq!(subject["lookup"], "record-reference");
    assert!(!subject.contains_key("selectorProfile"));

    let explained = evidencectl()
        .args(["--format", "json", "target", "explain"])
        .arg(&target)
        .arg(&project)
        .output()
        .expect("explain the fresh target");
    assert!(explained.status.success(), "{}", stderr_of(&explained));
    let report: serde_json::Value =
        serde_json::from_slice(&explained.stdout).expect("target explanation JSON");
    assert_eq!(report["status"], "complete");
    assert_eq!(report["offline"], true);
    assert_eq!(report["secretResolution"], false);
    assert!(report["accessProfiles"]
        .as_object()
        .is_some_and(|p| !p.is_empty()));

    // The shared runtime stub answers the version handshake, provider
    // publication, bundle check and structured fixture-evaluation seams. The
    // target's referenced public key is a real published asset.
    let stub = write_stub_evidence(&root);
    let checked = evidencectl()
        .args(["fixtures", "run"])
        .arg(&project)
        .arg("--target")
        .arg(&target)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", root.join("argv.log"))
        .env("CASES", "13")
        .output()
        .expect("check and evaluate against the fresh target");
    assert!(
        checked.status.success(),
        "stdout: {}\nstderr: {}",
        stdout_of(&checked),
        stderr_of(&checked)
    );
    assert!(stdout_of(&checked).contains("13 cases"));
}

/// `init` declares the connections its Sources reference in the project's
/// local-target.yaml, and a target made for the same project must declare them
/// too, or packaging it refuses every Source.
#[test]
fn a_local_target_carries_the_connections_the_project_declares() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).unwrap();
    let project = root.join("project");
    let created = evidencectl()
        .args(["init"])
        .arg(&project)
        .args(["--transport", "sqlite-extract", "--profile", "local"])
        .output()
        .expect("create SQLite starter");
    assert!(created.status.success(), "{}", stderr_of(&created));
    let declared = yaml_value(&project.join("local-target.yaml"))["connections"].clone();
    assert!(
        declared.as_object().is_some_and(|map| !map.is_empty()),
        "the starter declares a connection for its Source: {declared}"
    );

    let target = project.join("targets/local");
    let created = evidencectl()
        .args(["target", "new"])
        .arg(&target)
        .arg("--project")
        .arg(&project)
        .arg("--local")
        .output()
        .expect("create the local target");
    assert!(created.status.success(), "{}", stderr_of(&created));

    assert_eq!(
        yaml_value(&target.join("target.yaml"))["connections"],
        declared,
        "the target declares the connections the project declares"
    );
    assert!(
        stdout_of(&created).contains("starter-source"),
        "the command says which connections it carried over: {}",
        stdout_of(&created)
    );
}

#[test]
fn local_target_generation_is_idempotent_and_refuses_changed_authored_settings() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).unwrap();
    let project = root.join("project");
    let created = evidencectl()
        .args(["init"])
        .arg(&project)
        .args(["--transport", "sqlite-extract", "--profile", "local"])
        .output()
        .unwrap();
    assert!(created.status.success(), "{}", stderr_of(&created));
    let target = project.join("targets/local");
    let create_target = || {
        evidencectl()
            .args(["target", "new"])
            .arg(&target)
            .arg("--project")
            .arg(&project)
            .arg("--local")
            .output()
            .unwrap()
    };
    let first = create_target();
    assert!(first.status.success(), "{}", stderr_of(&first));
    let target_path = target.join("target.yaml");
    let original = fs::read(&target_path).unwrap();
    let repeated = create_target();
    assert!(repeated.status.success(), "{}", stderr_of(&repeated));
    assert_eq!(fs::read(&target_path).unwrap(), original);

    let mut changed = yaml_value(&target_path);
    changed["assuranceProfile"] = serde_json::json!("production");
    fs::write(&target_path, serde_norway::to_string(&changed).unwrap()).unwrap();
    let changed_bytes = fs::read(&target_path).unwrap();
    let rejected = create_target();
    assert!(!rejected.status.success());
    assert!(
        stderr_of(&rejected).contains("different authored settings"),
        "{}",
        stderr_of(&rejected)
    );
    assert_eq!(fs::read(&target_path).unwrap(), changed_bytes);
}

/// `target new --local` defaults `--project` to the current directory, so a
/// run started outside an Evidence project is refused. The refusal comes
/// before any key generation: a command that creates nothing leaves no
/// keypair in a directory the operator never authored as a project.
#[test]
fn target_new_local_outside_a_project_refuses_before_writing_key_material() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = fs::canonicalize(dir.path()).unwrap();
    let output = evidencectl()
        .args(["target", "new"])
        .arg("targets/local")
        .arg("--local")
        .current_dir(&root)
        .output()
        .expect("run evidencectl");

    assert!(!output.status.success());
    let stderr = stderr_of(&output);
    assert!(stderr.contains("Evidence project"), "{stderr}");
    assert!(
        !root.join("secrets").exists(),
        "a refused target new wrote key material: {stderr}"
    );
    assert!(
        !root.join("targets").exists(),
        "a refused target new created a target parent: {stderr}"
    );
}

/// A CI system reads the JUnit document alone, so it must carry one test case
/// per case the runtime traced, the failing one marked with what the binary
/// said, while the human summary moves to stderr.
#[test]
fn junit_output_carries_one_testcase_per_traced_case_on_stdout() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml", "fixtures/b.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["--format", "junit", "fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "2")
        .env("STUB_CASES", r#"[{"id":"positive"},{"id":"negative"}]"#)
        .env("FAIL_STEP", "evaluate:fixtures/b.yaml")
        .env("FAIL_CASE", "negative")
        .output()
        .expect("run evidencectl");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.starts_with("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"),
        "{stdout}"
    );
    assert!(
        stdout.contains(
            r#"<testsuites name="evidencectl fixtures run" tests="5" failures="1" errors="0">"#
        ),
        "{stdout}"
    );
    assert!(
        stdout.contains(r#"<testcase classname="fixtures/a.yaml" name="negative"/>"#),
        "{stdout}"
    );
    assert!(
        stdout.contains(r#"<testcase classname="fixtures/b.yaml" name="negative">"#)
            && stdout.contains(r#"<failure message="stub failure for evaluate:fixtures/b.yaml">"#),
        "{stdout}"
    );
    let stderr = stderr_of(&output);
    assert!(stderr.contains("FAIL: fixtures/b.yaml"), "{stderr}");
}

/// A run that evaluated nothing exits non-zero, and a CI system reading only
/// the JUnit document must not see it as green.
#[test]
fn junit_output_fails_a_run_that_evaluated_no_case() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");

    let output = evidencectl()
        .args(["--format", "junit", "fixtures", "run"])
        .arg(&project)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "0")
        .env_remove("FAIL_STEP")
        .output()
        .expect("run evidencectl");

    assert_eq!(output.status.code(), Some(1), "{}", stderr_of(&output));
    let stdout = stdout_of(&output);
    assert!(
        stdout.contains(r#"failures="1" errors="0">"#)
            && stdout.contains(r#"<failure message="no case was evaluated"#),
        "{stdout}"
    );
}

/// JUnit describes test runs; every other command refuses it as a usage
/// error that names the formats it does offer.
#[test]
fn junit_is_refused_outside_fixture_runs() {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    for arguments in [
        vec!["--format", "junit", "check"],
        vec!["--format", "junit", "fixtures", "run", "--json"],
    ] {
        let output = evidencectl()
            .args(&arguments)
            .arg(&project)
            .output()
            .expect("run evidencectl");
        assert_eq!(output.status.code(), Some(2), "{arguments:?}");
        assert!(
            output.stdout.is_empty(),
            "{arguments:?}: {}",
            stdout_of(&output)
        );
        let stderr = stderr_of(&output);
        assert!(
            stderr.contains("evidencectl.format.unsupported") && stderr.contains("--format human"),
            "{arguments:?}: {stderr}"
        );
    }
}

/// A run that fails before any fixture is evaluated still hands a CI
/// collector one failing JUnit document, so the failure is never lost.
#[test]
fn junit_reports_a_failure_before_any_fixture_is_evaluated() {
    let dir = tempfile::tempdir().expect("tempdir");
    let missing = dir.path().join("no-such-project");
    let output = evidencectl()
        .args(["--format", "junit", "fixtures", "run"])
        .arg(&missing)
        .output()
        .expect("run evidencectl");
    assert_ne!(output.status.code(), Some(0));
    let stdout = stdout_of(&output);
    assert!(
        stdout.starts_with("<?xml") && stdout.matches("<testsuites").count() == 1,
        "{stdout}"
    );
    assert!(
        stdout.contains("<testsuite name=\"setup\"") && stdout.contains("<failure message="),
        "{stdout}"
    );
    assert!(
        !stderr_of(&output).is_empty(),
        "the human summary stays on stderr"
    );
}

const FIXTURE_FILE: &str = "fixtures/record-status.yaml";

/// A scaffolded SQLite starter whose fixture file `mutate` rewrites, run
/// through `evidencectl test --format json` against the stub `evidence`.
/// Returns the output, the parsed report, and the argv log the stub wrote.
fn test_with_mutated_fixture(
    mutate: impl FnOnce(String) -> Vec<u8>,
    extra_args: &[&str],
) -> (Output, serde_json::Value, Vec<Vec<String>>) {
    let dir = tempfile::tempdir().expect("tempdir");
    let project = dir.path().join("sqlite-project");
    let created = evidencectl()
        .args(["init"])
        .arg(&project)
        .args(["--transport", "sqlite-extract", "--profile", "local"])
        .output()
        .expect("create SQLite starter");
    assert!(created.status.success(), "{}", stderr_of(&created));
    let project = fs::canonicalize(project).expect("canonical SQLite project");
    let fixture = project.join(FIXTURE_FILE);
    let original = fs::read_to_string(&fixture).expect("read the starter fixture");
    fs::write(&fixture, mutate(original)).expect("write the mutated fixture");

    let stub = write_stub_evidence(dir.path());
    let argv_log = dir.path().join("argv.log");
    let output = evidencectl()
        .args(["--format", "json", "test"])
        .arg(&project)
        .args(extra_args)
        .arg("--evidence-bin")
        .arg(&stub)
        .env("ARGV_LOG", &argv_log)
        .env("CASES", "13")
        .output()
        .expect("run evidencectl test");
    let report = serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
    (output, report, read_argv_log(&argv_log))
}

/// The reader refused the fixture file: its own diagnostic is the report's,
/// and no delegated step ran.
fn assert_reader_refusal(
    output: &Output,
    report: &serde_json::Value,
    invocations: &[Vec<String>],
    code: &str,
    pointer: &str,
    canary: &str,
) {
    assert_eq!(output.status.code(), Some(1), "{report}");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    let diagnostic = diagnostics
        .iter()
        .find(|diagnostic| diagnostic["code"] == code)
        .unwrap_or_else(|| panic!("no {code} diagnostic in {report}"));
    assert_eq!(diagnostic["path"], pointer, "{report}");
    assert!(
        diagnostic["source"]["file"]
            .as_str()
            .is_some_and(|file| file.ends_with(FIXTURE_FILE)),
        "{report}"
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic["code"] != "evidencectl.fixtures.failed"),
        "a file the reader refuses is not a failed case: {report}"
    );
    assert!(
        !stdout_of(output).contains(canary) && !stderr_of(output).contains(canary),
        "a diagnostic names where and what, never the value"
    );
    assert!(
        invocations
            .iter()
            .all(|argv| argv[0] != "bundle-check" && argv[0] != "bundle-evaluate"),
        "no delegated step runs after the reader refused: {invocations:?}"
    );
}

#[test]
fn a_fixture_with_a_syntax_the_reader_refuses_reports_the_readers_diagnostic() {
    let (output, report, invocations) = test_with_mutated_fixture(
        |original| format!("{original}\nconformanceAnchor: &CANARYANCHOR value\n").into_bytes(),
        &[],
    );
    assert_reader_refusal(
        &output,
        &report,
        &invocations,
        "yaml.anchor",
        "/conformanceAnchor",
        "CANARYANCHOR",
    );
    let diagnostic = &report["diagnostics"][0];
    assert!(diagnostic["source"]["line"].as_u64().is_some_and(|l| l > 1));
    assert!(diagnostic["source"]["column"].as_u64().is_some());
    assert!(diagnostic["suggestedAction"].as_str().is_some(), "{report}");
}

#[test]
fn a_fixture_of_the_wrong_kind_reports_the_envelope_refusal() {
    let (output, report, invocations) = test_with_mutated_fixture(
        |original| {
            original
                .replace("kind: EvidenceFixture", "kind: CanaryKind")
                .into_bytes()
        },
        &[],
    );
    assert_reader_refusal(
        &output,
        &report,
        &invocations,
        "config.wrong-kind",
        "/kind",
        "CanaryKind",
    );
}

#[test]
fn a_fixture_over_the_size_cap_reports_too_large_before_any_step() {
    let (output, report, invocations) = test_with_mutated_fixture(
        |original| {
            let mut bytes = original.into_bytes();
            bytes.extend(std::iter::repeat_n(b'#', 3 * 1024 * 1024));
            bytes
        },
        &[],
    );
    assert_reader_refusal(&output, &report, &invocations, "yaml.too-large", "", "####");
}

#[test]
fn deny_warnings_is_accepted_and_a_clean_project_still_passes() {
    let (output, report, _) = test_with_mutated_fixture(String::into_bytes, &["--deny-warnings"]);
    assert_eq!(output.status.code(), Some(0), "{report}");
    assert_eq!(report["passed"], true, "{report}");
}

/// A project that holds no fixture file is told so, and where one goes,
/// whether the `fixtures/` directory is absent or empty.
#[test]
fn a_project_with_no_fixture_file_says_so_and_where_one_goes() {
    for remove_directory in [true, false] {
        let dir = tempfile::tempdir().expect("tempdir");
        let project = dir.path().join("sqlite-project");
        let created = evidencectl()
            .args(["init"])
            .arg(&project)
            .args(["--transport", "sqlite-extract", "--profile", "local"])
            .output()
            .expect("create SQLite starter");
        assert!(created.status.success(), "{}", stderr_of(&created));
        let project = fs::canonicalize(project).expect("canonical SQLite project");
        fs::remove_dir_all(project.join("fixtures")).expect("remove the starter fixtures");
        if !remove_directory {
            fs::create_dir(project.join("fixtures")).expect("recreate an empty fixtures directory");
        }
        let stub = write_stub_evidence(dir.path());
        let output = evidencectl()
            .args(["--format", "json", "test"])
            .arg(&project)
            .arg("--evidence-bin")
            .arg(&stub)
            .env("ARGV_LOG", dir.path().join("argv.log"))
            .output()
            .expect("run evidencectl test");
        assert_eq!(output.status.code(), Some(1), "{}", stdout_of(&output));
        let report: serde_json::Value =
            serde_json::from_str(stdout_of(&output).trim()).expect("parse JSON report");
        let diagnostic = &report["diagnostics"][0];
        assert_eq!(
            diagnostic["code"], "evidencectl.fixtures.no-fixture",
            "{report}"
        );
        assert!(
            diagnostic["message"]
                .as_str()
                .is_some_and(|message| message.contains("No fixture file")),
            "{report}"
        );
        assert!(
            diagnostic["suggestedAction"]
                .as_str()
                .is_some_and(|action| action.contains("fixtures/") && action.contains("kind")),
            "{report}"
        );
        // A fixture written from the action alone must pass the reader, which
        // refuses one without these blocks.
        let action = diagnostic["suggestedAction"].as_str().unwrap();
        for block in ["common", "privacyExpectation"] {
            assert!(action.contains(&format!("`{block}`")), "{block}: {action}");
        }
    }
}

#[test]
fn native_fixture_refusal_diagnostics_survive_the_driver_report() {
    let dir = tempfile::tempdir().unwrap();
    let project = write_project(dir.path(), &["fixtures/a.yaml"]);
    let stub = write_stub_evidence(dir.path());
    let diagnostic = serde_json::json!({
        "severity":"error","code":"config.duplicate-id","artifact":"EvidenceFixture",
        "path":"/cases/1/id","message":"a case ID is repeated","suggestedAction":"Give each case a unique ID.",
        "source":{"file":project.join("bundle/fixtures/a.yaml"),"line":6,"column":9},
        "related":[{"file":project.join("bundle/fixtures/a.yaml"),"path":"/cases/0/id","line":5,"column":9,"message":"the first case ID is here"}]
    });
    let refusal = serde_json::json!({"ok":false,"diagnostics":[diagnostic.clone()]});
    let argv_log = dir.path().join("argv.log");
    let command = || {
        let mut command = evidencectl();
        command
            .args(["fixtures", "run"])
            .arg(&project)
            .arg("--evidence-bin")
            .arg(&stub)
            .env("ARGV_LOG", &argv_log)
            .env("FAIL_STEP", "check")
            .env("STUB_REFUSAL", refusal.to_string());
        command
    };
    let output = command().arg("--json").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["diagnostics"], serde_json::json!([diagnostic]));

    let output = command().output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    let human = stdout_of(&output);
    for detail in [
        "FAIL: check",
        "config.duplicate-id",
        "fixtures/a.yaml:6:9",
        "a case ID is repeated",
        "Give each case a unique ID.",
        "the first case ID is here",
        "0 passed, 1 failed (0 cases evaluated)",
    ] {
        assert!(human.contains(detail), "missing {detail}: {human}");
    }
    assert!(!human.contains("(no output captured)"), "{human}");
    let invocations = read_argv_log(&argv_log);
    assert_eq!(invocations.len(), 2);
    assert!(invocations.iter().all(|args| args[0] == "check"));
}
