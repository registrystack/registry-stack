#![cfg(unix)]
#![allow(
    clippy::disallowed_methods,
    reason = "tests read back the YAML the code under test wrote, or a published contract or fixture, to assert on it; they read no operator configuration"
)]

use std::{
    fs,
    path::Path,
    process::{Command, Output},
};

use serde_json::Value;

fn evidencectl(project: &Path, arguments: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_evidencectl"))
        .args(arguments)
        .arg(project)
        .output()
        .expect("run evidencectl")
}

fn write_project(project: &Path, _definition: &str) {
    let source =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone");
    for file in ["evidence.yaml", "local-target.yaml", "dev-authority.yaml"] {
        fs::copy(source.join(file), project.join(file)).expect("normalized project fixture");
    }
    let path = project.join("dev-authority.yaml");
    let mut authority: Value = serde_norway::from_slice(&fs::read(&path).unwrap()).unwrap();
    authority["accessProfiles"] = serde_json::json!({});
    fs::write(path, serde_norway::to_string(&authority).unwrap()).unwrap();
}

/// Declare complete normalized authority in the fixture, then inspect it through the real CLI.
fn declare_profile(project: &Path, id: &str, definitions: &[&str]) -> Output {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/standalone/dev-authority.yaml");
    let template: Value = serde_norway::from_slice(&fs::read(source).unwrap()).unwrap();
    let path = project.join("dev-authority.yaml");
    let mut authority: Value = serde_norway::from_slice(&fs::read(&path).unwrap()).unwrap();
    let mut profile = template["accessProfiles"]["standalone-service"].clone();
    profile["requesterTags"] = serde_json::json!([id]);
    profile["grants"] = Value::Array(
        definitions
            .iter()
            .map(|definition| {
                template["accessProfiles"]["standalone-service"]["grants"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|grant| grant["definition"] == *definition)
                    .cloned()
                    .unwrap_or_else(|| {
                        let mut grant =
                            template["accessProfiles"]["standalone-service"]["grants"][0].clone();
                        grant["definition"] = serde_json::json!(definition);
                        grant
                    })
            })
            .collect(),
    );
    authority["accessProfiles"][id] = profile;
    fs::write(path, serde_norway::to_string(&authority).unwrap()).unwrap();
    evidencectl(project, &["access", "profile", "list"])
}

fn success(output: &Output) -> String {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).expect("stdout utf8")
}

#[test]
fn unsafe_identifiers_and_unknown_definitions_change_nothing() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let project = fixture.path();
    write_project(project, "adult-status");

    let unsafe_id = declare_profile(project, "../escape", &["adult-status"]);
    assert!(!unsafe_id.status.success());
    assert!(!project.join("access").exists());

    write_project(project, "adult-status");
    let unknown = declare_profile(project, "missing-definition", &["not-authored"]);
    assert!(!unknown.status.success());
    assert!(String::from_utf8_lossy(&unknown.stderr).contains("AssertionDefinition"));
    assert!(!project.join("access").exists());
}

#[test]
fn access_profile_list_reports_the_shared_json_envelope() {
    let fixture = tempfile::tempdir().expect("tempdir");
    let project = fs::canonicalize(fixture.path()).expect("canonical project");
    let project = project.as_path();
    write_project(project, "adult-status");

    success(&declare_profile(project, "age-checks", &["adult-status"]));
    let profiles = json_output(&evidencectl(
        project,
        &["--format", "json", "access", "profile", "list"],
    ));
    assert_eq!(profiles["command"], "access profile list");
    assert_eq!(profiles["ok"], Value::Bool(true));
    assert_eq!(profiles["status"], "complete");
    assert_eq!(profiles["entries"][0]["id"], "age-checks");
    assert_eq!(
        profiles["entries"][0]["definitions"],
        serde_json::json!(["adult-status"])
    );
    assert!(profiles["entries"][0]["digest"]
        .as_str()
        .unwrap()
        .starts_with("sha256:"));
}

fn run_access(current_dir: Option<&Path>, arguments: &[&str], project: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    if let Some(directory) = current_dir {
        command.current_dir(directory);
    }
    command.args(arguments);
    if let Some(project) = project {
        command.arg(project);
    }
    command.output().expect("run evidencectl")
}

#[test]
fn access_profile_list_accepts_optional_and_explicit_project_and_refuses_project_flag() {
    let help_output = run_access(None, &["access", "profile", "list", "--help"], None);
    assert!(
        help_output.status.success(),
        "access profile list --help failed (exit {:?})",
        help_output.status.code()
    );
    let help = String::from_utf8(help_output.stdout)
        .unwrap_or_else(|_| panic!("help stdout must be UTF-8"))
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    for expected in ["Arguments:", "[PROJECT]", "[default: .]"] {
        assert!(help.contains(expected), "missing help token {expected}");
    }
    assert!(
        help.to_ascii_lowercase().contains("directory"),
        "help must describe the project directory"
    );
    assert!(
        !help.contains("--project"),
        "retired --project leaked into help"
    );

    let fixture = tempfile::tempdir().expect("tempdir");
    let project = fs::canonicalize(fixture.path()).expect("canonical project");
    let project = project.as_path();
    write_project(project, "adult-status");
    let declared = declare_profile(project, "age-checks", &["adult-status"]);
    assert!(
        declared.status.success(),
        "fixture profile declaration failed (exit {:?})",
        declared.status.code()
    );

    let other = tempfile::tempdir().expect("other tempdir");
    let mut reports = Vec::new();
    for (case, workdir, explicit) in [
        ("current-dir", project, None),
        ("explicit-project", other.path(), Some(project)),
    ] {
        let output = run_access(
            Some(workdir),
            &["--format", "json", "access", "profile", "list"],
            explicit,
        );
        assert!(
            output.status.success(),
            "{case}: access profile list failed (exit {:?})",
            output.status.code()
        );
        assert!(output.stderr.is_empty(), "{case}: JSON mode wrote stderr");
        let report: Value = serde_json::from_slice(&output.stdout)
            .unwrap_or_else(|_| panic!("{case}: expected valid JSON report"));
        assert_eq!(report["command"], "access profile list", "{case}");
        assert_eq!(report["ok"], Value::Bool(true), "{case}");
        assert_eq!(report["status"], "complete", "{case}");
        assert_eq!(report["entries"][0]["id"], "age-checks", "{case}");
        reports.push(report);
    }
    assert_eq!(reports[0]["entries"], reports[1]["entries"]);

    let project_text = project.to_string_lossy();
    for (case, json_mode, args) in [
        (
            "human",
            false,
            &["access", "profile", "list", "--project"][..],
        ),
        (
            "json",
            true,
            &["--format", "json", "access", "profile", "list", "--project"][..],
        ),
    ] {
        let output = run_access(None, args, Some(project));
        assert_eq!(
            output.status.code(),
            Some(2),
            "{case}: expected usage exit 2"
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            !stdout.contains(project_text.as_ref()),
            "{case}: stdout leaked project path"
        );
        assert!(
            !stderr.contains(project_text.as_ref()),
            "{case}: stderr leaked project path"
        );
        if json_mode {
            assert!(
                output.stderr.is_empty(),
                "{case}: JSON usage refusal wrote stderr"
            );
            let report: Value = serde_json::from_slice(&output.stdout)
                .unwrap_or_else(|_| panic!("{case}: expected valid JSON usage report"));
            assert_eq!(report["ok"], Value::Bool(false), "{case}");
            assert_eq!(report["status"], "usage-error", "{case}");
            assert_eq!(
                report["diagnostics"][0]["code"], "evidencectl.usage",
                "{case}"
            );
        } else {
            assert!(
                output.stdout.is_empty(),
                "{case}: human usage refusal wrote stdout"
            );
            assert!(
                stderr.starts_with("error[evidencectl.usage]"),
                "{case}: expected standard usage refusal on stderr"
            );
        }
    }
}

fn json_output(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "command failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(
        output.stderr.is_empty(),
        "JSON mode wrote human diagnostics: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|error| panic!("invalid JSON report: {error}"))
}
