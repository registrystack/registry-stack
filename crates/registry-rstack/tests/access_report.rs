// SPDX-License-Identifier: Apache-2.0

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
  coordinator:
    projects:
      notices: {path: workflow}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
  reader:
    actorKind: service
    accessProfiles: {breg: [read], coordinator: [run]}
  scheduler:
    actorKind: service
    accessProfiles: {breg: [read]}
connections:
  address-book: {kind: postgres}
functions:
  daily:
    callers: {machine: {}}
    asService: {role: reader, products: [coordinator]}
  renewal:
    callers:
      page: {roles: [clerk]}
      machine: {roles: [scheduler]}
      coordinator: {}
    asCaller: [permits]
    asService: {role: reader, products: [permits]}
    secrets: [sms-api-key]
    connections: [address-book]
    outbound: [status.example.test]
    limits: {timeoutSeconds: 30, bodyBytes: 512, concurrency: {perCaller: 2, total: 4}}
  visit: {}
";

fn fixture() -> tempfile::TempDir {
    let fixture = tempfile::tempdir().unwrap();
    for file in [
        "manifest.yaml",
        "register/registry.yaml",
        "workflow/workflow.yaml",
        "functions/daily/index.ts",
        "functions/renewal/index.ts",
        "functions/visit/index.ts",
    ] {
        let path = fixture.path().join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "synthetic-implementation-not-in-report").unwrap();
    }
    fs::write(fixture.path().join("service.yaml"), SERVICE).unwrap();
    fixture
}

fn run(root: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_rstack"))
        .current_dir(root)
        .args(["service"])
        .args(args)
        .output()
        .unwrap()
}

fn stdout(output: Output) -> String {
    assert!(output.status.success(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
    String::from_utf8(output.stdout).unwrap()
}

fn report(root: &Path, args: &[&str]) -> Output {
    run(
        root,
        &["access-report", "service.yaml"]
            .into_iter()
            .chain(args.iter().copied())
            .collect::<Vec<_>>(),
    )
}

fn changed_service() -> String {
    SERVICE
        .replace("products: [permits]", "products: [coordinator, permits]")
        .replace("    secrets: [sms-api-key]\n", "")
}

#[test]
fn access_report_has_stable_text_and_json_and_filters_by_function() {
    let fixture = fixture();
    let root = fixture.path();
    let human = stdout(report(root, &[]));
    assert_eq!(human, include_str!("access-report.golden.txt"));
    let json: Value = serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    let expected: Value = serde_json::from_str(include_str!("access-report.golden.json")).unwrap();
    assert_eq!(json, expected);

    let filtered: Value = serde_json::from_str(&stdout(report(
        root,
        &["--format", "json", "--function", "renewal"],
    )))
    .unwrap();
    assert_eq!(
        filtered["functions"],
        serde_json::json!([expected["functions"][1]])
    );
    assert_eq!(filtered["identities"], expected["identities"]);
    assert!(!human.contains("synthetic-implementation-not-in-report"));
    assert!(!json
        .to_string()
        .contains("synthetic-implementation-not-in-report"));
    assert_eq!(
        report(root, &["--function", "missing"]).status.code(),
        Some(1)
    );
}

#[test]
fn access_report_compares_json_and_historical_declarations() {
    let fixture = fixture();
    let root = fixture.path();
    let baseline = stdout(report(root, &["--format", "json"]));
    fs::write(root.join("previous.json"), baseline).unwrap();
    let git = |args: &[&str]| {
        let outcome = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(outcome.status.success(), "{outcome:?}");
    };
    git(&["init", "--quiet"]);
    git(&["add", "service.yaml"]);
    git(&[
        "-c",
        "user.name=Access Report Fixture",
        "-c",
        "user.email=fixture@example.test",
        "-c",
        "commit.gpgSign=false",
        "commit",
        "--quiet",
        "-s",
        "-m",
        "test: record the synthetic service declaration",
    ]);

    let changed = changed_service().replace("  visit: {}\n", "");
    fs::write(root.join("service.yaml"), &changed).unwrap();
    fs::remove_file(root.join("functions/visit/index.ts")).unwrap();
    let from_json = stdout(report(root, &["--against", "previous.json"]));
    let from_git = stdout(report(root, &["--since", "HEAD"]));
    assert_eq!(from_json, from_git);
    for expected in [
        "widened: renewal adds service product coordinator",
        "narrowed: renewal removes secret sms-api-key",
        "narrowed: function visit removed",
    ] {
        assert!(from_git.lines().any(|line| line == expected), "{from_git}");
    }
    assert_eq!(
        fs::read_to_string(root.join("service.yaml")).unwrap(),
        changed
    );
}

#[test]
fn access_report_diffs_distinguish_page_wildcards_and_the_default_machine_client() {
    let fixture = fixture();
    let root = fixture.path();
    let previous = stdout(report(root, &["--format", "json"]));
    fs::write(root.join("previous.json"), previous).unwrap();
    let changed = SERVICE
        .replace(
            "  visit: {}\n",
            "  visit: {callers: {page: {roles: [clerk]}}}\n",
        )
        .replace(
            "callers: {machine: {}}",
            "callers: {machine: {roles: [scheduler]}}",
        )
        .replace("timeoutSeconds: 30", "timeoutSeconds: 45")
        .replace("status.example.test", "documentation.example.test");
    fs::write(root.join("service.yaml"), changed).unwrap();
    let comparison: Value = serde_json::from_str(&stdout(report(
        root,
        &["--against", "previous.json", "--format", "json"],
    )))
    .unwrap();
    assert_eq!(
        comparison["changes"],
        serde_json::json!([
            {"direction": "narrowed", "detail": "daily no longer admits the default service caller client"},
            {"direction": "widened", "detail": "daily adds machine role scheduler"},
            {"direction": "widened", "detail": "renewal changes timeoutSeconds from 30 to 45"},
            {"direction": "narrowed", "detail": "visit no longer admits any signed-in person"}
        ])
    );
    assert_eq!(
        comparison["functions"][1]["outbound"]["hosts"],
        serde_json::json!(["documentation.example.test"])
    );
}

#[test]
fn a_kept_report_is_optional_until_written_and_fails_closed_when_stale() {
    let fixture = fixture();
    let root = fixture.path();
    let kept = root.join("access-report.txt");
    let check = ["check", "service.yaml", "--format", "json"];
    stdout(run(root, &check));
    stdout(report(root, &["--check"]));
    assert!(!kept.exists());

    stdout(report(root, &["--write", "--function", "renewal"]));
    assert_eq!(
        fs::read_to_string(&kept).unwrap(),
        include_str!("access-report.golden.txt")
    );
    stdout(run(root, &check));
    fs::write(root.join("service.yaml"), changed_service()).unwrap();
    for result in [
        run(root, &check),
        report(root, &["--check", "--format", "json"]),
    ] {
        assert_eq!(result.status.code(), Some(1), "{result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let refusal: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert!(
            refusal
                .to_string()
                .contains("rstack.service.access-report-stale"),
            "{refusal}"
        );
        assert!(
            refusal.to_string().contains("coordinator, permits"),
            "{refusal}"
        );
    }
    assert_eq!(
        fs::read_to_string(&kept).unwrap(),
        include_str!("access-report.golden.txt")
    );
    stdout(report(root, &["--write"]));
    stdout(run(root, &check));

    fs::write(&kept, "synthetic-untrusted-text-should-stay-private").unwrap();
    let result = run(root, &check);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let refusal = String::from_utf8(result.stdout).unwrap();
    assert!(
        refusal.contains("rstack.service.access-report-stale"),
        "{refusal}"
    );
    assert!(
        !refusal.contains("synthetic-untrusted-text-should-stay-private"),
        "{refusal}"
    );
}
