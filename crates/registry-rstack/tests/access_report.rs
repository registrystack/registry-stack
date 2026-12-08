// SPDX-License-Identifier: Apache-2.0

use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

const API_VERSION: &str = "id.registrystack.org/formats/rstack/access-report/v1alpha1";
const KIND: &str = "RStackAccessReport";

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
fn saved_access_report_has_the_envelope_that_against_requires() {
    let fixture = fixture();
    let root = fixture.path();
    let json = stdout(report(root, &["--format", "json"]));
    let saved: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(saved["apiVersion"], API_VERSION);
    assert_eq!(saved["kind"], KIND);
    fs::write(root.join("previous.json"), json).unwrap();

    let comparison: Value = serde_json::from_str(&stdout(report(
        root,
        &["--against", "previous.json", "--format", "json"],
    )))
    .unwrap();
    assert_eq!(comparison["apiVersion"], API_VERSION);
    assert_eq!(comparison["kind"], KIND);
    assert_eq!(comparison["declarationDigest"], saved["declarationDigest"]);
    assert_eq!(comparison["changes"], serde_json::json!([]));
    fs::write(root.join("previous.json"), comparison.to_string()).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "previous.json"])),
        "No widening or narrowing in the reported access facts.\n"
    );
}

#[test]
fn against_refuses_missing_and_wrong_access_report_envelopes() {
    let fixture = fixture();
    let root = fixture.path();
    let saved: Value = serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    for (field, replacement, code, path) in [
        ("apiVersion", None, "config.missing-envelope", ""),
        ("kind", None, "config.missing-envelope", ""),
        (
            "kind",
            Some("SyntheticOtherKind"),
            "config.wrong-kind",
            "/kind",
        ),
        (
            "apiVersion",
            Some("id.registrystack.org/formats/rstack/access-report/v123"),
            "config.unsupported-api-version",
            "/apiVersion",
        ),
    ] {
        let mut malformed = saved.clone();
        match replacement {
            Some(value) => malformed[field] = Value::from(value),
            None => {
                malformed.as_object_mut().unwrap().remove(field);
            }
        }
        fs::write(root.join("previous.json"), malformed.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        assert_eq!(result.status.code(), Some(1), "{field}: {result:?}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let refusal: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(refusal["diagnostics"][0]["code"], code, "{refusal}");
        assert_eq!(refusal["diagnostics"][0]["path"], path, "{refusal}");
    }
}

#[test]
fn saved_access_report_has_the_shared_document_size_limit() {
    let fixture = fixture();
    let root = fixture.path();
    let saved = stdout(report(root, &["--format", "json"]));
    let mut bytes = saved.into_bytes();
    bytes.resize(registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES, b' ');
    fs::write(root.join("previous.json"), &bytes).unwrap();
    stdout(report(root, &["--against", "previous.json"]));

    bytes.push(b' ');
    fs::write(root.join("previous.json"), &bytes).unwrap();
    let result = report(root, &["--against", "previous.json", "--format", "json"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let refusal: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(refusal["diagnostics"][0]["code"], "yaml.too-large");
}

#[test]
fn an_expanded_access_report_over_the_read_limit_cannot_be_saved_as_json() {
    use std::fmt::Write as _;

    let fixture = fixture();
    let root = fixture.path();
    let mut service = SERVICE.to_owned();
    for index in 0..4000 {
        let id = format!("size-function-{index:04}");
        writeln!(service, "  {id}: {{}}").unwrap();
        let directory = root.join("functions").join(id);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("index.ts"), "export {};").unwrap();
    }
    fs::write(root.join("service.yaml"), service).unwrap();
    let human = stdout(report(root, &[]));
    assert!(human.contains("Function size-function-3999"));

    let refusal = report(root, &["--format", "json"]);
    assert_eq!(
        refusal.status.code(),
        Some(3),
        "{}",
        String::from_utf8_lossy(&refusal.stderr)
    );
    assert!(refusal.stderr.is_empty());
    let failure: Value = serde_json::from_slice(&refusal.stdout).unwrap();
    assert_eq!(failure["status"], "refused");
    let message = failure["error"]["message"].as_str().unwrap();
    assert!(
        message.contains("1 MiB") && message.contains("--function"),
        "{message}"
    );

    let filtered = stdout(report(
        root,
        &["--format", "json", "--function", "size-function-0000"],
    ));
    fs::write(root.join("previous.json"), filtered).unwrap();
    stdout(report(
        root,
        &[
            "--against",
            "previous.json",
            "--function",
            "size-function-0000",
        ],
    ));
}

fn access_report_schema() -> jsonschema::JSONSchema {
    let definition: Value = serde_json::from_str(include_str!(
        "../../../products/platform/generated/dev/access-report.v1alpha1.schema.json"
    ))
    .unwrap();
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&definition)
        .unwrap()
}

#[test]
fn against_refuses_duplicate_connection_names_and_identity_roles() {
    let fixture = fixture();
    let root = fixture.path();
    let saved: Value = serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    let schema = access_report_schema();
    let connections = "/functions/1/connections";
    let cases = [
        (connections, "name", None),
        (
            connections,
            "name",
            Some(("kind", serde_json::json!("tcp"))),
        ),
        ("/identities", "role", None),
        (
            "/identities",
            "role",
            Some(("products", serde_json::json!(["permits"]))),
        ),
    ];
    let mut results = Vec::new();
    for (pointer, key, change) in cases {
        let mut malformed = saved.clone();
        let rows = malformed
            .pointer_mut(pointer)
            .unwrap()
            .as_array_mut()
            .unwrap();
        let mut duplicate = rows[0].clone();
        let identical = change.is_none();
        if let Some((member, value)) = change {
            assert_ne!(duplicate[member], value);
            duplicate[member] = value;
        }
        let expected_path = format!("{pointer}/{}/{key}", rows.len());
        rows.push(duplicate);
        fs::write(root.join("previous.json"), malformed.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        results.push((
            pointer,
            key,
            expected_path,
            identical,
            schema.is_valid(&malformed),
            result,
        ));
    }
    let statuses: Vec<_> = results
        .iter()
        .map(|(_, _, _, _, _, result)| result.status.code())
        .collect();
    assert_eq!(statuses, [Some(1); 4]);

    for (pointer, key, expected_path, identical, schema_accepts, result) in results {
        // JSON Schema compares whole rows. Only the reader can compare keys
        // when other members differ.
        assert_eq!(schema_accepts, !identical, "{expected_path}");
        assert!(result.stderr.is_empty(), "{result:?}");
        let refusal: Value = serde_json::from_slice(&result.stdout).unwrap();
        let diagnostic = &refusal["diagnostics"][0];
        assert_eq!(diagnostic["code"], "config.duplicate-id", "{refusal}");
        assert_eq!(diagnostic["path"], expected_path);
        assert_eq!(
            diagnostic["related"][0]["path"],
            format!("{pointer}/0/{key}")
        );
    }
}

#[test]
fn saved_access_report_sorts_connections_within_each_function() {
    let fixture = fixture();
    let root = fixture.path();
    let service = SERVICE
        .replace(
            "connections:\n",
            "connections:\n  status-source: {kind: tcp}\n",
        )
        .replace(
            "  daily:\n",
            "  daily:\n    connections: [status-source, address-book]\n",
        );
    fs::write(root.join("service.yaml"), service).unwrap();
    let baseline = stdout(report(root, &["--format", "json"]));
    let saved: Value = serde_json::from_str(&baseline).unwrap();
    assert_eq!(
        saved["functions"][0]["connections"],
        serde_json::json!([
            {"name": "address-book", "kind": "postgres"},
            {"name": "status-source", "kind": "tcp"}
        ]),
    );
    assert_eq!(
        saved["functions"][1]["connections"][0]["name"],
        "address-book"
    );
    fs::write(root.join("previous.json"), baseline).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "previous.json"])),
        "No widening or narrowing in the reported access facts.\n"
    );
}

#[test]
fn saved_access_report_cli_and_schema_agree_on_the_closed_json_shape() {
    let fixture = fixture();
    let root = fixture.path();
    let schema = access_report_schema();
    let saved: Value = serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    assert!(schema.is_valid(&saved));
    for (pointer, replacement) in [
        ("/apiVersion", Value::from("unsupported")),
        ("/kind", Value::from("AnotherKind")),
        ("/declarationDigest", Value::from("invalid-digest")),
        (
            "/declarationDigest",
            Value::from(
                saved["declarationDigest"]
                    .as_str()
                    .unwrap()
                    .trim_start_matches("sha256:"),
            ),
        ),
        ("/functions/0/callers/machine", Value::Null),
        ("/functions/0/limits/total", Value::from(0)),
        ("/functions/0/limits/total", Value::from(257)),
        ("/functions/0/outbound/enforced", Value::Bool(true)),
        (
            "/functions/0/outbound/hosts",
            serde_json::json!(["not a host"]),
        ),
        (
            "/functions/1/secrets",
            serde_json::json!(["sms-api-key", "sms-api-key"]),
        ),
        (
            "/functions/1/callers/page",
            serde_json::json!({"roles": ["clerk"], "unknown": true}),
        ),
    ] {
        let mut malformed = saved.clone();
        *malformed.pointer_mut(pointer).unwrap() = replacement;
        assert!(!schema.is_valid(&malformed), "{pointer}");
        fs::write(root.join("previous.json"), malformed.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        assert_eq!(result.status.code(), Some(1), "{pointer}: {result:?}");
    }

    fs::write(
        root.join("previous.json"),
        serde_norway::to_string(&saved).unwrap(),
    )
    .unwrap();
    let result = report(root, &["--against", "previous.json", "--format", "json"]);
    assert_eq!(result.status.code(), Some(1), "{result:?}");
    let refusal: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(
        refusal["diagnostics"][0]["code"],
        "rstack.service.access-report-baseline"
    );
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
fn access_report_shows_public_authority_and_compares_signed_and_public_baselines() {
    let fixture = fixture();
    let root = fixture.path();
    let previous = stdout(report(root, &["--format", "json"]));
    let previous_report: Value = serde_json::from_str(&previous).unwrap();
    assert!(previous_report["functions"][2]["callers"]
        .get("public")
        .is_none());
    fs::write(root.join("signed.json"), previous).unwrap();

    let public = SERVICE
        .replace(
            "  scheduler:\n",
            "  directory-reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\n  scheduler:\n",
        )
        .replace(
            "  visit: {}\n",
            "  visit:\n    callers: {public: {}}\n    asService: {role: directory-reader, products: [permits]}\n",
        );
    fs::write(root.join("service.yaml"), public).unwrap();
    let human = stdout(report(root, &["--function", "visit"]));
    assert!(
        human.contains("Public callers: anyone without sign-in"),
        "{human}"
    );
    assert!(
        human.contains("An unsigned visitor can start a call made as the service: yes"),
        "{human}"
    );
    let json = stdout(report(root, &["--format", "json"]));
    let public_report: Value = serde_json::from_str(&json).unwrap();
    let entry = &public_report["functions"][2];
    assert_eq!(entry["callers"]["public"], true);
    assert!(entry["callers"]["page"].is_null());
    assert_eq!(entry["asCaller"], serde_json::json!([]));
    assert_eq!(entry["asService"]["role"], "directory-reader");
    fs::write(root.join("public.json"), json).unwrap();

    let widened = stdout(report(root, &["--against", "signed.json"]));
    assert!(
        widened
            .lines()
            .any(|line| line == "widened: visit admits public callers"),
        "{widened}"
    );

    fs::write(root.join("service.yaml"), SERVICE).unwrap();
    let narrowed = stdout(report(root, &["--against", "public.json"]));
    assert!(
        narrowed
            .lines()
            .any(|line| line == "narrowed: visit no longer admits public callers"),
        "{narrowed}"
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
