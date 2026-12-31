// SPDX-License-Identifier: Apache-2.0

use registry_rstack_service::access_report::AccessReport;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;
#[path = "fixtures/owner_tools.rs"]
mod owner_tools;

const API_VERSION: &str = "id.registrystack.org/formats/rstack/access-report/v1alpha1";
const KIND: &str = "RStackAccessReport";

const SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
  evidence:
    projects:
      checks: {path: checks}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
  reader:
    actorKind: service
    accessProfiles: {breg: [read], evidence: [run]}
  scheduler:
    actorKind: service
    accessProfiles: {breg: [read]}
connections:
  address-book: {kind: postgres}
functions:
  daily:
    callers: {machine: {}}
    asService: {role: reader, products: [evidence]}
  renewal:
    callers:
      page: {roles: [clerk]}
      machine: {roles: [scheduler]}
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
        "checks/evidence.yaml",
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

fn service(root: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command.current_dir(root).arg("service").args(args);
    command
}

fn run(root: &Path, args: &[&str]) -> Output {
    service(root, args).output().unwrap()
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
        .replace("products: [permits]", "products: [evidence, permits]")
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
    for index in 0..4500 {
        let id = format!("size-function-{index:04}");
        writeln!(service, "  {id}: {{}}").unwrap();
        let directory = root.join("functions").join(id);
        fs::create_dir_all(&directory).unwrap();
        fs::write(directory.join("index.ts"), "export {};").unwrap();
    }
    fs::write(root.join("service.yaml"), service).unwrap();
    let human = stdout(report(root, &[]));
    assert!(human.contains("Function size-function-4499"));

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

fn daily_stream(stream: &str) -> String {
    SERVICE.replace(
        "  daily:\n",
        &format!("  daily:\n    limits:\n      stream: {stream}\n"),
    )
}

fn daily_report(root: &Path, service: &str) -> AccessReport {
    fs::write(root.join("service.yaml"), service).unwrap();
    let json = stdout(report(root, &["--function", "daily", "--format", "json"]));
    let path = root.join("previous.json");
    fs::write(&path, json).unwrap();
    AccessReport::read_baseline(&path).unwrap()
}

#[test]
fn access_report_shows_stream_and_marks_wider_values() {
    let fixture = fixture();
    let root = fixture.path();
    let check = |field: &str, before: &AccessReport, after: &AccessReport| {
        for (prior, current, direction) in [(before, after, "widened"), (after, before, "narrowed")]
        {
            let changes = serde_json::to_value(current.changes_from(prior)).unwrap();
            assert_eq!(changes.as_array().unwrap().len(), 1, "{field}");
            assert_eq!(changes[0]["direction"], direction, "{field}");
        }
    };

    let plain = daily_report(root, SERVICE);
    let service = daily_stream("{idleSeconds: 30, maximumSeconds: 300}");
    let stream = daily_report(root, &service);
    let human = stdout(report(root, &["--function", "daily"]));
    for expected in [
        "  Stream: idle 30 s, at most 300 s",
        "  Product calls for the whole stream: no",
    ] {
        assert!(human.lines().any(|line| line == expected), "{expected}");
    }

    check("stream", &plain, &stream);
    for (field, from, to) in [("idleSeconds", 30, 31), ("maximumSeconds", 300, 301)] {
        let raised = service.replace(&format!("{field}: {from}"), &format!("{field}: {to}"));
        check(field, &stream, &daily_report(root, &raised));
    }
}

#[test]
fn access_report_marks_product_calls_as_wider() {
    let fixture = fixture();
    let root = fixture.path();
    let daily = |limits| daily_report(root, &daily_stream(limits));
    let stream = daily("{idleSeconds: 30, maximumSeconds: 300}");
    let json = serde_json::to_value(&stream).unwrap();
    assert_eq!(
        json["functions"][0]["limits"]["stream"]["productCalls"],
        false
    );
    let long_pass = daily("{idleSeconds: 30, maximumSeconds: 300, productCalls: true}");
    assert!(stdout(report(root, &["--function", "daily"]))
        .lines()
        .any(|line| line == "  Product calls for the whole stream: yes"));
    assert_eq!(
        serde_json::to_value(long_pass.changes_from(&stream)).unwrap(),
        serde_json::json!([
            {"direction": "widened", "detail": "daily admits product calls for the whole stream"}
        ])
    );
    assert_eq!(
        serde_json::to_value(stream.changes_from(&long_pass)).unwrap(),
        serde_json::json!([
            {"direction": "narrowed", "detail": "daily no longer admits product calls for the whole stream"}
        ])
    );

    let mixed = daily("{idleSeconds: 20, maximumSeconds: 400, productCalls: true}");
    assert_eq!(
        serde_json::to_value(mixed.changes_from(&stream)).unwrap(),
        serde_json::json!([
            {"direction": "narrowed", "detail": "daily changes stream.idleSeconds from 30 to 20"},
            {"direction": "widened", "detail": "daily changes stream.maximumSeconds from 300 to 400"},
            {"direction": "widened", "detail": "daily admits product calls for the whole stream"}
        ])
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
        "widened: renewal adds service product evidence",
        "widened: renewal adds service access profile run for evidence",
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
    fs::write(root.join("service.yaml"), &public).unwrap();
    let human = stdout(report(root, &["--function", "visit"]));
    assert!(
        human.contains("Public callers: anyone without sign-in"),
        "{human}"
    );
    assert!(
        human.contains("Public browse lists: not approved"),
        "{human}"
    );
    assert!(
        human.contains("An unsigned visitor can start a call made as the service: yes"),
        "{human}"
    );
    assert!(
        human.contains("Concurrent public calls (all visitors share one caller): 8"),
        "{human}"
    );
    assert!(!human.contains("Concurrent calls per caller:"), "{human}");
    let json = stdout(report(root, &["--format", "json"]));
    let public_report: Value = serde_json::from_str(&json).unwrap();
    let entry = &public_report["functions"][2];
    assert_eq!(entry["callers"]["public"], true);
    assert!(entry["callers"].get("publicBrowse").is_none());
    assert!(entry["callers"]["page"].is_null());
    assert_eq!(entry["asCaller"], serde_json::json!([]));
    assert_eq!(entry["asService"]["role"], "directory-reader");
    assert_eq!(
        entry["asService"]["accessProfiles"],
        serde_json::json!({"permits": ["read"]})
    );
    assert_eq!(entry["personCanStartServiceCall"], true);
    fs::write(root.join("public.json"), json).unwrap();

    // Approving public browse lists updates the human report, JSON field, and diff.
    let browse_public = public.replace(
        "callers: {public: {}}",
        "callers: {public: {browse: owner-approved}}",
    );
    fs::write(root.join("service.yaml"), &browse_public).unwrap();
    let browse_human = stdout(report(root, &["--function", "visit"]));
    assert!(
        browse_human.contains("Public browse lists: approved by the owner"),
        "{browse_human}"
    );
    let browse_json = stdout(report(root, &["--format", "json"]));
    let browse_report: Value = serde_json::from_str(&browse_json).unwrap();
    assert!(access_report_schema().is_valid(&browse_report));
    assert_eq!(
        browse_report["functions"][2]["callers"]["publicBrowse"],
        true
    );
    fs::write(root.join("browse-public.json"), &browse_json).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "public.json"])),
        "widened: visit admits public browse lists\n"
    );
    fs::write(root.join("service.yaml"), &public).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "browse-public.json"])),
        "narrowed: visit no longer admits public browse lists\n"
    );

    let widened = stdout(report(root, &["--against", "signed.json"]));
    for expected in [
        "widened: visit admits public callers",
        "widened: visit adds service access profile read for permits",
        "widened: visit admits person-started service calls",
    ] {
        assert!(
            widened.lines().any(|line| line == expected),
            "{expected} missing from:\n{widened}"
        );
    }

    fs::write(root.join("service.yaml"), SERVICE).unwrap();
    let narrowed = stdout(report(root, &["--against", "public.json"]));
    for expected in [
        "narrowed: visit no longer admits public callers",
        "narrowed: visit removes service access profile read for permits",
        "narrowed: visit no longer admits person-started service calls",
    ] {
        assert!(
            narrowed.lines().any(|line| line == expected),
            "{expected} missing from:\n{narrowed}"
        );
    }
}

#[test]
fn access_report_shows_a_webhook_caller_and_marks_it_wider() {
    let fixture = fixture();
    let root = fixture.path();
    let without = stdout(report(root, &["--format", "json"]));
    fs::write(root.join("without.json"), &without).unwrap();

    fs::write(
        root.join("service.yaml"),
        SERVICE.replace(
            "callers: {machine: {}}",
            "callers:\n      machine: {}\n      webhook: {scheme: standard-webhooks, secret: payment-webhook, delivery: inline}",
        ),
    )
    .unwrap();
    let human = stdout(report(root, &["--function", "daily"]));
    assert!(
        human.contains("\n  Webhook callers: a sender Session verifies\n"),
        "{human}"
    );
    let json = stdout(report(root, &["--format", "json"]));
    assert!(!json.contains("payment-webhook"), "{json}");
    let with: Value = serde_json::from_str(&json).unwrap();
    assert!(access_report_schema().is_valid(&with), "{with}");
    assert_eq!(with["functions"][0]["callers"]["webhook"], true);
    fs::write(root.join("with.json"), &json).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "without.json"])),
        "widened: daily admits webhook callers\n"
    );

    fs::write(root.join("service.yaml"), SERVICE).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "with.json"])),
        "narrowed: daily no longer admits webhook callers\n"
    );
}

#[test]
fn access_report_shows_the_store_collections_of_a_function_and_compares_them() {
    let fixture = fixture();
    let root = fixture.path();
    let without = stdout(report(root, &["--format", "json"]));
    fs::write(root.join("without.json"), &without).unwrap();
    let service = |collections: &str| {
        SERVICE
            .replace(
                "functions:\n",
                "store: {collections: [leases, cursors]}\nfunctions:\n",
            )
            .replace("visit: {}", &format!("visit: {{store: {collections}}}"))
    };

    fs::write(root.join("service.yaml"), service("[leases, cursors]")).unwrap();
    let human = stdout(report(root, &["--function", "visit"]));
    assert!(
        human.contains("\n  Store collections: cursors, leases\n"),
        "{human}"
    );
    let other = stdout(report(root, &["--function", "daily"]));
    assert!(!other.contains("Store collections"), "{other}");
    let json = stdout(report(root, &["--format", "json"]));
    let with: Value = serde_json::from_str(&json).unwrap();
    assert!(access_report_schema().is_valid(&with), "{with}");
    assert_eq!(
        with["functions"][2]["store"],
        serde_json::json!(["cursors", "leases"])
    );
    assert!(with["functions"][0].get("store").is_none(), "{with}");
    assert_eq!(
        stdout(report(root, &["--against", "without.json"])),
        "widened: visit adds store collection cursors\nwidened: visit adds store collection leases\n"
    );

    fs::write(root.join("with.json"), &json).unwrap();
    fs::write(root.join("service.yaml"), service("[cursors]")).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "with.json"])),
        "narrowed: visit removes store collection leases\n"
    );
}

#[test]
fn access_report_shows_service_access_profiles_and_diffs_profile_only_changes() {
    let fixture = fixture();
    let root = fixture.path();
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
        "test: record baseline service declaration",
    ]);

    let baseline_json = stdout(report(root, &["--format", "json"]));
    let baseline: Value = serde_json::from_str(&baseline_json).unwrap();
    assert_eq!(
        baseline["identities"][0]["accessProfiles"],
        serde_json::json!({"evidence": ["run"], "permits": ["read"]})
    );
    assert_eq!(
        baseline["functions"][0]["asService"]["accessProfiles"],
        serde_json::json!({"evidence": ["run"]})
    );
    assert_eq!(
        baseline["functions"][1]["asService"]["accessProfiles"],
        serde_json::json!({"permits": ["read"]})
    );
    fs::write(root.join("baseline.json"), &baseline_json).unwrap();
    stdout(report(root, &["--write"]));

    // Profile-only widening: add write to reader's breg accessProfiles (order reversed to test sorting).
    let widened_service = SERVICE.replace(
        "accessProfiles: {breg: [read], evidence: [run]}",
        "accessProfiles: {breg: [write, read], evidence: [run]}",
    );
    fs::write(root.join("service.yaml"), &widened_service).unwrap();

    let human = stdout(report(root, &[]));
    assert!(
        human.contains("Service identity reader (products: evidence [run], permits [read, write] | functions: daily, renewal)"),
        "{human}"
    );
    assert!(
        human.contains("As the service: reader (permits [read, write])"),
        "{human}"
    );
    assert!(
        human.contains("As the service: reader (evidence [run])"),
        "{human}"
    );

    let stale = report(root, &["--check", "--format", "json"]);
    assert_eq!(stale.status.code(), Some(1), "{stale:?}");
    assert!(String::from_utf8(stale.stdout)
        .unwrap()
        .contains("rstack.service.access-report-stale"));

    let from_json = stdout(report(root, &["--against", "baseline.json"]));
    let from_git = stdout(report(root, &["--since", "HEAD"]));
    assert_eq!(from_json, from_git);
    assert_eq!(
        from_git,
        "widened: renewal adds service access profile write for permits\n"
    );

    let widened_json_report: Value = serde_json::from_str(&stdout(report(
        root,
        &["--against", "baseline.json", "--format", "json"],
    )))
    .unwrap();
    assert_eq!(
        widened_json_report["changes"],
        serde_json::json!([
            {"direction": "widened", "detail": "renewal adds service access profile write for permits"}
        ])
    );

    // Save the widened state as baseline and Git commit, then narrow back by removing write.
    let widened_saved = stdout(report(root, &["--format", "json"]));
    fs::write(root.join("widened.json"), &widened_saved).unwrap();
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
        "test: widen reader breg access profiles",
    ]);

    fs::write(root.join("service.yaml"), SERVICE).unwrap();
    let narrowed_from_json = stdout(report(root, &["--against", "widened.json"]));
    let narrowed_from_git = stdout(report(root, &["--since", "HEAD"]));
    assert_eq!(narrowed_from_json, narrowed_from_git);
    assert_eq!(
        narrowed_from_git,
        "narrowed: renewal removes service access profile write for permits\n"
    );

    // Profile-only replacement reports both widening and narrowing.
    let replaced_service = SERVICE.replace(
        "accessProfiles: {breg: [read], evidence: [run]}",
        "accessProfiles: {breg: [issue], evidence: [run]}",
    );
    fs::write(root.join("service.yaml"), replaced_service).unwrap();
    let replaced_from_json = stdout(report(root, &["--against", "baseline.json"]));
    let replaced_from_git = stdout(report(root, &["--since", "HEAD~1"]));
    assert_eq!(replaced_from_json, replaced_from_git);
    assert_eq!(
        replaced_from_git,
        concat!(
            "widened: renewal adds service access profile issue for permits\n",
            "narrowed: renewal removes service access profile read for permits\n",
        )
    );

    // With two registers, the report must keep the profiles of each project separate.
    fs::create_dir_all(root.join("licences-register")).unwrap();
    fs::write(
        root.join("licences-register/registry.yaml"),
        "synthetic-implementation-not-in-report",
    )
    .unwrap();
    let two_breg = SERVICE
        .replace(
            "      permits: {path: register}\n",
            "      permits: {path: register}\n      licences: {path: licences-register}\n",
        )
        .replace("accessProfiles: {breg:", "accessProfiles: {permits:")
        .replace(
            "permits: [read], evidence: [run]",
            "permits: [read], licences: [read], evidence: [run]",
        )
        .replace("products: [permits]", "products: [licences, permits]");
    fs::write(root.join("service.yaml"), &two_breg).unwrap();
    let two_breg_json: Value =
        serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    assert_eq!(
        two_breg_json["functions"][1]["asService"]["accessProfiles"],
        serde_json::json!({"licences": ["read"], "permits": ["read"]})
    );
    fs::write(root.join("two-breg.json"), two_breg_json.to_string()).unwrap();

    let licences_only = two_breg.replace("licences: [read]", "licences: [read, write]");
    fs::write(root.join("service.yaml"), &licences_only).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "two-breg.json"])),
        "widened: renewal adds service access profile write for licences\n"
    );

    let two_breg_widened = licences_only.replace(
        "permits: [read], licences:",
        "permits: [read, write], licences:",
    );
    fs::write(root.join("service.yaml"), two_breg_widened).unwrap();
    assert_eq!(
        stdout(report(root, &["--against", "two-breg.json"])),
        concat!(
            "widened: renewal adds service access profile write for licences\n",
            "widened: renewal adds service access profile write for permits\n",
        )
    );
}

#[test]
fn access_report_tracks_person_started_service_calls_across_caller_kind_changes() {
    let fixture = fixture();
    let root = fixture.path();
    let base_service = SERVICE
        .replace(
            "  scheduler:\n",
            "  public-reader:\n    actorKind: service\n    accessProfiles: {breg: [read]}\n  scheduler:\n",
        )
        .replace(
            "  visit: {}\n",
            concat!(
                "  visit:\n",
                "    callers: {page: {roles: [clerk]}}\n",
                "    asService: {role: reader, products: [permits]}\n",
            ),
        );
    fs::write(root.join("service.yaml"), &base_service).unwrap();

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
        "test: page function with service authority",
    ]);
    let page_json = stdout(report(root, &["--format", "json"]));
    let page_report: Value = serde_json::from_str(&page_json).unwrap();
    assert_eq!(
        page_report["functions"][2]["personCanStartServiceCall"],
        true
    );
    fs::write(root.join("page.json"), &page_json).unwrap();

    // Switch page (with asService) -> public (with asService): personCanStartServiceCall stays true.
    let public_service = base_service.replace(
        concat!(
            "  visit:\n",
            "    callers: {page: {roles: [clerk]}}\n",
            "    asService: {role: reader, products: [permits]}\n",
        ),
        concat!(
            "  visit:\n",
            "    callers: {public: {}}\n",
            "    asService: {role: public-reader, products: [permits]}\n",
        ),
    );
    fs::write(root.join("service.yaml"), &public_service).unwrap();
    let public_json = stdout(report(root, &["--format", "json"]));
    let public_report: Value = serde_json::from_str(&public_json).unwrap();
    assert_eq!(
        public_report["functions"][2]["personCanStartServiceCall"],
        true
    );
    fs::write(root.join("public.json"), &public_json).unwrap();

    let page_to_public_json = stdout(report(root, &["--against", "page.json"]));
    let page_to_public_git = stdout(report(root, &["--since", "HEAD"]));
    assert_eq!(page_to_public_json, page_to_public_git);
    assert!(
        page_to_public_git
            .lines()
            .any(|line| line == "widened: visit admits public callers"),
        "{page_to_public_git}"
    );
    assert!(
        !page_to_public_git.contains("person-started service calls"),
        "switching page -> public must not claim narrowing of person-started service calls:\n{page_to_public_git}"
    );

    // Switch public (with asService) -> page (with asService): personCanStartServiceCall stays true.
    fs::write(root.join("service.yaml"), &base_service).unwrap();
    let public_to_page = stdout(report(root, &["--against", "public.json"]));
    assert!(
        public_to_page
            .lines()
            .any(|line| line == "narrowed: visit no longer admits public callers"),
        "{public_to_page}"
    );
    assert!(
        !public_to_page.contains("person-started service calls"),
        "switching public -> page must not claim a change in person-started service calls:\n{public_to_page}"
    );

    // Switch machine (with asService) -> public (with asService): personCanStartServiceCall widens false -> true.
    let machine_service = base_service.replace(
        "callers: {page: {roles: [clerk]}}",
        "callers: {machine: {roles: [scheduler]}}",
    );
    fs::write(root.join("service.yaml"), &machine_service).unwrap();
    let machine_json = stdout(report(root, &["--format", "json"]));
    let machine_report: Value = serde_json::from_str(&machine_json).unwrap();
    assert_eq!(
        machine_report["functions"][2]["personCanStartServiceCall"],
        false
    );
    fs::write(root.join("machine.json"), &machine_json).unwrap();

    fs::write(root.join("service.yaml"), &public_service).unwrap();
    let machine_to_public = stdout(report(root, &["--against", "machine.json"]));
    assert!(
        machine_to_public
            .lines()
            .any(|line| line == "widened: visit admits person-started service calls"),
        "{machine_to_public}"
    );

    // Switch public (with asService) -> machine (with asService): personCanStartServiceCall narrows true -> false.
    fs::write(root.join("service.yaml"), &machine_service).unwrap();
    let public_to_machine = stdout(report(root, &["--against", "public.json"]));
    assert!(
        public_to_machine
            .lines()
            .any(|line| line == "narrowed: visit no longer admits person-started service calls"),
        "{public_to_machine}"
    );
}

#[test]
fn against_refuses_malformed_access_profiles_and_inconsistent_baselines() {
    let fixture = fixture();
    let root = fixture.path();
    let schema = access_report_schema();
    let saved: Value = serde_json::from_str(&stdout(report(root, &["--format", "json"]))).unwrap();
    assert!(schema.is_valid(&saved));

    // Schema and reader both reject malformed accessProfiles values.
    for (pointer, replacement) in [
        ("/identities/0/accessProfiles", serde_json::json!({})),
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"evidence": [], "permits": ["read"]}),
        ),
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"evidence": ["run", "run"], "permits": ["read"]}),
        ),
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"Bad Product": ["run"], "permits": ["read"]}),
        ),
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"evidence": ["Bad Profile"], "permits": ["read"]}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({"permits": []}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({"permits": ["read", "read"]}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({"permits": ["Bad Profile"]}),
        ),
        ("/functions/1/asService/products", serde_json::json!([])),
        ("/identities/0/products", serde_json::json!([])),
    ] {
        let mut malformed = saved.clone();
        *malformed.pointer_mut(pointer).unwrap() = replacement;
        assert!(!schema.is_valid(&malformed), "{pointer}");
        fs::write(root.join("previous.json"), malformed.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        assert_eq!(result.status.code(), Some(1), "{pointer}: {result:?}");
    }

    // Missing accessProfiles is rejected by both schema and reader.
    for parent in ["/identities/0", "/functions/1/asService"] {
        let mut malformed = saved.clone();
        malformed
            .pointer_mut(parent)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("accessProfiles");
        assert!(!schema.is_valid(&malformed), "{parent}");
        fs::write(root.join("previous.json"), malformed.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        assert_eq!(result.status.code(), Some(1), "{parent}: {result:?}");
    }

    // Cross-field mismatches (accessProfiles keys != products, or wrong personCanStartServiceCall)
    // are rejected by read_baseline.
    for (pointer, replacement) in [
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"evidence": ["run"]}),
        ),
        (
            "/identities/0/accessProfiles",
            serde_json::json!({"evidence": ["run"], "permits": ["read"], "extra": ["read"]}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({"evidence": ["run"]}),
        ),
        (
            "/functions/1/asService/accessProfiles",
            serde_json::json!({"permits": ["read"], "evidence": ["run"]}),
        ),
        ("/functions/0/personCanStartServiceCall", Value::Bool(true)),
        ("/functions/1/personCanStartServiceCall", Value::Bool(false)),
        (
            "/functions/2/callers",
            serde_json::json!({"page": {"roles": []}, "publicBrowse": true}),
        ),
    ] {
        let mut inconsistent = saved.clone();
        *inconsistent.pointer_mut(pointer).unwrap() = replacement;
        fs::write(root.join("previous.json"), inconsistent.to_string()).unwrap();
        let result = report(root, &["--against", "previous.json", "--format", "json"]);
        assert_eq!(result.status.code(), Some(1), "{pointer}: {result:?}");
    }
}

#[test]
fn a_kept_report_is_optional_until_written_and_fails_closed_when_stale() {
    let fixture = fixture();
    let root = fixture.path();
    let kept = root.join("access-report.txt");
    // The product manifests in this report fixture are synthetic.
    let tools = owner_tools::OwnerTools::write(&root.join("owner-tools"));
    owner_tools::write_register(&root.join("register"), "permits", &["read"]);
    let check = || {
        let mut command = service(root, &["check", "service.yaml", "--format", "json"]);
        tools.select(&mut command);
        command.output().unwrap()
    };
    stdout(check());
    let calls = tools.calls();
    for tool in ["RSTACK_BREGCTL_BIN", "RSTACK_EVIDENCECTL_BIN"] {
        let prefix = format!("{tool} --format json check ");
        assert!(
            calls.iter().any(|call| call.starts_with(&prefix)),
            "{calls:?}"
        );
    }
    stdout(report(root, &["--check"]));
    assert!(!kept.exists());

    stdout(report(root, &["--write", "--function", "renewal"]));
    assert_eq!(
        fs::read_to_string(&kept).unwrap(),
        include_str!("access-report.golden.txt")
    );
    stdout(check());
    fs::write(root.join("service.yaml"), changed_service()).unwrap();
    for result in [check(), report(root, &["--check", "--format", "json"])] {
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
            refusal
                .to_string()
                .contains("evidence [run], permits [read]"),
            "{refusal}"
        );
    }
    assert_eq!(
        fs::read_to_string(&kept).unwrap(),
        include_str!("access-report.golden.txt")
    );
    stdout(report(root, &["--write"]));
    stdout(check());

    fs::write(&kept, "synthetic-untrusted-text-should-stay-private").unwrap();
    let result = check();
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
