//! Native compatibility corpus for the local synthetic source mock.
//!
//! Several ideas were independently re-authored after reviewing Stoplight
//! Prism's test harness at commit
//! `94dd8d83ff1139b0c08abd34f73db23d59148103`: literal-versus-template
//! precedence, repeated local references, additional-properties closure,
//! encoded path segments, and bounded unsupported-route behavior. No Prism
//! code, fixture, runtime, Node dependency, or matching semantics are used.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufRead as _, BufReader, Read as _, Write as _},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, ChildStdout, Command, Output, Stdio},
    sync::Mutex,
    thread,
    time::{Duration, Instant},
};

use registry_platform_testing::ReservedPort;
use registry_platform_yaml::Reader;
use serde_json::Value;

const FIXTURES: &str = "tests/fixtures/source_mock";
static SERVER_TEST_LOCK: Mutex<()> = Mutex::new(());

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Classification {
    MustAccept,
    MustRefuse,
    ObserveOnly,
}

fn evidencectl() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_evidencectl"))
}

fn run(directory: &Path, arguments: &[&str]) -> Output {
    Command::new(evidencectl())
        .current_dir(directory)
        .args(arguments)
        .output()
        .expect("run evidencectl")
}

fn fixture(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join(FIXTURES)
        .join(name)
}

fn copy_fixture_tree(destination: &Path) {
    copy_directory(&fixture("."), destination);
}

fn copy_directory(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).expect("create fixture destination");
    for entry in fs::read_dir(source).expect("read fixture directory") {
        let entry = entry.expect("fixture entry");
        let target = destination.join(entry.file_name());
        if entry.file_type().expect("fixture type").is_dir() {
            copy_directory(&entry.path(), &target);
        } else {
            fs::copy(entry.path(), target).expect("copy fixture file");
        }
    }
}

#[test]
fn every_corpus_case_has_an_explicit_bounded_outcome() {
    let cases = [
        ("oas31-noisy-routes", Classification::MustAccept),
        ("oas30-formats-and-nullable", Classification::MustAccept),
        ("local-reference-dataset", Classification::MustAccept),
        (
            "valid-routes-beside-unsupported-format",
            Classification::MustAccept,
        ),
        (
            "valid-routes-beside-undeclared-dataset",
            Classification::MustAccept,
        ),
        ("ignored-optional-controls", Classification::MustAccept),
        ("schema-valid-manual-body", Classification::MustAccept),
        ("materialized-byte-snapshot", Classification::MustAccept),
        ("explicit-project-origin", Classification::MustAccept),
        ("ambiguous-route-templates", Classification::MustRefuse),
        ("selected-unsupported-format", Classification::MustRefuse),
        ("malformed-openapi", Classification::MustRefuse),
        ("oversized-openapi", Classification::MustRefuse),
        ("selected-undeclared-dataset", Classification::MustRefuse),
        ("required-query-route", Classification::MustRefuse),
        ("required-header-route", Classification::MustRefuse),
        ("required-cookie-route", Classification::MustRefuse),
        ("duplicate-dataset-key", Classification::MustRefuse),
        ("invalid-dataset-row", Classification::MustRefuse),
        ("traversal-dataset-path", Classification::MustRefuse),
        ("schema-invalid-manual-body", Classification::MustRefuse),
        ("oversized-manual-body", Classification::MustRefuse),
        ("typed-path-parameter-drift", Classification::MustRefuse),
        ("structured-suffix-media-route", Classification::ObserveOnly),
        ("duplicate-unused-operation-id", Classification::ObserveOnly),
        ("unexpected-response-controls", Classification::ObserveOnly),
    ];
    let identifiers = cases.iter().map(|(name, _)| *name).collect::<BTreeSet<_>>();
    assert_eq!(
        identifiers.len(),
        cases.len(),
        "corpus identifiers are unique"
    );
    assert_eq!(
        cases
            .iter()
            .filter(|(_, outcome)| *outcome == Classification::MustAccept)
            .count(),
        9
    );
    assert_eq!(
        cases
            .iter()
            .filter(|(_, outcome)| *outcome == Classification::MustRefuse)
            .count(),
        14
    );
    assert_eq!(
        cases
            .iter()
            .filter(|(_, outcome)| *outcome == Classification::ObserveOnly)
            .count(),
        3
    );
}

#[test]
fn awkward_and_dataset_apis_materialize_and_check_offline() {
    for (spec, expected_operations) in [
        ("awkward.openapi.yaml", "operations=3"),
        ("dataset.openapi.yaml", "operations=1"),
        ("formats-openapi30.openapi.yaml", "operations=1"),
    ] {
        let temporary = tempfile::tempdir().expect("tempdir");
        copy_fixture_tree(temporary.path());
        let generated = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                spec,
                "--output",
                "mocks/source.yaml",
            ],
        );
        assert!(
            generated.status.success(),
            "generate {spec}: {}",
            String::from_utf8_lossy(&generated.stderr)
        );
        let checked = run(
            temporary.path(),
            &["source", "mock", "check", "--config", "mocks/source.yaml"],
        );
        assert!(
            checked.status.success(),
            "check {spec}: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
        assert!(
            String::from_utf8_lossy(&checked.stdout).contains(expected_operations),
            "{}",
            String::from_utf8_lossy(&checked.stdout)
        );
    }
}

#[test]
fn regenerating_missing_bodies_explains_the_actual_inference_choices() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let generated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
        ],
    );
    assert!(generated.status.success());
    let body = only_json_body(&temporary.path().join("mocks/cases"));
    fs::remove_file(body).expect("remove generated body");

    let regenerated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--config",
            "mocks/source.yaml",
            "--explain",
        ],
    );
    assert!(
        regenerated.status.success(),
        "{}",
        String::from_utf8_lossy(&regenerated.stderr)
    );
    let stdout = String::from_utf8_lossy(&regenerated.stdout);
    assert!(
        stdout.contains("Generator contract=evidencectl-source-mock-v1"),
        "{stdout}"
    );
    assert!(stdout.contains("Inference pointer="), "{stdout}");
    assert!(stdout.contains("rule=field."), "{stdout}");
    assert!(!stdout.contains("Missing bodies used"), "{stdout}");
}

#[test]
fn generated_cases_can_extend_a_materialized_plan_without_replacing_a_body() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let initial = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
            "--case",
            "person-one",
            "--path-parameter",
            "person_id=person-one",
        ],
    );
    assert!(
        initial.status.success(),
        "{}",
        String::from_utf8_lossy(&initial.stderr)
    );
    let before = snapshot_tree(temporary.path());
    let original_body = before
        .iter()
        .find(|(path, _)| {
            path.starts_with("mocks/cases")
                && path.extension().and_then(|value| value.to_str()) == Some("json")
        })
        .map(|(path, bytes)| (path.clone(), bytes.clone()))
        .expect("initial case body");

    let missing_case = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--config",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
            "--path-parameter",
            "person_id=person-two",
        ],
    );
    assert!(!missing_case.status.success());
    assert_eq!(snapshot_tree(temporary.path()), before);

    let appended = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--config",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
            "--case",
            "person-two",
            "--path-parameter",
            "person_id=person-two",
        ],
    );
    assert!(
        appended.status.success(),
        "{}",
        String::from_utf8_lossy(&appended.stderr)
    );
    let stdout = String::from_utf8_lossy(&appended.stdout);
    assert!(stdout.contains("Updated mocks/source.yaml"), "{stdout}");

    let after = snapshot_tree(temporary.path());
    assert_eq!(after.get(&original_body.0), Some(&original_body.1));
    let bodies = after
        .iter()
        .filter(|(path, _)| {
            path.starts_with("mocks/cases")
                && path.extension().and_then(|value| value.to_str()) == Some("json")
        })
        .collect::<Vec<_>>();
    assert_eq!(bodies.len(), 2);
    assert!(bodies.iter().any(|(_, bytes)| {
        String::from_utf8_lossy(bytes).contains("\"person_id\": \"person-two\"")
    }));

    let checked = run(
        temporary.path(),
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stdout).contains("operations=1 cases=2"));

    let complete = snapshot_tree(temporary.path());
    let duplicate = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--config",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
            "--case",
            "person-two",
            "--path-parameter",
            "person_id=person-two",
        ],
    );
    assert!(!duplicate.status.success());
    assert_eq!(snapshot_tree(temporary.path()), complete);
}

#[test]
fn ambiguous_routes_and_unsupported_formats_refuse_before_publication() {
    for spec in ["ambiguous.openapi.yaml", "unsupported-format.openapi.yaml"] {
        let temporary = tempfile::tempdir().expect("tempdir");
        copy_fixture_tree(temporary.path());
        let output = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                spec,
                "--output",
                "mocks/source.yaml",
            ],
        );
        assert!(!output.status.success(), "{spec} unexpectedly materialized");
        assert!(!temporary.path().join("mocks").exists());
        assert!(output.stderr.len() < 4096, "diagnostic was not bounded");
    }
}

#[test]
fn malformed_and_oversized_openapi_refuse_before_publication() {
    let cases = [
        b"not: [valid".to_vec(),
        vec![b' '; registry_evidence_authoring::layout::MAX_OPENAPI_BYTES as usize + 1],
    ];
    for bytes in cases {
        let temporary = tempfile::tempdir().expect("tempdir");
        fs::write(temporary.path().join("source.yaml"), bytes).expect("write invalid OpenAPI");
        let output = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                "source.yaml",
                "--output",
                "mocks/source.yaml",
            ],
        );
        assert!(!output.status.success());
        assert!(!temporary.path().join("mocks").exists());
        assert!(output.stderr.len() < 4096, "diagnostic was not bounded");
    }
}

#[test]
fn invalid_reference_datasets_refuse_before_publication_without_values() {
    for bytes in [
        br#"[{"code":"planted-one","code":"planted-two"}]"#.as_slice(),
        br#"[1]"#,
        br#"[{"other":"planted-secret"}]"#,
        br#"[{"code":7}]"#,
    ] {
        let temporary = tempfile::tempdir().expect("tempdir");
        copy_fixture_tree(temporary.path());
        fs::write(temporary.path().join("data/place-codes.json"), bytes)
            .expect("write invalid dataset");
        let output = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                "dataset.openapi.yaml",
                "--output",
                "mocks/source.yaml",
            ],
        );
        assert!(!output.status.success());
        assert!(!temporary.path().join("mocks").exists());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!stderr.contains("planted-one"), "{stderr}");
        assert!(!stderr.contains("planted-two"), "{stderr}");
        assert!(!stderr.contains("planted-secret"), "{stderr}");
        assert!(stderr.len() < 4096, "diagnostic was not bounded");
    }

    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let spec_path = temporary.path().join("dataset.openapi.yaml");
    let spec = fs::read_to_string(&spec_path).expect("dataset spec");
    fs::write(
        &spec_path,
        spec.replace("data/place-codes.json", "../outside.json"),
    )
    .expect("write traversal dataset path");
    let output = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "dataset.openapi.yaml",
            "--output",
            "mocks/source.yaml",
        ],
    );
    assert!(!output.status.success());
    assert!(!temporary.path().join("mocks").exists());
    assert!(output.stderr.len() < 4096, "diagnostic was not bounded");
}

#[test]
fn explicitly_selected_incompatible_routes_refuse_before_publication() {
    for (operation, diagnostic) in [
        ("GET /unsupported-dataset", "undeclared mock dataset"),
        ("GET /required-header", "selected operation is incompatible"),
        ("GET /required-cookie", "selected operation is incompatible"),
    ] {
        let temporary = tempfile::tempdir().expect("tempdir");
        copy_fixture_tree(temporary.path());
        let output = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                "awkward.openapi.yaml",
                "--output",
                "mocks/source.yaml",
                "--operation",
                operation,
            ],
        );
        assert!(
            !output.status.success(),
            "{operation} unexpectedly succeeded"
        );
        assert!(!temporary.path().join("mocks").exists());
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(stderr.contains(diagnostic), "{operation}: {stderr}");
        assert!(stderr.len() < 4096, "diagnostic was not bounded");
    }
}

#[test]
fn dataset_drift_blocks_future_generation_but_not_checking_existing_bodies() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let generated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "dataset.openapi.yaml",
            "--output",
            "mocks/source.yaml",
        ],
    );
    assert!(generated.status.success());
    fs::write(
        temporary.path().join("data/place-codes.json"),
        b"[{\"code\":\"C03\"}]\n",
    )
    .expect("edit dataset");

    let checked = run(
        temporary.path(),
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(
        checked.status.success(),
        "existing bodies do not read datasets"
    );

    fs::remove_file(only_json_body(&temporary.path().join("mocks/cases")))
        .expect("make one future generation necessary");

    let regenerated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--config",
            "mocks/source.yaml",
        ],
    );
    assert!(!regenerated.status.success());
    assert!(String::from_utf8_lossy(&regenerated.stderr).contains("generation.datasets"));
}

#[test]
fn ephemeral_routes_are_dynamic_literal_first_and_ignore_response_controls() {
    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let before = snapshot_tree(temporary.path());
    let reserved = ReservedPort::new();
    let address = reserved.address();
    let mut server = start_server(
        temporary.path(),
        &[
            "source",
            "mock",
            "serve",
            "--openapi",
            "awkward.openapi.yaml",
            "--http-addr",
            &address.to_string(),
        ],
    );

    let special = request(address, "GET", "/people/special", &[]);
    assert_eq!(special.status, 200);
    assert_eq!(
        serde_json::from_slice::<Value>(&special.body).unwrap()["kind"],
        "special"
    );

    let first = request(address, "GET", "/people/person-123", &[]);
    let repeated = request(
        address,
        "GET",
        "/people/person-123?__dynamic=planted-control",
        &[("Prefer", "planted-control"), ("Cookie", "planted-control")],
    );
    let second = request(address, "GET", "/people/person-456", &[]);
    assert_eq!(first.status, 200);
    assert_eq!(first.body, repeated.body);
    assert_ne!(first.body, second.body);
    assert_eq!(
        serde_json::from_slice::<Value>(&first.body).unwrap()["person_id"],
        "person-123"
    );
    assert_eq!(
        serde_json::from_slice::<Value>(&second.body).unwrap()["person_id"],
        "person-456"
    );

    assert_eq!(request(address, "GET", "/people/%2F", &[]).status, 404);
    assert_eq!(
        request(address, "POST", "/people/person-123", &[]).status,
        405
    );
    assert_eq!(request(address, "GET", "/search", &[]).status, 501);
    assert_eq!(request(address, "GET", "/required-header", &[]).status, 501);
    assert_eq!(request(address, "GET", "/required-cookie", &[]).status, 501);
    assert_eq!(
        request(address, "GET", "/unsupported-password", &[]).status,
        501
    );
    assert_eq!(
        request(address, "GET", "/unsupported-dataset", &[]).status,
        501
    );
    stop_server(&mut server);
    assert_eq!(snapshot_tree(temporary.path()), before);
}

#[test]
fn edited_materialized_bytes_are_authoritative_and_snapshotted_once() {
    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let generated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
        ],
    );
    assert!(generated.status.success());
    let body_path = only_json_body(&temporary.path().join("mocks/cases"));
    let edited = br#"{
  "dateOfBirth": "1990-01-01",
  "firstName": "Synthetic",
  "home": {"email": "home@example.invalid"},
  "person_id": "person-123",
  "work": {"email": "work@example.invalid"}
}
"#;
    fs::write(&body_path, edited).expect("edit generated body");
    let checked = run(
        temporary.path(),
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );

    let reserved = ReservedPort::new();
    let address = reserved.address();
    let mut server = start_server(
        temporary.path(),
        &[
            "source",
            "mock",
            "serve",
            "--config",
            "mocks/source.yaml",
            "--http-addr",
            &address.to_string(),
        ],
    );
    let first = request(address, "GET", "/people/person-123", &[]);
    assert_eq!(first.status, 200);
    assert_eq!(first.body, edited);

    fs::write(
        &body_path,
        br#"{"dateOfBirth":"2001-01-01","firstName":"Changed","home":{"email":"a@example.invalid"},"person_id":"person-123","work":{"email":"b@example.invalid"}}"#,
    )
    .expect("post-start edit");
    let after_edit = request(address, "GET", "/people/person-123?case=other", &[]);
    assert_eq!(after_edit.body, edited);
    stop_server(&mut server);
}

#[test]
fn source_mock_check_reports_json_diagnostics() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    assert!(run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
        ],
    )
    .status
    .success());
    let checked = run(
        temporary.path(),
        &["--format", "json", "source", "mock", "check"],
    );
    assert_eq!(checked.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).expect("json report");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert!(report.get("findings").is_none());
    let denied = run(
        temporary.path(),
        &[
            "--format",
            "json",
            "source",
            "mock",
            "check",
            "--deny-warnings",
        ],
    );
    assert_eq!(denied.status.code(), Some(0));

    let plan = temporary.path().join("mocks/source.yaml");
    let written = fs::read_to_string(&plan).expect("plan");
    fs::write(&plan, format!("{written}version: 1\n")).expect("plan edit");
    let refused = run(
        temporary.path(),
        &["--format", "json", "source", "mock", "check"],
    );
    assert_eq!(refused.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&refused.stdout).expect("json report");
    let diagnostics = report["diagnostics"].as_array().expect("diagnostics");
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic["code"] == "config.removed-key"
                && diagnostic["path"] == "/version"
                && diagnostic["source"]["file"] == "mocks/source.yaml"
        }),
        "{report}"
    );
}

fn format_example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/formats/source-mock")
}

#[test]
fn the_maintained_format_example_mock_plan_checks() {
    let checked = run(
        &format_example(),
        &[
            "--format",
            "json",
            "source",
            "mock",
            "check",
            "--deny-warnings",
        ],
    );
    assert_eq!(checked.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&checked.stdout).expect("json report");
    assert_eq!(report["diagnostics"], serde_json::json!([]));
    assert_eq!(report["cases"], 1);
}

fn assert_unauthorized(response: HttpResponse) {
    assert_eq!(response.status, 401);
    assert!(response.challenge.as_deref() == Some("Bearer"));
    assert!(
        response.body
            == br#"{"type":"about:blank","title":"unauthorized","status":401,"code":"source-mock.unauthorized"}"#
    );
}

fn protected_config_args<'a>(address: &'a str, token_file: &'a Path) -> [&'a str; 9] {
    [
        "source",
        "mock",
        "serve",
        "--config",
        "mocks/source.yaml",
        "--http-addr",
        address,
        "--bearer-token-file",
        token_file.to_str().expect("token path"),
    ]
}

fn standalone_example() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/evidence/examples/standalone")
}

#[test]
fn the_standalone_mock_configuration_checks_and_serves_every_listed_record() {
    use serde_json::json;

    let example = standalone_example();
    let checked = run(
        &example,
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(checked.status.success(), "standalone mock check failed");
    assert!(checked.stdout == b"Mock plan valid: operations=3 cases=10\n");
    assert!(checked.stderr.is_empty());

    let person = |id: &str, birth_date: &str| {
        json!({"total": 1, "record": {
            "record_id": id, "birth_date": birth_date, "residence_region": "north",
            "address_canary": "PRIVATE_ADDRESS_CANARY_DO_NOT_RELEASE"
        }})
    };
    let licence =
        |status: &str| json!({"total": 1, "record": {"record_id": status, "status": status}});
    let cases = [
        ("/people/adult", person("adult", "1980-01-02")),
        ("/people/minor", person("minor", "2015-01-02")),
        ("/people/missing", json!({"total": 0})),
        ("/people/ambiguous", json!({"total": 2})),
        ("/licences/active", licence("active")),
        ("/licences/suspended", licence("suspended")),
        ("/licences/expired", licence("expired")),
        ("/licences/missing", json!({"total": 0})),
        (
            "/parents/child",
            json!({"total": 1, "record": {
                "record_id": "child", "complete": true, "parents": ["parent", "second-parent"]
            }}),
        ),
        ("/parents/missing", json!({"total": 0})),
    ];

    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    let token_file = temporary.path().join("token");
    let token = "synthetic-test-token";
    fs::write(&token_file, token).expect("write synthetic token");
    let reserved = ReservedPort::new();
    let address = reserved.address();
    let (mut server, mut stdout, mut log) = capture_server_start(
        &example,
        &protected_config_args(&address.to_string(), &token_file),
    );
    assert!(
        log.starts_with("Source mock ready:"),
        "mock failed to start"
    );
    let authorization = format!("Bearer {token}");
    let get = |path| request(address, "GET", path, &[("Authorization", &authorization)]);
    let responses = cases.each_ref().map(|(path, _)| get(path));
    let unlisted = get("/people/unlisted");
    server.kill().expect("stop test server");
    let output = server.wait_with_output().expect("collect mock stderr");

    // Only the readiness line may be logged. Keep captured values out of assertion failures.
    assert!(output.stderr.is_empty());
    stdout.read_to_string(&mut log).expect("read mock output");
    assert!(
        log == format!(
            "Source mock ready: mode=materialized origin=http://{address} served=10 skipped=0\n"
        )
    );
    for (index, ((_, expected), response)) in cases.into_iter().zip(responses).enumerate() {
        assert_eq!(response.status, 200, "case {index}");
        let body = serde_json::from_slice::<Value>(&response.body).expect("JSON response");
        assert!(body == expected, "wrong response for case {index}");
    }
    assert_eq!(unlisted.status, 404);
    assert!(unlisted.body == br#"{"type":"about:blank","title":"not found","status":404,"code":"source-mock.not-found"}
"#);
}

#[test]
fn every_pack_route_of_the_standalone_example_has_a_mock_operation() {
    let read = |file: &str| {
        let bytes = fs::read(standalone_example().join(file)).expect("read standalone YAML");
        Reader::new(file)
            .scan(&bytes)
            .expect("scan standalone YAML")
            .expect("standalone document")
            .to_json_value()
    };
    let pack = read("adapter-packs/synthetic-register/pack.yaml");
    let plan = read("mocks/source.yaml");
    let operations = plan["operations"].as_array().expect("mock operations");
    let routes = pack["sourceRoutes"].as_array().expect("source routes");
    assert!(!routes.is_empty());
    for route in routes {
        let steps = route["steps"].as_array().expect("route steps");
        let mut calls = steps.iter().filter_map(|step| step.get("to")).peekable();
        assert!(calls.peek().is_some(), "expected a register call");
        for call in calls {
            let parameters = &call["parameters"];
            let path = parameters["path"]
                .as_str()
                .expect("register path")
                .replace("{{record-id}}", "{record-id}");
            assert!(
                operations
                    .iter()
                    .any(|operation| operation["method"] == parameters["httpMethod"]
                        && operation["path"] == path),
                "missing mock operation for a register call"
            );
        }
    }
}

#[test]
fn a_request_without_the_bearer_token_is_refused_before_route_matching() {
    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    let token_file = temporary.path().join("token");
    fs::write(&token_file, b"x\n").expect("write synthetic token");
    let reserved = ReservedPort::new();
    let address = reserved.address();
    let mut server = start_server(
        &format_example(),
        &protected_config_args(&address.to_string(), &token_file),
    );
    let listed = request(address, "GET", "/places", &[]);
    let unlisted = request(address, "GET", "/", &[]);
    let authorized = request(address, "GET", "/places", &[("Authorization", "Bearer x")]);
    stop_server(&mut server);
    assert_unauthorized(listed);
    assert_unauthorized(unlisted);
    assert_eq!(authorized.status, 200);
}

#[test]
fn a_wrong_token_or_scheme_is_refused_and_the_right_token_is_admitted() {
    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let token = "z".repeat(4096);
    let token_file = temporary.path().join("token");
    fs::write(&token_file, format!("{token} \t\r\n")).expect("write synthetic token");
    let reserved = ReservedPort::new();
    let address = reserved.address();
    let mut server = start_server(
        temporary.path(),
        &[
            "source",
            "mock",
            "serve",
            "--openapi",
            "awkward.openapi.yaml",
            "--http-addr",
            &address.to_string(),
            "--bearer-token-file",
            "token",
        ],
    );
    fs::write(&token_file, b"changed").expect("replace token after readiness");
    let get = |value: &str| {
        request(
            address,
            "GET",
            "/people/special",
            &[("Authorization", value)],
        )
    };
    let wrong = get("Bearer changed");
    let scheme = get(&format!("Basic {token}"));
    let duplicate = request(
        address,
        "GET",
        "/people/special",
        &[
            ("Authorization", &format!("Bearer {token}")),
            ("Authorization", "Bearer changed"),
        ],
    );
    let right = get(&format!("Bearer {token}"));
    stop_server(&mut server);
    assert_unauthorized(wrong);
    assert_unauthorized(scheme);
    assert_unauthorized(duplicate);
    assert_eq!(right.status, 200);
}

#[test]
fn an_empty_oversized_or_unprintable_token_file_refuses_startup_without_printing_it() {
    let temporary = tempfile::tempdir().expect("tempdir");
    let token_file = temporary.path().join("token");
    // Keep the command bounded even if it mistakenly accepts the file.
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("hold loopback port");
    let address = held.local_addr().expect("held address");
    for contents in [
        &b""[..],
        b" \t\r\n",
        &[b'z'; 4097],
        b"unprintable\x00canary",
        b"two words",
        b" leading",
        b"non-ascii\xff",
    ] {
        fs::write(&token_file, contents).expect("write invalid token");
        let output = run(
            &format_example(),
            &protected_config_args(&address.to_string(), &token_file),
        );
        assert!(!output.status.success());
        assert!(output.stdout.is_empty());
        assert!(output.stderr == b"evidencectl: --bearer-token-file must hold one token of 1 to 4096 visible ASCII characters\n");
    }
}

#[test]
fn a_missing_token_file_is_reported_as_unreadable_not_malformed() {
    let temporary = tempfile::tempdir().expect("tempdir");
    let token_file = temporary.path().join("missing-token");
    let held = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).expect("hold loopback port");
    let address = held.local_addr().expect("held address");
    let output = run(
        &format_example(),
        &protected_config_args(&address.to_string(), &token_file),
    );
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert_eq!(
        String::from_utf8(output.stderr).unwrap(),
        format!(
            "evidencectl: cannot read --bearer-token-file {}\n",
            token_file.display()
        )
    );
}

#[test]
fn invalid_manual_edits_report_no_authored_value() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    assert!(run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
        ],
    )
    .status
    .success());
    let body_path = only_json_body(&temporary.path().join("mocks/cases"));
    fs::write(&body_path, br#"{"planted-secret-value":"must-not-leak"}"#).expect("invalid edit");
    let output = run(
        temporary.path(),
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!stderr.contains("planted-secret-value"), "{stderr}");
    assert!(!stderr.contains("must-not-leak"), "{stderr}");
    // The configured body path and operation path are plan scalars: the
    // refusal names the member that holds them instead.
    assert!(!stderr.contains(".json"), "{stderr}");
    assert!(!stderr.contains("/people/{person_id}"), "{stderr}");
    assert!(stderr.contains("/operations/0/cases/0/body"), "{stderr}");
    assert!(
        stderr.contains("instance") && stderr.contains("schema"),
        "{stderr}"
    );
}

#[test]
fn malformed_and_oversized_manual_bodies_are_bounded_refusals() {
    for edited in [b"{\"planted-secret\":".to_vec(), vec![b'x'; 512 * 1024 + 1]] {
        let temporary = tempfile::tempdir().expect("tempdir");
        copy_fixture_tree(temporary.path());
        let generated = run(
            temporary.path(),
            &[
                "source",
                "mock",
                "generate",
                "--openapi",
                "awkward.openapi.yaml",
                "--output",
                "mocks/source.yaml",
                "--operation",
                "GET /people/{person_id}",
            ],
        );
        assert!(generated.status.success());
        let body_path = only_json_body(&temporary.path().join("mocks/cases"));
        fs::write(body_path, edited).expect("edit body");
        let checked = run(
            temporary.path(),
            &["source", "mock", "check", "--config", "mocks/source.yaml"],
        );
        assert!(!checked.status.success());
        let stderr = String::from_utf8_lossy(&checked.stderr);
        assert!(!stderr.contains("planted-secret"), "{stderr}");
        assert!(stderr.len() < 4096, "diagnostic was not bounded");
    }
}

#[test]
fn materialized_path_parameters_keep_the_openapi_json_type() {
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let generated = run(
        temporary.path(),
        &[
            "source",
            "mock",
            "generate",
            "--openapi",
            "awkward.openapi.yaml",
            "--output",
            "mocks/source.yaml",
            "--operation",
            "GET /people/{person_id}",
        ],
    );
    assert!(generated.status.success());
    let config_path = temporary.path().join("mocks/source.yaml");
    let original = fs::read_to_string(&config_path).expect("generated config");
    let wrong_type = original.replace("person_id: person-123", "person_id: true");
    assert_ne!(wrong_type, original, "fixture witness must be present");
    fs::write(&config_path, wrong_type).expect("edit config type");

    let checked = run(
        temporary.path(),
        &["source", "mock", "check", "--config", "mocks/source.yaml"],
    );
    assert!(!checked.status.success());
    assert!(String::from_utf8_lossy(&checked.stderr).contains("wrong JSON type"));
}

#[test]
fn normalized_project_source_and_target_connection_drive_bare_mock_serve_create_only() {
    let _server_test = SERVER_TEST_LOCK.lock().expect("lock server test");
    let temporary = tempfile::tempdir().expect("tempdir");
    copy_fixture_tree(temporary.path());
    let initialized = run(
        temporary.path(),
        &[
            "init",
            "project",
            "--openapi",
            "awkward.openapi.yaml",
            "--profile",
            "local",
        ],
    );
    assert!(
        initialized.status.success(),
        "{}",
        String::from_utf8_lossy(&initialized.stderr)
    );
    let project = temporary.path().join("project");

    // The synthetic starter pins no OpenAPI document, so a bare mock has no
    // contract to serve until a Source is drafted from one.
    let unpinned = run(&project, &["source", "mock", "serve", "."]);
    assert!(!unpinned.status.success());
    let refusal = String::from_utf8_lossy(&unpinned.stderr);
    assert!(
        refusal.contains("no Source pack pins an OpenAPI document")
            && refusal.contains("evidencectl source suggest")
            && refusal.contains("--openapi"),
        "{refusal}"
    );

    let reserved = ReservedPort::new();
    let address = reserved.address();
    let origin = format!("http://{address}");
    let target_path = project.join("local-target.yaml");
    let target_bytes = fs::read(&target_path).expect("read normalized local target");
    let mut target: Value = Reader::new(target_path.to_string_lossy().into_owned())
        .scan(&target_bytes)
        .expect("scan normalized local target")
        .expect("normalized local target document")
        .to_json_value();
    target["connections"]["people"] = serde_json::json!({
        "endpoints": {"people": {
            "origin": origin,
            "authentication": {"type": "none"}
        }}
    });
    fs::write(
        &target_path,
        serde_norway::to_string(&target).expect("encode normalized local target"),
    )
    .expect("write normalized local target");

    let suggested = run(
        temporary.path(),
        &[
            "source",
            "suggest",
            "project",
            "--operation",
            "GET /people/{person_id}",
            "--select",
            "/dateOfBirth",
            "--source-id",
            "people",
            "--base-url",
            &origin,
        ],
    );
    assert!(
        suggested.status.success(),
        "{}",
        String::from_utf8_lossy(&suggested.stderr)
    );
    let project_path = project.join("evidence.yaml");
    let project_before = fs::read(&project_path).expect("normalized project");
    let project_document: Value = Reader::new(project_path.to_string_lossy().into_owned())
        .scan(&project_before)
        .expect("scan normalized project")
        .expect("normalized project document")
        .to_json_value();
    assert_eq!(
        project_document["sources"]["people"]["connection"],
        "people"
    );
    assert_eq!(
        target["connections"]["people"]["endpoints"]["people"]["origin"],
        Value::String(origin.clone())
    );

    let repeated = run(
        temporary.path(),
        &[
            "source",
            "suggest",
            "project",
            "--operation",
            "GET /people/{person_id}",
            "--select",
            "/dateOfBirth",
            "--source-id",
            "people",
            "--base-url",
            &origin,
        ],
    );
    assert!(!repeated.status.success());
    assert_eq!(fs::read(&project_path).unwrap(), project_before);

    let mut server = start_server(&project, &["source", "mock", "serve", "."]);
    assert_eq!(
        request(address, "GET", "/v1/people/person-123", &[]).status,
        200
    );
    stop_server(&mut server);

    fs::write(temporary.path().join("token"), b"synthetic").expect("write synthetic token");
    let mut server = start_server(
        &project,
        &[
            "source",
            "mock",
            "serve",
            ".",
            "--bearer-token-file",
            "../token",
        ],
    );
    let missing = request(address, "GET", "/v1/people/person-123", &[]);
    let admitted = request(
        address,
        "GET",
        "/v1/people/person-123",
        &[("Authorization", "Bearer synthetic")],
    );
    stop_server(&mut server);
    assert_unauthorized(missing);
    assert_eq!(admitted.status, 200);
}

fn capture_server_start(
    directory: &Path,
    arguments: &[&str],
) -> (Child, BufReader<ChildStdout>, String) {
    let mut child = Command::new(evidencectl())
        .current_dir(directory)
        .args(arguments)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn source mock");
    let stdout = child.stdout.take().expect("server stdout");
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).expect("read readiness");
    (child, reader, line)
}

fn start_server(directory: &Path, arguments: &[&str]) -> Child {
    let (mut child, mut reader, line) = capture_server_start(directory, arguments);
    if !line.contains("Source mock ready:") {
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .expect("server stderr")
            .read_to_string(&mut stderr)
            .expect("read server stderr");
        panic!("server did not become ready: {line}{stderr}");
    }
    // The server prints bounded route details after readiness. Keep draining
    // the captured pipe so dropping this reader cannot terminate those writes
    // before Axum begins accepting requests.
    thread::spawn(move || {
        let mut remainder = String::new();
        let _ = reader.read_to_string(&mut remainder);
    });
    child
}

fn stop_server(child: &mut Child) {
    child.kill().expect("stop test server");
    child.wait().expect("wait for test server");
}

struct HttpResponse {
    status: u16,
    challenge: Option<String>,
    body: Vec<u8>,
}

fn request(
    address: SocketAddr,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
) -> HttpResponse {
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut stream = loop {
        match TcpStream::connect(address) {
            Ok(stream) => break stream,
            Err(error) if Instant::now() < deadline => {
                let _ = error;
                thread::sleep(Duration::from_millis(10));
            }
            Err(error) => panic!("connect to source mock: {error}"),
        }
    };
    write!(
        stream,
        "{method} {path} HTTP/1.1\r\nHost: {address}\r\nConnection: close\r\n"
    )
    .expect("write request line");
    for (name, value) in headers {
        write!(stream, "{name}: {value}\r\n").expect("write request header");
    }
    stream.write_all(b"\r\n").expect("finish request");
    let mut response = Vec::new();
    stream.read_to_end(&mut response).expect("read response");
    let split = response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .expect("HTTP header terminator");
    let head = std::str::from_utf8(&response[..split]).expect("HTTP response head");
    let status = head
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|status| status.parse().ok())
        .expect("HTTP response status");
    HttpResponse {
        status,
        challenge: head.lines().find_map(|line| {
            let (name, value) = line.split_once(':')?;
            name.eq_ignore_ascii_case("www-authenticate")
                .then(|| value.trim().to_owned())
        }),
        body: response[split + 4..].to_vec(),
    }
}

fn only_json_body(root: &Path) -> PathBuf {
    fn visit(directory: &Path, found: &mut Vec<PathBuf>) {
        for entry in fs::read_dir(directory).expect("read cases") {
            let entry = entry.expect("case entry");
            if entry.file_type().expect("case type").is_dir() {
                visit(&entry.path(), found);
            } else if entry.path().extension().and_then(|value| value.to_str()) == Some("json") {
                found.push(entry.path());
            }
        }
    }
    let mut found = Vec::new();
    visit(root, &mut found);
    assert_eq!(found.len(), 1);
    found.pop().unwrap()
}

fn snapshot_tree(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, directory: &Path, snapshot: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(directory).expect("read snapshot directory") {
            let entry = entry.expect("snapshot entry");
            if entry.file_type().expect("snapshot type").is_dir() {
                visit(root, &entry.path(), snapshot);
            } else {
                snapshot.insert(
                    entry.path().strip_prefix(root).unwrap().to_path_buf(),
                    fs::read(entry.path()).expect("snapshot file"),
                );
            }
        }
    }
    let mut snapshot = BTreeMap::new();
    visit(root, root, &mut snapshot);
    snapshot
}

#[test]
fn the_retired_project_flag_is_refused_by_every_mock_command() {
    let temporary = tempfile::tempdir().expect("tempdir");
    for command in ["serve", "generate", "check"] {
        let refused = run(
            temporary.path(),
            &["source", "mock", command, "--project", "."],
        );
        assert!(
            !refused.status.success(),
            "mock {command} accepted --project"
        );
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            stderr.contains("evidencectl.usage"),
            "mock {command}: {stderr}"
        );
    }
}
