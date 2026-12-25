// SPDX-License-Identifier: Apache-2.0
//! Replies of outside services of up to 1 MB: what is refused, what the word
//! `keep: declared` keeps, and how the offline check shows it. Nothing here
//! needs a database.
use registry_coordinator::{
    definition::Definition,
    external_http::{ExternalHttpConfig, ExternalHttpConnection, ServiceFunctionConfig},
    protocol::{CallOutcome, FunctionAttempt},
};
use registry_platform_httputil::client::StaticToken;
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command, sync::Arc, time::Duration};
use wiremock::{matchers::method, Mock, MockServer, ResponseTemplate};

const MEGABYTE: usize = 1_048_576;
const KEY: &str = "synthetic-request-key";
/// Stands in every part of a reply that nobody declared.
const CANARY: &str = "undeclared-canary";

fn configuration(base: &str, bytes: usize) -> ExternalHttpConfig {
    serde_json::from_value(json!({
        "baseUrl": base, "paths": ["report"], "commandPath": "report",
        "responseSchema": {"type": "object", "required": ["status", "body"]},
        "maximumResponseBytes": bytes
    }))
    .unwrap()
}

/// What a service that always sends `body` gets back from a read and from a
/// command, each as the code that ends it, or "taken".
async fn codes(body: String, bytes: usize) -> [String; 2] {
    let server = MockServer::start().await;
    for verb in ["GET", "POST"] {
        Mock::given(method(verb))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body.clone(), "application/json"))
            .mount(&server)
            .await;
    }
    let connection =
        ExternalHttpConnection::new(&configuration(&server.uri(), bytes), None).unwrap();
    [
        connection.get(&json!({"path": "report"}), false).await,
        connection.command(&json!({}), KEY, false).await,
    ]
    .map(|outcome| match outcome {
        CallOutcome::Success(_) => "taken".to_owned(),
        CallOutcome::Refused { code } => format!("refused {code}"),
        CallOutcome::Uncertain { code } => format!("in doubt {code}"),
        _ => "another outcome".to_owned(),
    })
}

fn both(code: &str) -> [String; 2] {
    [format!("refused {code}"), format!("in doubt {code}")]
}

/// A text value of `bytes` in pieces that a value may have.
fn texts(bytes: usize) -> Value {
    json!(vec!["x".repeat(8_000); bytes / 8_000])
}

#[tokio::test]
async fn a_reply_that_fits_is_taken_whole_with_a_higher_limit() {
    let body = json!({"texts": texts(100_000)}).to_string();
    assert_eq!(
        codes(body.clone(), 65_536).await,
        both("external-response-too-large")
    );
    assert_eq!(codes(body, MEGABYTE).await, ["taken", "taken"]);
}

#[tokio::test]
async fn a_reply_that_nobody_cut_must_fit_into_a_value() {
    // Above 131,072 bytes, with few entries.
    let large = json!({"texts": texts(200_000)}).to_string();
    assert_eq!(
        codes(large, MEGABYTE).await,
        both("external-response-too-large")
    );
    // Above 256 entries, with few bytes.
    let rows = json!({"rows": vec![1; 257]}).to_string();
    assert_eq!(
        codes(rows, MEGABYTE).await,
        both("external-response-too-complex")
    );
}

#[tokio::test]
async fn a_reply_that_grows_in_memory_is_stopped_while_it_is_read() {
    let tiny = format!("[{}]", vec![r#"{"":0}"#; 140_000].join(","));
    assert!(tiny.len() <= MEGABYTE);
    assert_eq!(
        codes(tiny, MEGABYTE).await,
        both("external-response-too-complex")
    );
    let deep = format!("{}{}", "[".repeat(40), "]".repeat(40));
    assert_eq!(
        codes(deep, MEGABYTE).await,
        both("external-response-too-complex")
    );
}

/// A receipt goes to a person, outside the lanes and without a schema. So its
/// limit does not follow the setting.
#[tokio::test]
async fn a_receipt_never_gets_more_than_65_536_bytes() {
    let server = MockServer::start().await;
    let config: ServiceFunctionConfig = serde_json::from_value(json!({
        "baseUrl": server.uri(), "function": "make-draft",
        "hostKeyRef": "secret:env/HOST_KEY", "responseSchema": {"type": "object"},
        "maximumResponseBytes": MEGABYTE
    }))
    .unwrap();
    let tokens = Arc::new(StaticToken::new("synthetic-host-key").unwrap());
    let connection = ExternalHttpConnection::service_function(&config, tokens).unwrap();
    for (bytes, taken) in [(65_536, true), (65_537, false)] {
        server.reset().await;
        let body = format!("\"{}\"", "x".repeat(bytes - 2));
        Mock::given(method("GET"))
            .respond_with(ResponseTemplate::new(200).set_body_raw(body, "application/json"))
            .mount(&server)
            .await;
        let attempt = FunctionAttempt {
            run_id: uuid::Uuid::new_v4(),
            step: "draft",
            number: 1,
            deadline: tokio::time::Instant::now() + Duration::from_secs(10),
        };
        let outcome = connection
            .function_receipt(&[("receipt", "one")], &attempt)
            .await;
        assert_eq!(
            matches!(outcome, CallOutcome::Success(_)),
            taken,
            "{bytes} bytes"
        );
    }
}

/// The check of a schema that refers to itself has no limit in time.
#[test]
fn a_schema_that_refers_to_itself_stays_at_65_536_bytes() {
    let mut config = configuration("https://reports.example.test", 65_536);
    config.response_schema = serde_json::from_value(json!({
        "type": "object",
        "properties": {"body": {"$ref": "#/$defs/node"}},
        "$defs": {"node": {"type": "object", "properties": {"child": {"$ref": "#/$defs/node"}}}}
    }))
    .unwrap();
    config.validate().unwrap();
    config.maximum_response_bytes = 65_537.try_into().unwrap();
    let error = config.validate().unwrap_err();
    assert_eq!(error.field.as_deref(), Some("responseSchema"));
    // The same definition twice is no way back to itself.
    config.response_schema = serde_json::from_value(json!({
        "type": "object",
        "properties": {"a": {"$ref": "#/$defs/leaf"}, "b": {"$ref": "#/$defs/leaf"}},
        "$defs": {"leaf": {"type": "string"}}
    }))
    .unwrap();
    config.validate().unwrap();
}

/// No size of a reply makes room for a `$ref` that leads back to itself with the
/// same value.
#[test]
fn a_reply_has_no_circular_reference() {
    for reference in ["#", "# ", "#/absent"] {
        let mut config = configuration("https://reports.example.test", 65_536);
        config.response_schema =
            serde_json::from_value(json!({"anyOf": [{"type": "object"}, {"$ref": reference}]}))
                .unwrap();
        let found = config.findings("");
        assert_eq!(found.len(), 1, "{reference}");
        assert_eq!(found[0].field.as_deref(), Some("responseSchema"));
        let action = found[0].suggested_action.as_deref().unwrap();
        for named in ["/anyOf/1", "Remove this $ref"] {
            assert!(action.contains(named), "{action}");
        }
        assert!(ExternalHttpConnection::new(&config, None).is_err());
    }
}

/// One slow check would hold up the replies of all outside services. These
/// words get slow with a reply that is made for it.
#[test]
fn a_schema_whose_check_can_be_slow_stays_at_65_536_bytes() {
    let findings = |body: Value, bytes: usize| {
        let mut config = configuration("https://reports.example.test", bytes);
        config.response_schema =
            serde_json::from_value(json!({"type": "object", "properties": {"body": body}}))
                .unwrap();
        config.findings("")
    };
    let mut slow = vec![
        (json!({"type": "array", "uniqueItems": true}), "uniqueItems"),
        (
            json!({"allOf": [{"items": {"uniqueItems": true}}]}),
            "uniqueItems",
        ),
        (json!({"type": "string", "format": "regex"}), "format"),
        (
            json!({"patternProperties": {"^(?!secret)": {}}}),
            "patternProperties",
        ),
        (
            json!({"allOf": [{"patternProperties": {"^x-": {}}}], "unevaluatedProperties": false}),
            "unevaluatedProperties",
        ),
        (
            json!({"items": {"unevaluatedProperties": {"type": "string"}}}),
            "unevaluatedProperties",
        ),
    ];
    for pattern in [
        "^(?=.*[0-9]).+$",
        "^(?!eo:)",
        "(?<=a)b",
        "(?<!a)b",
        r"^(a|b)\1$",
        r"(?<name>a)\k<name>",
        "(?P<name>a)(?P=name)",
        "(?>a+)b",
        "a++b",
        "a{1,3}+b",
        r"\bword",
        "(?x) a",
    ] {
        slow.push((json!({"type": "string", "pattern": pattern}), "pattern"));
    }
    for (body, word) in slow {
        assert!(findings(body.clone(), 65_536).is_empty(), "{body}");
        let found = findings(body.clone(), 65_537);
        assert_eq!(found.len(), 1, "{body}");
        assert_eq!(found[0].field.as_deref(), Some("responseSchema"));
        let action = found[0].suggested_action.as_deref().unwrap();
        assert!(action.contains(word), "{body}: {action}");
        assert!(action.contains("65536"), "{body}: {action}");
    }
    for body in [
        json!({"type": "array", "uniqueItems": false}),
        json!({"type": "string", "format": "date"}),
        json!({"properties": {"pattern": {"type": "string"}, "format": {"type": "string"}}}),
        json!({"patternProperties": {"^x-": {}}}),
        json!({"properties": {"total": {}}, "unevaluatedProperties": true}),
        json!({"type": "string", "pattern": r"^\+?[0-9]{2,4}(?:-\d+)*\+\+$"}),
        json!({"type": "string", "pattern": r"^(?i:[a-z]+?)(?P<year>\d{4})(?<rest>.*)\\1$"}),
    ] {
        assert!(findings(body.clone(), MEGABYTE).is_empty(), "{body}");
    }
}

/// A read whose author declares three fields of a report.
fn read_project() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/project/v1",
        "kind": "CoordinatorProject",
        "project": {"id": "report-total", "version": "1"},
        "types": {
            "report": {
                "type": "object", "additionalProperties": false, "required": ["status", "body"],
                "properties": {
                    "status": {"type": "integer"},
                    "body": {
                        "type": "object", "additionalProperties": false,
                        "required": ["total", "period"],
                        "properties": {
                            "total": {"type": "integer"},
                            "period": {
                                "type": "object", "additionalProperties": false,
                                "required": ["year"],
                                "properties": {"year": {"type": "integer"}}
                            },
                            "remark": {"type": "string", "maxLength": 100}
                        }
                    }
                }
            }
        },
        "operations": {"report": {
            "uses": "external.get/v1", "connection": "reports",
            "responseSchema": {"typeRef": "report"}, "keep": "declared"
        }},
        "workflow": {
            "input": {"operationInput": "report"},
            "deadlineSeconds": 900,
            "start": "read",
            "steps": {
                "read": {"type": "call", "operation": "report", "input": {"type": "input"},
                    "next": "done"},
                "done": {"type": "finish", "outcome": "reported",
                    "output": {"type": "step", "step": "read"}}
            },
            "outcomes": {"reported": {"typeRef": "report"}}
        }
    })
}

/// The same report with 1,000 rows that nobody declared.
fn whole_report() -> Value {
    let rows = (0..1_000)
        .map(|row| json!({"person": format!("{CANARY}-{row}"), "note": "x".repeat(250)}))
        .collect::<Vec<_>>();
    json!({
        "total": 1_000, "period": {"year": 2026, "secret": CANARY},
        "rows": rows, CANARY: true
    })
}

fn write(root: &Path, project: &Value) {
    fs::write(root.join("workflow.yaml"), project.to_string()).unwrap();
}

fn cli(arguments: &[&str]) -> (i32, Value) {
    let output = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json"])
        .args(arguments)
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap();
    let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|_| {
        panic!(
            "a JSON report: {}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    });
    (output.status.code().unwrap(), report)
}

/// The messages of the findings of `check`, with the exit code.
fn check(project: &Value) -> (i32, String) {
    let root = tempfile::tempdir().unwrap();
    write(root.path(), project);
    let (exit, report) = cli(&["check", root.path().to_str().unwrap()]);
    (exit, report["diagnostics"].to_string())
}

#[test]
fn an_author_can_keep_only_what_is_declared() {
    let (exit, findings) = check(&read_project());
    assert_eq!(exit, 0, "{findings}");
}

/// The word enters the identity of an operation only when it is written.
#[test]
fn a_project_without_the_word_keeps_its_digest() {
    let digest = |project: &Value| {
        let root = tempfile::tempdir().unwrap();
        write(root.path(), project);
        Definition::load(root.path()).unwrap()
    };
    let kept = digest(&read_project());
    let mut project = read_project();
    project["operations"]["report"]
        .as_object_mut()
        .unwrap()
        .remove("keep");
    let whole = digest(&project);
    assert_ne!(kept.digest, whole.digest);
    assert!(kept.snapshot().unwrap().contains(r#""keep":"declared""#));
    assert!(!whole.snapshot().unwrap().contains(r#""keep""#));
}

#[test]
fn only_an_outside_reply_can_be_cut() {
    let mut project = read_project();
    project["operations"]["report"]
        .as_object_mut()
        .unwrap()
        .remove("responseSchema");
    project["workflow"]["outcomes"]["reported"] = json!({"operationOutput": "report"});
    let (exit, findings) = check(&project);
    assert_eq!(exit, 1, "nothing is declared: {findings}");
    assert!(findings.contains("/operations/report/keep"), "{findings}");

    let mut project = read_project();
    project["operations"]["message"] = json!({"uses": "messaging.submit-message/v1", "connection": "messages", "keep": "declared"});
    let (exit, findings) = check(&project);
    assert_eq!(exit, 1, "{findings}");
    assert!(findings.contains("/operations/message/keep"), "{findings}");
}

/// With an open word the service would choose the names that stay, and these
/// can be identity numbers. So the list of words is closed.
#[test]
fn each_word_that_leaves_something_open_is_refused_with_its_place() {
    let text = json!({"type": "string"});
    for (word, schema) in [
        (
            "additionalProperties",
            json!({"type": "object", "properties": {}, "additionalProperties": text}),
        ),
        (
            "additionalProperties",
            json!({"type": "object", "properties": {}, "additionalProperties": true}),
        ),
        (
            "patternProperties",
            json!({"type": "object", "properties": {}, "patternProperties": {"^a": text}}),
        ),
        (
            "propertyNames",
            json!({"type": "object", "properties": {}, "propertyNames": text}),
        ),
        (
            "unevaluatedProperties",
            json!({"type": "object", "properties": {}, "unevaluatedProperties": false}),
        ),
        (
            "dependentSchemas",
            json!({"type": "object", "properties": {}, "dependentSchemas": {"a": text}}),
        ),
        (
            "dependentRequired",
            json!({"type": "object", "properties": {}, "dependentRequired": {"a": ["b"]}}),
        ),
        (
            "prefixItems",
            json!({"type": "array", "items": text, "prefixItems": [text]}),
        ),
        (
            "contains",
            json!({"type": "array", "items": text, "contains": text}),
        ),
        (
            "unevaluatedItems",
            json!({"type": "array", "items": text, "unevaluatedItems": false}),
        ),
        ("not", json!({"type": "string", "not": {"const": "a"}})),
        ("if", json!({"type": "string", "if": text, "then": text})),
        ("default", json!({"type": "string", "default": "a"})),
        ("properties", json!({"type": "object"})),
        ("items", json!({"type": "array"})),
        ("type", json!({"title": "Anything"})),
        ("type", json!({})),
        ("true", json!(true)),
        (
            "const",
            json!({"type": "object", "properties": {}, "const": {"a": 1}}),
        ),
        (
            "enum",
            json!({"type": "array", "items": text, "enum": [["a"]]}),
        ),
        (
            "$ref",
            json!({"$ref": "#/$defs/node", "$defs": {"node": {
            "type": "object", "properties": {"child": {"$ref": "#/$defs/node"}}}}}),
        ),
    ] {
        let mut project = read_project();
        project["types"]["report"]["properties"]["body"]["properties"]["remark"] = schema.clone();
        let (exit, findings) = check(&project);
        assert_eq!(exit, 1, "{schema}: {findings}");
        assert!(
            findings.contains("/operations/report/keep") || word == "$ref",
            "{schema}: {findings}"
        );
        assert!(findings.contains(word), "{schema}: {findings}");
        assert!(findings.contains("remark"), "{schema}: {findings}");
    }
}

#[test]
fn the_allowed_words_stay_allowed() {
    let mut project = read_project();
    project["types"]["report"]["properties"]["body"]["properties"]["remark"] = json!({
        "title": "A remark", "description": "Free text",
        "oneOf": [
            {"type": "null"},
            {"type": "string", "enum": ["a", "b"], "minLength": 1, "pattern": "^[ab]$"},
            {"type": "integer", "minimum": 1, "exclusiveMaximum": 9, "multipleOf": 2},
            {"type": "array", "minItems": 1, "maxItems": 3,
                "items": {"type": "string", "format": "date"}},
            {"type": "object", "additionalProperties": false, "minProperties": 1,
                "maxProperties": 2, "required": ["a"], "properties": {"a": {"const": 1, "type": "integer"}}}
        ]
    });
    let (exit, findings) = check(&project);
    assert_eq!(exit, 0, "{findings}");
}

/// Nine steps, each of which could keep 131,072 bytes in the case.
#[test]
fn a_case_keeps_at_most_eight_cut_replies() {
    let steps = |count: usize| {
        let mut project = read_project();
        let steps = project["workflow"]["steps"].as_object_mut().unwrap();
        let read = steps.remove("read").unwrap();
        for number in 0..count {
            let mut step = read.clone();
            step["next"] = if number + 1 == count {
                json!("done")
            } else {
                json!(format!("read-{}", number + 1))
            };
            steps.insert(format!("read-{number}"), step);
        }
        steps["done"]["output"]["step"] = json!("read-0");
        project["workflow"]["start"] = json!("read-0");
        check(&project)
    };
    let (exit, findings) = steps(8);
    assert_eq!(exit, 0, "{findings}");
    let (exit, findings) = steps(9);
    assert_eq!(exit, 1, "{findings}");
    assert!(findings.contains("keep"), "{findings}");
}

/// The worker stops its cut there, so the offline check does the same.
#[test]
fn the_offline_check_refuses_more_declared_values_than_a_value_may_have() {
    let root = tempfile::tempdir().unwrap();
    let mut project = read_project();
    let declared = &mut project["types"]["report"]["properties"]["body"]["properties"];
    declared["rows"] = json!({"type": "array", "items": {"type": "integer"}});
    write(root.path(), &project);
    fs::create_dir(root.path().join("fixtures")).unwrap();
    let body = json!({"total": 1, "period": {"year": 2026}, "rows": vec![1; 5_000]});
    let fixture = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/fixture/v1",
        "kind": "CoordinatorFixture",
        "id": "reported", "admittedAt": "2026-10-27T00:00:00Z",
        "input": {"path": "report"},
        "replies": {"read": [{"type": "success", "value": {"status": 200, "body": body}}]},
        "expect": {
            "path": ["read", "done"], "state": "completed",
            "outcome": {"type": "named", "value": "reported"}
        }
    });
    fs::write(
        root.path().join("fixtures/reported.yaml"),
        fixture.to_string(),
    )
    .unwrap();
    let (exit, report) = cli(&["test", root.path().to_str().unwrap()]);
    assert_eq!(exit, 1, "{report}");
    let text = report.to_string();
    assert!(text.contains("external-response-too-complex"), "{text}");
}

/// The case of the offline check has the whole reply, and the check cuts it
/// like the worker. It names the fields that it leaves out.
#[test]
fn the_offline_check_cuts_a_reply_and_names_what_it_leaves_out() {
    let root = tempfile::tempdir().unwrap();
    write(root.path(), &read_project());
    fs::create_dir(root.path().join("fixtures")).unwrap();
    let mut body = whole_report();
    body["rows"].as_array_mut().unwrap().truncate(300);
    let fixture = json!({
        "apiVersion": "id.registrystack.org/formats/coordinator/fixture/v1",
        "kind": "CoordinatorFixture",
        "id": "reported", "admittedAt": "2026-10-27T00:00:00Z",
        "input": {"path": "report"},
        "replies": {"read": [{"type": "success", "value": {"status": 200, "body": body}}]},
        "expect": {
            "path": ["read", "done"], "state": "completed",
            "outcome": {"type": "named", "value": "reported"},
            "output": {"status": 200, "body": {"total": 1_000, "period": {"year": 2026}}}
        }
    });
    fs::write(
        root.path().join("fixtures/reported.yaml"),
        fixture.to_string(),
    )
    .unwrap();
    let (exit, report) = cli(&["test", root.path().to_str().unwrap()]);
    assert_eq!(exit, 0, "{report}");
    let text = report.to_string();
    for left_out in ["/body/rows", "/body/period/secret"] {
        assert!(text.contains(left_out), "{left_out}: {text}");
    }
}
