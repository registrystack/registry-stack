// SPDX-License-Identifier: Apache-2.0
use chrono::{DateTime, Utc};
use registry_coordinator::{definition::Definition, CoordinatorError};
use serde_json::{json, Value};
use std::{collections::BTreeMap, fs};
use tempfile::TempDir;

const WORKFLOW: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/workflow.yaml");
const PROCEDURE: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/procedure.bpmn");
const SOURCE: &str =
    include_str!("../../../products/coordinator/examples/delayed-follow-up/functions.rhai");
const CANARY: &str = "secret-value-never-render-this";

fn project(workflow: &str, source: &str) -> TempDir {
    let project = tempfile::tempdir().unwrap();
    fs::write(project.path().join("workflow.yaml"), workflow).unwrap();
    if workflow.contains("procedure.bpmn") {
        fs::write(project.path().join("procedure.bpmn"), PROCEDURE).unwrap();
    }
    fs::write(project.path().join("functions.rhai"), source).unwrap();
    project
}
fn load(workflow: &str, source: &str) -> registry_coordinator::Result<Definition> {
    Definition::load(project(workflow, source).path())
}
fn fixture() -> Definition {
    load(WORKFLOW, SOURCE).unwrap()
}
/// The example's wait and read computed by functions rather than references,
/// so a test can replace a function body with the expression it exercises.
fn authored_value(source: &str) -> Value {
    registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(source.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value()
}
fn computed_workflow() -> String {
    let mut workflow = authored_value(WORKFLOW);
    workflow["transforms"]["send-after"] = json!({"runtime":"rhai","source":"functions.rhai","entrypoint":"send_after",
        "inputs":{"input":{"typeRef":"workflow-input"}},"output":{"type":"string","format":"date-time"}});
    workflow["transforms"]["read-request"] = json!({"runtime":"rhai","source":"functions.rhai","entrypoint":"read_request",
        "inputs":{"input":{"typeRef":"workflow-input"}},"output":{"operationInput":"applications-read-record"}});
    workflow["workflow"]["bindings"]["due"]["waitUntil"] =
        json!({"type":"transform","transform":"send-after","inputs":{"input":{"type":"input"}}});
    workflow["workflow"]["bindings"]["read-application"]["input"] =
        json!({"type":"transform","transform":"read-request","inputs":{"input":{"type":"input"}}});
    workflow.to_string()
}
fn computed_source() -> String {
    format!("{SOURCE}\nfn send_after(input) {{ let input = input.input; input.sendAfter }}\nfn read_request(input) {{ let input = input.input; #{{ collection: \"applications\", recordId: input.applicationId }} }}")
}
fn input() -> Value {
    json!({"applicationId": "00000000-0000-4000-8000-000000000001", "sendAfter": "2026-10-10T09:00:00Z"})
}
/// A read-record success that satisfies the operation output contract.
fn record(domain_data: Value) -> Value {
    json!({
        "meta": {"registryId": "applications-registry", "datasetId": "applications",
            "recordTypeId": "application"},
        "data": {"recordId": "00000000-0000-4000-8000-000000000001",
            "revisionId": "revision-1", "domainData": domain_data}
    })
}
fn instant(text: &str) -> DateTime<Utc> {
    text.parse().unwrap()
}
fn refused(result: registry_coordinator::Result<Definition>) -> CoordinatorError {
    match result {
        Ok(_) => panic!("definition must refuse"),
        Err(error) => error,
    }
}

#[test]
fn authored_transforms_use_their_own_vocabulary_but_keep_the_frozen_snapshot_format() {
    let authored = authored_value(WORKFLOW);
    assert!(authored["transforms"]["notice-route"].is_object());
    assert!(authored.get("functions").is_none());
    let definition = fixture();
    let report = definition.explain().unwrap();
    assert!(report["transforms"]["notice-route"].is_object());
    assert!(report.get("functions").is_none());
    let permission = report["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["id"] == "permission")
        .unwrap();
    assert_eq!(permission["mapping"]["transform"], "notice-route");
    assert!(permission["mapping"].get("function").is_none());
    let snapshot = definition.snapshot().unwrap();
    let frozen: Value = serde_json::from_str(&snapshot).unwrap();
    assert!(frozen["workflow"]["functions"]["notice-route"].is_object());
    assert_eq!(
        frozen["workflow"]["steps"]["permission"]["choose"]["function"],
        "notice-route"
    );
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.snapshot().unwrap(), snapshot);
    assert_eq!(restored.digest, definition.digest);
}

#[test]
fn retired_function_declaration_points_to_transforms() {
    let legacy = WORKFLOW.replace("\ntransforms:", "\nfunctions:");
    let error = refused(load(&legacy, SOURCE));
    assert!(error.diagnostics.iter().any(|diagnostic| {
        diagnostic.path == "/functions" && diagnostic.suggested_action.contains("transforms")
    }));
}

#[test]
fn synthetic_fixture_maps_current_permission_and_receipt() {
    let definition = fixture();
    let input = input();
    let now = instant("2026-10-09T09:00:00Z");
    assert_eq!(
        definition.initial_due(&input, now).unwrap(),
        Some(instant("2026-10-10T09:00:00Z"))
    );
    assert_eq!(
        definition.deadline_at(now).unwrap(),
        instant("2026-11-08T09:00:00Z")
    );
    assert_eq!(
        definition
            .evaluate("read-application", &input, &BTreeMap::new())
            .unwrap(),
        json!({"collection": "applications", "recordId": input["applicationId"]})
    );
    let current_record = record(json!({"noticeAllowed": true, "email": "person@example.invalid"}));
    let mut outputs = BTreeMap::from([("read-application".into(), current_record)]);
    assert_eq!(
        definition.evaluate("permission", &input, &outputs).unwrap(),
        "send"
    );
    let command = definition.evaluate("notify", &input, &outputs).unwrap();
    assert_eq!(command["to"]["email"], "person@example.invalid");
    outputs.insert(
        "notify".into(),
        json!({"id": "00000000-0000-4000-8000-000000000002"}),
    );
    let outcome = definition.evaluate("accepted", &input, &outputs).unwrap();
    definition
        .validate_outcome("message-accepted", &outcome)
        .unwrap();
    outputs.insert(
        "read-application".into(),
        record(json!({"noticeAllowed": false})),
    );
    assert_eq!(
        definition.evaluate("permission", &input, &outputs).unwrap(),
        "skip"
    );
    definition
        .validate_outcome("no-current-permission", &Value::Null)
        .unwrap();
}

#[test]
fn shared_mapping_is_validated_only_for_the_executing_branch() {
    let workflow = json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/project/v1","kind":"CoordinatorProject","project":{"id":"shared-mapping","version":"1"},
        "transforms":{
            "branch":{"runtime":"rhai","source":"functions.rhai","entrypoint":"branch","inputs":{"input":{"type":"object"}},"output":{"type":"string","enum":["number","text"]}},
            "value":{"runtime":"rhai","source":"functions.rhai","entrypoint":"value","inputs":{"input":{"type":"object"}},"output":{}}
        },"workflow":{"input":{"type":"object","required":["choice","value"],"properties":{"choice":{"enum":["number","text"]},"value":{}},"additionalProperties":false},"deadlineSeconds":3600,"start":"select",
            "steps":{
                "select":{"type":"choose","choose":{"type":"transform","transform":"branch","inputs":{"input":{"type":"input"}}},"cases":{"number":"finish-number","text":"finish-text"}},
                "finish-number":{"type":"finish","outcome":"number","output":{"type":"transform","transform":"value","inputs":{"input":{"type":"input"}}}},
                "finish-text":{"type":"finish","outcome":"text","output":{"type":"transform","transform":"value","inputs":{"input":{"type":"input"}}}}
            },"outcomes":{"number":{"type":"integer"},"text":{"type":"string"}}}
    });
    let definition = load(
        &serde_norway::to_string(&workflow).unwrap(),
        "fn branch(args) { args.input.choice } fn value(args) { args.input.value }",
    )
    .unwrap();
    for (choice, value, other) in [
        ("number", json!(42), "text"),
        ("text", json!("accepted"), "number"),
    ] {
        let scenario = serde_json::from_value(json!({
            "name": choice, "admittedAt": "2026-10-09T09:00:00Z",
            "input": {"choice": choice, "value": value}, "replies": {},
            "expect": {"path": ["select", format!("finish-{choice}")],
                "state": "completed", "outcome": choice, "output": value}
        }))
        .unwrap();
        let report = registry_coordinator::scenarios::run(&definition, &scenario).unwrap();
        assert_eq!(report.outcome.as_deref(), Some(choice));
        assert_eq!(report.output, Some(value));

        let wrong_step = format!("finish-{other}");
        let error = definition
            .evaluate(&wrong_step, &scenario.input, &BTreeMap::new())
            .unwrap_err();
        assert_eq!(error.code, "definition.outcome");
        assert_eq!(
            error.field.as_deref(),
            Some(format!("steps.{wrong_step}.output").as_str())
        );
    }
}

#[test]
fn snapshot_restores_exact_functions_after_project_changes_or_removal() {
    let project = project(&computed_workflow(), &computed_source());
    let original = Definition::load(project.path()).unwrap();
    let snapshot = original.snapshot().unwrap();
    fs::write(
        project.path().join("functions.rhai"),
        computed_source().replace("input.sendAfter", "42"),
    )
    .unwrap();
    drop(project);
    let restored = Definition::from_snapshot(&snapshot).unwrap();
    assert_eq!(restored.digest, original.digest);
    assert_eq!(restored.snapshot().unwrap(), snapshot);
    assert_eq!(
        restored
            .initial_due(&input(), instant("2026-10-09T09:00:00Z"))
            .unwrap(),
        Some(instant("2026-10-10T09:00:00Z"))
    );
}

#[test]
fn definition_cache_compiles_each_snapshot_once_within_its_bound() {
    use registry_coordinator::definition::DefinitionCache;
    use std::sync::Arc;

    let original = Arc::new(fixture());
    let snapshot = original.snapshot().unwrap();
    let cache = DefinitionCache::new(2);
    cache.seed(original.clone()).unwrap();
    assert!(Arc::ptr_eq(&cache.get(&snapshot).unwrap(), &original));
    assert!(Arc::ptr_eq(
        &cache.get_by_digest(&original.digest).unwrap(),
        &original
    ));
    assert!(cache.get_by_digest("sha256:absent").is_none());
    assert_eq!(cache.len(), 1);

    let other = load(WORKFLOW, &format!("{SOURCE}\n// second flow\n"))
        .unwrap()
        .snapshot()
        .unwrap();
    let first = cache.get(&other).unwrap();
    assert!(Arc::ptr_eq(&first, &cache.get(&other).unwrap()));
    assert!(Arc::ptr_eq(
        &first,
        &cache.get_by_digest(&first.digest).unwrap()
    ));
    assert_ne!(first.digest, original.digest);
    assert_eq!(cache.len(), 2);

    let refused = cache.get("{}").err().unwrap();
    assert_eq!(
        refused.code,
        Definition::from_snapshot("{}").err().unwrap().code
    );
    assert_eq!(cache.len(), 2, "a refused snapshot is never cached");

    let third = load(WORKFLOW, &format!("{SOURCE}\n// third flow\n"))
        .unwrap()
        .snapshot()
        .unwrap();
    let third_def = cache.get(&third).unwrap();
    assert_eq!(cache.len(), 1, "a full cache starts again from empty");
    assert!(cache.get_by_digest(&original.digest).is_none());
    assert!(Arc::ptr_eq(
        &cache.get_by_digest(&third_def.digest).unwrap(),
        &third_def
    ));
    assert!(!Arc::ptr_eq(&cache.get(&snapshot).unwrap(), &original));
}

#[test]
fn digest_pins_plan_schema_and_exact_function_bytes() {
    let baseline = fixture().digest;
    assert_ne!(
        baseline,
        load(WORKFLOW, &format!("{SOURCE}\n// extra source bytes\n"))
            .unwrap()
            .digest
    );
    assert_ne!(
        baseline,
        load(
            &WORKFLOW.replace("deadlineSeconds: 2592000", "deadlineSeconds: 2505600"),
            SOURCE
        )
        .unwrap()
        .digest
    );
    let mut changed_schema = authored_value(WORKFLOW);
    changed_schema["workflow"]["outcomes"]["message-accepted"]["properties"]["messageId"]
        .as_object_mut()
        .unwrap()
        .remove("format");
    assert_ne!(
        baseline,
        load(&changed_schema.to_string(), SOURCE).unwrap().digest
    );
    assert_eq!(
        baseline,
        load(&format!("# cosmetic workflow comment\n{WORKFLOW}"), SOURCE)
            .unwrap()
            .digest
    );
}

#[test]
fn bad_graphs_and_whole_value_references_refuse() {
    let base = authored_value(WORKFLOW);
    let bpmn_without_diagram = format!(
        "{}</bpmn:definitions>\n",
        PROCEDURE
            .split("  <bpmndi:BPMNDiagram")
            .next()
            .expect("procedure.bpmn has a BPMNDiagram section")
    );
    for (from, to) in [
        (
            "sourceRef=\"due\" targetRef=\"read-application\"",
            "sourceRef=\"due\" targetRef=\"due\"",
        ),
        (
            "sourceRef=\"due\" targetRef=\"read-application\"",
            "sourceRef=\"due\" targetRef=\"missing\"",
        ),
        (
            "sourceRef=\"Start\" targetRef=\"due\"",
            "sourceRef=\"Start\" targetRef=\"missing\"",
        ),
        (
            "sourceRef=\"due\" targetRef=\"read-application\"",
            "sourceRef=\"due\" targetRef=\"permission\"",
        ),
    ] {
        let root = project(WORKFLOW, SOURCE);
        fs::write(
            root.path().join("procedure.bpmn"),
            bpmn_without_diagram.replacen(from, to, 1),
        )
        .unwrap();
        refused(Definition::load(root.path()));
    }
    let root = project(WORKFLOW, SOURCE);
    fs::write(
        root.path().join("procedure.bpmn"),
        bpmn_without_diagram
            .replacen("      <bpmn:outgoing>Flow_send</bpmn:outgoing>\n", "", 1)
            .replacen("      <bpmn:outgoing>Flow_skip</bpmn:outgoing>\n", "", 1)
            .replacen(
                "    <bpmn:sequenceFlow id=\"Flow_send\" sourceRef=\"permission\" targetRef=\"notify\" name=\"send\">\n      <bpmn:conditionExpression>send</bpmn:conditionExpression>\n    </bpmn:sequenceFlow>\n",
                "",
                1,
            )
            .replacen(
                "    <bpmn:sequenceFlow id=\"Flow_skip\" sourceRef=\"permission\" targetRef=\"skipped\" name=\"skip\">\n      <bpmn:conditionExpression>skip</bpmn:conditionExpression>\n    </bpmn:sequenceFlow>\n",
                "",
                1,
            ),
    )
    .unwrap();
    refused(Definition::load(root.path()));
    for (pointer, value) in [
        (
            "/workflow/bindings/permission/choose/inputs/record/step",
            json!("read-application.output.data"),
        ),
        (
            "/workflow/bindings/permission/choose/inputs/record/step",
            json!("notify"),
        ),
        (
            "/workflow/bindings/read-application/operation",
            json!("notices-submit-message"),
        ),
        (
            "/workflow/bindings/read-application/operation",
            json!("arbitrary-http"),
        ),
        ("/workflow/deadlineSeconds", json!("é")),
        (
            "/transforms/notice-route/source",
            json!("../functions.rhai"),
        ),
        ("/workflow/deadlineSeconds", json!("${DEADLINE}")),
    ] {
        let mut workflow = base.clone();
        *workflow.pointer_mut(pointer).unwrap() = value;
        refused(load(&workflow.to_string(), SOURCE));
    }
    let mut unknown = base.clone();
    unknown["unknown"] = json!(true);
    refused(load(&unknown.to_string(), SOURCE));
    refused(load(
        &base.to_string().replacen("{", "{\"project\":{},", 1),
        SOURCE,
    ));
    let mut joined = base;
    joined["workflow"]["bindings"]
        .as_object_mut()
        .unwrap()
        .remove("skipped");
    joined["workflow"]["outcomes"]
        .as_object_mut()
        .unwrap()
        .remove("no-current-permission");
    let joined_root = project(&joined.to_string(), SOURCE);
    fs::write(
        joined_root.path().join("procedure.bpmn"),
        bpmn_without_diagram
            .replacen(
                "    <bpmn:endEvent id=\"skipped\" name=\"No current permission\">\n      <bpmn:incoming>Flow_skip</bpmn:incoming>\n    </bpmn:endEvent>\n",
                "",
                1,
            )
            .replacen(
                "<bpmn:incoming>Flow_4</bpmn:incoming>",
                "<bpmn:incoming>Flow_4</bpmn:incoming>\n      <bpmn:incoming>Flow_skip</bpmn:incoming>",
                1,
            )
            .replacen(
                "sourceRef=\"permission\" targetRef=\"skipped\"",
                "sourceRef=\"permission\" targetRef=\"accepted\"",
                1,
            ),
    )
    .unwrap();
    assert_eq!(
        refused(Definition::load(joined_root.path())).code,
        "coordinator.mapping.dominance"
    );
}

#[test]
fn function_name_arity_and_disabled_language_refuse() {
    let (workflow, source) = (computed_workflow(), computed_source());
    for source in [
        source.replace("fn send_after(input)", "fn other(input)"),
        source.replace("fn send_after(input)", "fn send_after(input, extra)"),
        format!("{source}\nfn send_after(x, y) {{ x }}"),
        source.replace("input.sendAfter", "eval(\"42\")"),
        source.replace("input.sendAfter", "import \"external\"; input.sendAfter"),
    ] {
        refused(load(&workflow, &source));
    }
    refused(load(WORKFLOW, &" ".repeat(65_537)));
}

#[test]
fn branch_timestamp_schema_and_missing_values_refuse_without_values() {
    let definition = load(
        WORKFLOW,
        &SOURCE.replace(
            "if record.data.domainData.noticeAllowed { \"send\" } else { \"skip\" }",
            &format!("\"{CANARY}\""),
        ),
    )
    .unwrap();
    let outputs = BTreeMap::from([(
        "read-application".into(),
        record(json!({"noticeAllowed":true})),
    )]);
    let error = definition
        .evaluate("permission", &input(), &outputs)
        .unwrap_err();
    assert_eq!(error.code, "transform.output");
    assert!(!error.to_string().contains(CANARY));
    let definition = fixture();
    assert_eq!(
        definition
            .evaluate("notify", &input(), &BTreeMap::new())
            .unwrap_err()
            .code,
        "mapping.missing-output"
    );
    let outputs = BTreeMap::from([("notify".into(), json!({"id": CANARY}))]);
    let error = definition
        .evaluate("accepted", &input(), &outputs)
        .unwrap_err();
    assert_eq!(error.code, "definition.outcome");
    assert!(!error.to_string().contains(CANARY));
    assert!(definition
        .validate_input(&json!({"applicationId": CANARY, "sendAfter": CANARY}))
        .is_err());
    assert!(definition.validate_input(&json!({"applicationId": input()["applicationId"], "sendAfter": "2026-10-10T09:00:00Z", "extra": CANARY})).is_err());
    let bad_due = load(
        &computed_workflow(),
        &computed_source().replace("input.sendAfter", "42"),
    )
    .unwrap();
    assert_eq!(
        bad_due
            .initial_due(&input(), instant("2026-10-09T09:00:00Z"))
            .unwrap_err()
            .code,
        "transform.output"
    );
}

#[test]
fn pure_profile_has_no_clock_sleep_or_io_and_limits_computation() {
    let (workflow, source) = (computed_workflow(), computed_source());
    // The profile has no clock, sleep or file access: a call to one is
    // refused when the project loads, before any Function runs.
    for expression in ["sleep(0)", "timestamp()", "read_file(\"anything\")"] {
        let error = refused(load(
            &workflow,
            &source.replace("input.sendAfter", expression),
        ));
        assert_eq!(
            error.code, "coordinator.transform.unknown-call",
            "{expression}"
        );
    }
    for expression in [
        "let n = 0; loop { n += 1; }",
        "let items = []; for n in 0..300 { items.push(n); } items",
        "let s = \"abcdefghijklmnop\"; for n in 0..2000 { s += \"abcdefghijklmnop\"; } s",
    ] {
        let definition = load(&workflow, &source.replace("input.sendAfter", expression)).unwrap();
        assert_eq!(
            definition
                .evaluate("due", &input(), &BTreeMap::new())
                .unwrap_err()
                .code,
            "transform.resource-limit"
        );
    }
    let definition = load(
        &workflow,
        &source.replace("input.sendAfter", &format!("throw \"{CANARY}\"")),
    )
    .unwrap();
    let error = definition
        .evaluate("due", &input(), &BTreeMap::new())
        .unwrap_err();
    assert!(!error.to_string().contains(CANARY));
}

/// 0.45.0 wrote `title` on a project's presentation and on a function; the
/// snapshot reader refuses both rather than reading them as a label.
#[test]
fn a_snapshot_sealed_with_a_title_is_refused_not_reinterpreted() {
    let snapshot = fixture().snapshot().unwrap();
    let original: Value = serde_json::from_str(&snapshot).unwrap();
    let function = original["workflow"]["functions"]
        .as_object()
        .and_then(|functions| functions.keys().next().cloned())
        .expect("the fixture declares a function");
    for pointer in [
        "/workflow/presentation/title".to_owned(),
        format!("/workflow/functions/{function}/title"),
    ] {
        let mut value = original.clone();
        let (parent, member) = pointer.rsplit_once('/').unwrap();
        value
            .pointer_mut(parent)
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("{parent} is an object in the snapshot"))
            .insert(member.to_owned(), json!("Readable"));
        assert_eq!(
            refused(Definition::from_snapshot(&value.to_string())).code,
            "definition.snapshot",
            "{pointer}"
        );
    }
}

#[test]
fn snapshots_refuse_unsupported_abi_duplicate_fields_and_mutation() {
    let mut definition = fixture();
    let snapshot = definition.snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    assert_eq!(
        value["schemaAbi"],
        "coordinator/jsonschema-0.18/draft202012/formats-asserted+uuid+numeric-widths/v2"
    );
    value["schemaAbi"] = json!("coordinator/jsonschema-0.18/draft202012/formats-asserted+uuid/v1");
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
    value = serde_json::from_str(&snapshot).unwrap();
    value["interpreterAbi"] = json!("unknown");
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
    value = serde_json::from_str(&snapshot).unwrap();
    value["workflow"]["steps"]["due"]["next"] = json!("due");
    refused(Definition::from_snapshot(&value.to_string()));
    refused(Definition::from_snapshot(&snapshot.replacen(
        "{",
        "{\"source\":\"\",",
        1,
    )));
    definition.workflow.deadline = Some("1d".into());
    assert_eq!(
        definition.snapshot().unwrap_err().code,
        "definition.changed"
    );
    assert_eq!(
        definition.validate_input(&input()).unwrap_err().code,
        "definition.changed"
    );
}

#[test]
fn snapshot_restore_refuses_retired_rhai_1_26_1_interpreter() {
    let snapshot = fixture().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    value["interpreterAbi"] = json!(
        "coordinator/pure-rhai-1.26.1/v1;named-input-object;raw-arithmetic-logic-string-array-map-iterator-instant;ops=100000;calls=32;expr=64;string=16384;array=256;map=256;source=65536;json=131072;depth=32"
    );
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
}

#[test]
fn snapshot_restore_refuses_the_v1_interpreter_that_lacked_the_string_and_number_helpers() {
    let snapshot = fixture().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    assert!(value["interpreterAbi"]
        .as_str()
        .unwrap()
        .starts_with("coordinator/pure-rhai-1.27.0/v4;"));
    value["interpreterAbi"] = json!(
        "coordinator/pure-rhai-1.27.0/v1;named-input-object;raw-arithmetic-logic-string-array-map-iterator-instant;ops=100000;calls=32;expr=64;string=16384;array=256;map=256;source=65536;json=131072;depth=32"
    );
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
}

#[test]
fn snapshot_restore_refuses_the_v2_interpreter_that_allowed_curry() {
    let snapshot = fixture().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    value["interpreterAbi"] = json!(
        "coordinator/pure-rhai-1.27.0/v2;named-input-object;raw-arithmetic-logic-string-more-string-deterministic-math-array-map-iterator-instant;ops=100000;calls=32;expr=64;string=16384;array=256;map=256;source=65536;json=131072;depth=32"
    );
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
}

#[test]
fn snapshot_restore_refuses_the_v3_interpreter_that_used_host_pow() {
    let snapshot = fixture().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    let current = value["interpreterAbi"].as_str().unwrap();
    assert!(
        current.starts_with("coordinator/pure-rhai-1.27.0/v4;"),
        "{current}"
    );
    assert!(
        current.contains("deterministic-math-pow-int-binary"),
        "{current}"
    );
    value["interpreterAbi"] = json!(
        "coordinator/pure-rhai-1.27.0/v3;named-input-object;raw-arithmetic-logic-string-more-string-deterministic-math-array-map-iterator-instant;ops=100000;calls=32;expr=64;string=16384;array=256;map=256;source=65536;json=131072;depth=32"
    );
    assert_eq!(
        refused(Definition::from_snapshot(&value.to_string())).code,
        "definition.abi"
    );
}

fn canonical(value: &Value) -> String {
    String::from_utf8(registry_platform_canonical_json::canonicalize_json(value).unwrap()).unwrap()
}

#[test]
fn snapshots_refuse_the_previous_review_submission_contract() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/standalone-review");
    let current = Definition::load(&project).unwrap().snapshot().unwrap();
    assert!(Definition::from_snapshot(&current).is_ok());

    let mut prior: Value = serde_json::from_str(&current).unwrap();
    let review_submission = prior["operationIdentities"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|identity| identity["id"] == "casework.submit-review-request/v1")
        .unwrap();
    review_submission["version"] = json!(1);

    assert_eq!(
        refused(Definition::from_snapshot(&canonical(&prior))).code,
        "definition.abi",
    );
    assert!(Definition::from_snapshot(&fixture().snapshot().unwrap()).is_ok());
}

#[test]
fn snapshots_refuse_missing_changed_extra_or_reordered_operation_contracts() {
    let original: Value = serde_json::from_str(&fixture().snapshot().unwrap()).unwrap();
    assert_eq!(original["operationIdentities"].as_array().unwrap().len(), 2);
    assert_eq!(
        Definition::from_snapshot(&canonical(&original))
            .unwrap()
            .snapshot()
            .unwrap(),
        canonical(&original)
    );
    for field in [
        "version",
        "product",
        "effect",
        "keyRequirement",
        "recovery",
        "readReceipt",
        "requiresPreparation",
    ] {
        let mut changed = original.clone();
        changed["operationIdentities"][0][field] = match field {
            "version" => json!(2),
            "product" => json!("messaging"),
            "effect" => json!("mutation"),
            "keyRequirement" => json!("required"),
            "recovery" => json!("same-command"),
            _ => json!(true),
        };
        assert!(
            Definition::from_snapshot(&canonical(&changed)).is_err(),
            "{field}"
        );
    }
    let mut changed = original.clone();
    changed
        .as_object_mut()
        .unwrap()
        .remove("operationIdentities");
    assert!(Definition::from_snapshot(&canonical(&changed)).is_err());
    let mut changed = original.clone();
    let extra = changed["operationIdentities"][0].clone();
    changed["operationIdentities"]
        .as_array_mut()
        .unwrap()
        .push(extra);
    assert!(Definition::from_snapshot(&canonical(&changed)).is_err());
    let mut changed = original.clone();
    changed["operationIdentities"]
        .as_array_mut()
        .unwrap()
        .reverse();
    assert!(Definition::from_snapshot(&canonical(&changed)).is_err());
    for pinned in [true, false] {
        let mut changed = original.clone();
        changed["adapterAbi"] = json!("coordinator/product-operations/v2");
        if !pinned {
            changed
                .as_object_mut()
                .unwrap()
                .remove("operationIdentities");
        }
        assert!(Definition::from_snapshot(&canonical(&changed)).is_err());
    }
}

#[test]
fn remote_schemas_and_non_null_finish_without_mapping_refuse() {
    let mut workflow = authored_value(WORKFLOW);
    workflow["workflow"]["outcomes"]["message-accepted"]["properties"]["messageId"] =
        json!({"$ref":"https://example.invalid/schema"});
    assert_eq!(
        refused(load(&workflow.to_string(), SOURCE)).code,
        "coordinator.definition.schema"
    );
    let mut workflow = authored_value(WORKFLOW);
    workflow["types"]["workflow-input"]["properties"]["applicationId"]["format"] =
        json!("unsupported-format");
    assert_eq!(
        refused(load(&workflow.to_string(), SOURCE)).code,
        "coordinator.definition.schema"
    );
    let mut workflow = authored_value(WORKFLOW);
    workflow["workflow"]["outcomes"]["no-current-permission"] = json!({"type":"string"});
    assert_eq!(
        refused(load(&workflow.to_string(), SOURCE)).code,
        "coordinator.definition.outcome"
    );
}

#[test]
fn resource_limits_include_recursion_input_values_and_non_object_commands() {
    let (workflow, source) = (computed_workflow(), computed_source());
    let recursive =
        format!("{source}\nfn descend(n) {{ if n <= 0 {{ 0 }} else {{ descend(n - 1) }} }}")
            .replace("input.sendAfter", "descend(1000)");
    let definition = load(&workflow, &recursive).unwrap();
    assert_eq!(
        definition
            .evaluate("due", &input(), &BTreeMap::new())
            .unwrap_err()
            .code,
        "transform.resource-limit"
    );
    let definition = fixture();
    let mut excessive = input();
    excessive["sendAfter"] = json!("x".repeat(16385));
    assert_eq!(
        definition.validate_input(&excessive).unwrap_err().code,
        "transform.value-limit"
    );
    let definition = load(
        &workflow,
        &source.replace(
            "#{ collection: \"applications\", recordId: input.applicationId }",
            "42",
        ),
    )
    .unwrap();
    assert_eq!(
        definition
            .evaluate("read-application", &input(), &BTreeMap::new())
            .unwrap_err()
            .code,
        "transform.output"
    );
}

#[test]
fn minimal_finished_workflow_needs_no_mapping_or_timer() {
    let workflow = json!({"apiVersion":"id.registrystack.org/formats/coordinator/project/v1","kind":"CoordinatorProject","project":{"id":"minimal","version":"1"},
        "workflow":{"input":true,"deadlineSeconds":3600,"start":"done","steps":{"done":{"type":"finish","outcome":"done"}},"outcomes":{"done":{"type":"null"}}}}).to_string();
    let definition = load(&workflow, "").unwrap();
    assert_eq!(
        definition
            .initial_due(&Value::Null, instant("2026-10-09T09:00:00Z"))
            .unwrap(),
        None
    );
    assert!(definition.validate_outcome("done", &Value::Null).is_ok());
    assert!(definition
        .evaluate("arbitrary", &Value::Null, &BTreeMap::new())
        .is_err());
    // Unreferenced files are outside this project's named Function asset closure.
    assert_eq!(
        definition.digest,
        load(&workflow, "fn unused(x) { x } fn unused(x,y) { y }")
            .unwrap()
            .digest
    );
}

#[test]
fn authored_workflow_refuses_environment_substitution() {
    let error = refused(load(
        &WORKFLOW.replace(
            "deadlineSeconds: 2592000",
            "deadlineSeconds: ${PRIVATE_DEADLINE}",
        ),
        SOURCE,
    ));
    assert_eq!(error.code, "config.substitution-not-allowed");
    assert_eq!(error.field.as_deref(), Some("/workflow/deadlineSeconds"));
    assert!(error.suggested_action.is_some());
}

#[test]
fn authoring_diagnostics_locate_graph_reference_and_functions_without_runtime_values() {
    let mut unavailable = authored_value(WORKFLOW);
    unavailable["workflow"]["bindings"]["permission"]["choose"]["inputs"]["record"]["step"] =
        json!("notify");
    let error = refused(load(&unavailable.to_string(), SOURCE));
    assert_eq!(
        error.field.as_deref(),
        Some("/workflow/bindings/permission/choose/inputs/record")
    );
    assert!(error
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("before the branch"));
    let (workflow, source) = (computed_workflow(), computed_source());
    let error = refused(load(
        &workflow,
        &source.replace("fn send_after(input)", "fn send_after(input, extra)"),
    ));
    // The step that calls the function is where the mismatch is placed.
    assert_eq!(error.code, "coordinator.transform.definition");
    assert_eq!(
        error.field.as_deref(),
        Some("/transforms/send-after/entrypoint")
    );
    assert!(error.diagnostics[0]
        .source
        .as_ref()
        .unwrap()
        .file
        .ends_with("workflow.yaml"));
    assert!(
        error.message.contains("exactly one parameter")
            || error.message.contains("one named-input object")
    );
    let definition = load(
        &workflow,
        &source.replace("input.sendAfter", &format!("throw \"{CANARY}\"")),
    )
    .unwrap();
    let error = definition
        .evaluate("due", &input(), &BTreeMap::new())
        .unwrap_err();
    assert_eq!(error.field.as_deref(), Some("steps.due.waitUntil"));
    assert!(!error.to_string().contains(CANARY));
}

const UNVERIFIED_SOURCE: (&str, &str) = ("error", "coordinator.acting-for.unverified-source");
const UNSUPPORTED_OPERATION: (&str, &str) =
    ("error", "coordinator.acting-for.unsupported-operation");
const APPROVED_CHECK_RUNTIME: &str =
    include_str!("../../../products/coordinator/examples/approved-record-check/runtime.yaml");

fn check_acting_for(root: &TempDir, expected: &[(&str, &str)]) -> Value {
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(root.path())
        .env_remove("COORDINATOR_TEST_DATABASE_URL")
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&output.stdout).expect("a JSON check report");
    let exit = i32::from(expected.iter().any(|(severity, _)| *severity == "error"));
    assert_eq!(output.status.code(), Some(exit), "{report}");
    let findings: Vec<_> = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["severity"].as_str().unwrap(),
                item["code"].as_str().unwrap(),
            )
        })
        .filter(|(severity, code)| {
            *severity == "error" || (exit == 0 && code.starts_with("coordinator.acting-for."))
        })
        .collect();
    assert_eq!(findings, expected, "{report}");
    report
}

fn party_read(acting_for: Value) -> Value {
    let mut authored = authored_value(WORKFLOW);
    authored["workflow"]["actingFor"] = acting_for;
    authored["workflow"]["bindings"]["read-application"]["as"] = json!("party");
    authored
}

#[test]
fn acting_for_event_source_is_refused_at_check() {
    let authored = party_read(json!({"type":"event"}));
    let report = check_acting_for(
        &project(&authored.to_string(), SOURCE),
        &[UNVERIFIED_SOURCE],
    );
    let error = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["severity"] == "error")
        .unwrap();
    assert_eq!(error["path"], "/workflow/actingFor/type");
    assert_eq!(
        error["suggestedAction"],
        "Set type to starter with party.input, or to context."
    );
}

#[test]
fn acting_for_authored_rejects_previous_source_tag() {
    for (acting_for, expected_code, expected_path) in [
        (
            json!({"source":"starter","party":{"input":"/applicationId"}}),
            "config.missing-key",
            "/workflow/actingFor",
        ),
        (
            json!({"source":"context"}),
            "config.missing-key",
            "/workflow/actingFor",
        ),
        (
            json!({"type":"starter","source":"starter","party":{"input":"/applicationId"}}),
            "config.unknown-key",
            "/workflow/actingFor/source",
        ),
        (
            json!({"type":"context","source":"context"}),
            "config.unknown-key",
            "/workflow/actingFor/source",
        ),
    ] {
        let authored = party_read(acting_for);
        let report = check_acting_for(
            &project(&authored.to_string(), SOURCE),
            &[("error", expected_code)],
        );
        let error = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["severity"] == "error")
            .unwrap();
        assert_eq!(error["path"], expected_path, "{report}");
    }
}

#[test]
fn acting_for_actor_from_input_is_refused_at_check() {
    let authored = party_read(json!({
        "type":"starter", "party":{"input":"/applicationId"}, "actor":{"input":"/applicationId"}
    }));
    check_acting_for(
        &project(&authored.to_string(), SOURCE),
        &[UNVERIFIED_SOURCE],
    );
}

#[test]
fn party_call_without_acting_for_is_refused_at_check() {
    let mut authored = authored_value(WORKFLOW);
    authored["workflow"]["bindings"]["read-application"]["as"] = json!("party");
    check_acting_for(
        &project(&authored.to_string(), SOURCE),
        &[UNVERIFIED_SOURCE],
    );
}

#[test]
fn acting_for_without_a_party_step_is_refused_at_check() {
    for source in [
        json!({"type":"starter","party":{"input":"/applicationId"}}),
        json!({"type":"context"}),
    ] {
        let mut authored = authored_value(WORKFLOW);
        authored["workflow"]["actingFor"] = source;
        let report = check_acting_for(
            &project(&authored.to_string(), SOURCE),
            &[UNVERIFIED_SOURCE],
        );
        let error = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["severity"] == "error")
            .unwrap();
        assert_eq!(error["path"], "/workflow/actingFor");
        assert_eq!(
            error["message"],
            "workflow.actingFor is declared but no step is called as: party, so no register checks the party."
        );
        assert_eq!(
            error["suggestedAction"],
            "Add as: party to the BReg steps that act for the party, or remove workflow.actingFor."
        );
    }
}

#[test]
fn package_refuses_acting_for_without_a_party_step_before_writing() {
    for source in [
        json!({"type":"starter","party":{"input":"/applicationId"}}),
        json!({"type":"context"}),
    ] {
        let mut authored = authored_value(WORKFLOW);
        authored["workflow"]["actingFor"] = source;
        let root = project(&authored.to_string(), SOURCE);
        let output = root.path().join("package");
        let Err(error) = registry_coordinator::deployment::package(root.path(), &output) else {
            panic!("a workflow without a party step must refuse packaging")
        };
        assert!(!output.exists(), "a refused package leaves no directory");
        assert_eq!(error.code, UNVERIFIED_SOURCE.1);
        assert_eq!(error.field.as_deref(), Some("/workflow/actingFor"));
    }
}

#[test]
fn acting_for_calendar_only_workflow_is_refused_at_check() {
    let mut authored = json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/project/v1",
        "kind":"CoordinatorProject",
        "project":{"id":"monthly-report","version":"1"},
        "workflow":{
            "calendarTriggers":{"month-end":{"cron":"5 8 L * *","timezone":"UTC"}},
            "input":{"type":"object","required":["scheduledAt"],"additionalProperties":false,
                "properties":{"scheduledAt":{"type":"string","format":"date-time"}}},
            "deadlineSeconds":3600,"start":"done",
            "steps":{"done":{"type":"finish","outcome":"reported"}},
            "outcomes":{"reported":{"type":"null"}}
        }
    });
    // Only the calendar can start a run. Keep the operator profile for inspection.
    let mut runtime = authored_value(APPROVED_CHECK_RUNTIME);
    let deployment = &mut runtime["deployment"];
    let mut entry = deployment["workflows"]["approved-record-check"].clone();
    entry["startingProfiles"] = json!([]);
    deployment["workflows"] = json!({"monthly-report":entry});
    deployment["authentication"]["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("institution-producer");
    let root = project(&authored.to_string(), "");
    fs::write(root.path().join("runtime.yaml"), runtime.to_string()).unwrap();
    check_acting_for(&root, &[]);
    authored["workflow"]["actingFor"] = json!({"type":"context"});
    fs::write(root.path().join("workflow.yaml"), authored.to_string()).unwrap();
    let report = check_acting_for(&root, &[UNVERIFIED_SOURCE, UNVERIFIED_SOURCE]);
    assert_eq!(report["diagnostics"][0]["path"], "/workflow/actingFor");
    assert_eq!(
        report["diagnostics"][1]["path"],
        "/deployment/workflows/monthly-report/startingProfiles"
    );
}

#[test]
fn acting_for_refuses_messaging_and_service_function_calls() {
    let mut notice = authored_value(WORKFLOW);
    notice["workflow"]["actingFor"] = json!({"type":"context"});
    notice["workflow"]["bindings"]["notify"]["as"] = json!("party");
    check_acting_for(
        &project(&notice.to_string(), SOURCE),
        &[UNSUPPORTED_OPERATION],
    );

    let mut function = authored_value(include_str!("fixtures/service-function/workflow.yaml"));
    function["workflow"]["actingFor"] = json!({"type":"context"});
    function["workflow"]["steps"]["draft"]["as"] = json!("party");
    let source = include_str!("fixtures/service-function/functions.rhai");
    check_acting_for(
        &project(&function.to_string(), source),
        &[UNSUPPORTED_OPERATION],
    );
}

#[test]
fn acting_for_allows_lookup_but_refuses_read_record_v2() {
    let mut authored = authored_value(include_str!(
        "../../../products/coordinator/examples/record-lookup/workflow.yaml"
    ));
    authored["workflow"]["actingFor"] = json!({"type":"context"});
    authored["workflow"]["bindings"]["lookup"]["as"] = json!("party");
    authored["operations"]["read-registrant"]["connection"] = json!("service-register");
    let root = project(&authored.to_string(), "");
    fs::write(
        root.path().join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/record-lookup/procedure.bpmn"),
    )
    .unwrap();
    check_acting_for(&root, &[]);
    authored["workflow"]["bindings"]["read"]["as"] = json!("party");
    fs::write(root.path().join("workflow.yaml"), authored.to_string()).unwrap();
    check_acting_for(&root, &[UNSUPPORTED_OPERATION]);
}

#[test]
fn acting_for_refuses_a_task_granted_breg_read() {
    let mut authored = authored_value(include_str!(
        "../../../products/coordinator/examples/approved-record-check/workflow.yaml"
    ));
    let root = project(&authored.to_string(), "");
    fs::write(
        root.path().join("procedure.bpmn"),
        include_str!("../../../products/coordinator/examples/approved-record-check/procedure.bpmn"),
    )
    .unwrap();
    fs::write(root.path().join("runtime.yaml"), APPROVED_CHECK_RUNTIME).unwrap();
    check_acting_for(&root, &[]);
    authored["workflow"]["actingFor"] = json!({"type":"starter","party":{"input":"/recordId"}});
    authored["workflow"]["bindings"]["read"]["as"] = json!("party");
    fs::write(root.path().join("workflow.yaml"), authored.to_string()).unwrap();
    check_acting_for(&root, &[UNSUPPORTED_OPERATION]);
}

#[test]
fn acting_for_starter_and_context_allow_a_routed_party_read() {
    let routed_bpmn = format!(
        "{}</bpmn:definitions>\n",
        PROCEDURE
            .split("  <bpmndi:BPMNDiagram")
            .next()
            .expect("procedure.bpmn has a BPMNDiagram section")
    )
    .replacen(
        "  <bpmn:process id=\"delayed-follow-up\"",
        "  <bpmn:error id=\"Refusal\" errorCode=\"declared-refusal\"/>\n  <bpmn:process id=\"delayed-follow-up\"",
        1,
    )
    .replacen(
        "    <bpmn:exclusiveGateway id=\"permission\"",
        "    <bpmn:boundaryEvent id=\"Refused\" attachedToRef=\"read-application\" cancelActivity=\"true\">\n      <bpmn:outgoing>Flow_refused</bpmn:outgoing>\n      <bpmn:errorEventDefinition errorRef=\"Refusal\"/>\n    </bpmn:boundaryEvent>\n    <bpmn:exclusiveGateway id=\"permission\"",
        1,
    )
    .replacen(
        "<bpmn:incoming>Flow_skip</bpmn:incoming>",
        "<bpmn:incoming>Flow_skip</bpmn:incoming>\n      <bpmn:incoming>Flow_refused</bpmn:incoming>",
        1,
    )
    .replacen(
        "  </bpmn:process>",
        "    <bpmn:sequenceFlow id=\"Flow_refused\" sourceRef=\"Refused\" targetRef=\"skipped\"/>\n  </bpmn:process>",
        1,
    );
    for source in [
        json!({"type":"starter","party":{"input":"/applicationId"}}),
        json!({"type":"context"}),
    ] {
        let authored = party_read(source);
        let root = project(&authored.to_string(), SOURCE);
        fs::write(root.path().join("procedure.bpmn"), &routed_bpmn).unwrap();
        check_acting_for(&root, &[]);
    }
}

#[test]
fn acting_for_not_held_without_a_route_warns() {
    let authored = party_read(json!({"type":"context"}));
    check_acting_for(
        &project(&authored.to_string(), SOURCE),
        &[("warning", "coordinator.acting-for.not-held-unrouted")],
    );
}

#[test]
fn effect_before_the_first_party_step_warns() {
    let confirm_bpmn = format!(
        "{}</bpmn:definitions>\n",
        PROCEDURE
            .split("  <bpmndi:BPMNDiagram")
            .next()
            .expect("procedure.bpmn has a BPMNDiagram section")
    )
    .replacen(
        "  <bpmn:process id=\"delayed-follow-up\"",
        "  <bpmn:error id=\"Refusal\" errorCode=\"declared-refusal\"/>\n  <bpmn:process id=\"delayed-follow-up\"",
        1,
    )
    .replacen(
        "    <bpmn:endEvent id=\"accepted\"",
        "    <bpmn:serviceTask id=\"confirm\" name=\"Confirm\">\n      <bpmn:incoming>Flow_4</bpmn:incoming>\n      <bpmn:outgoing>Flow_confirm</bpmn:outgoing>\n    </bpmn:serviceTask>\n    <bpmn:boundaryEvent id=\"Refused\" attachedToRef=\"confirm\" cancelActivity=\"true\">\n      <bpmn:outgoing>Flow_refused</bpmn:outgoing>\n      <bpmn:errorEventDefinition errorRef=\"Refusal\"/>\n    </bpmn:boundaryEvent>\n    <bpmn:endEvent id=\"accepted\"",
        1,
    )
    .replacen(
        "<bpmn:incoming>Flow_4</bpmn:incoming>\n    </bpmn:endEvent>",
        "<bpmn:incoming>Flow_confirm</bpmn:incoming>\n    </bpmn:endEvent>",
        1,
    )
    .replacen(
        "<bpmn:incoming>Flow_skip</bpmn:incoming>",
        "<bpmn:incoming>Flow_skip</bpmn:incoming>\n      <bpmn:incoming>Flow_refused</bpmn:incoming>",
        1,
    )
    .replacen(
        "sourceRef=\"notify\" targetRef=\"accepted\"",
        "sourceRef=\"notify\" targetRef=\"confirm\"",
        1,
    )
    .replacen(
        "  </bpmn:process>",
        "    <bpmn:sequenceFlow id=\"Flow_confirm\" sourceRef=\"confirm\" targetRef=\"accepted\"/>\n    <bpmn:sequenceFlow id=\"Flow_refused\" sourceRef=\"Refused\" targetRef=\"skipped\"/>\n  </bpmn:process>",
        1,
    );
    for source in [
        json!({"type":"starter","party":{"input":"/applicationId"}}),
        json!({"type":"context"}),
    ] {
        let mut authored = party_read(source);
        authored["operations"]["party-read"] =
            json!({"uses":"breg.read-record/v1", "connection":"party-register"});
        let bindings = &mut authored["workflow"]["bindings"];
        // The party read sorts before notify but runs after it on the send branch.
        bindings["confirm"] = bindings["read-application"].clone();
        bindings["confirm"]["operation"] = json!("party-read");
        bindings["read-application"]["as"] = json!("service");
        let root = project(&authored.to_string(), SOURCE);
        fs::write(root.path().join("procedure.bpmn"), &confirm_bpmn).unwrap();
        check_acting_for(
            &root,
            &[("warning", "coordinator.acting-for.effect-before-check")],
        );
    }
}

#[test]
fn deferred_appointment_graph_preserves_grant_and_maps_product_contracts() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/deferred-appointment");
    let definition = Definition::load(&root).unwrap();
    let input = json!({"applicationId":"00000000-0000-4000-8000-000000000001",
        "bookAfter":"2026-10-09T09:16:00Z","searchStart":"2026-10-10T10:00:00Z",
        "searchEnd":"2026-10-10T11:00:00Z","grant":{"id":"00000000-0000-4000-8000-000000000003","expiresAt":1791620000}});
    definition.validate_input(&input).unwrap();
    let mut outputs = BTreeMap::from([
        (
            "read-application".into(),
            record(json!({"appointmentAllowed":true,"email":"person@example.invalid"})),
        ),
        (
            "metadata".into(),
            json!({"schedulingId":"appointments","policyRevision":7,"policyDigest":"sha256:policy"}),
        ),
        (
            "availability".into(),
            json!({"items":[{"kind":"slot","start":"2026-10-10T10:00:00Z","end":"2026-10-10T10:30:00Z","free":1}],"nextCursor":null}),
        ),
    ]);
    assert_eq!(
        definition
            .evaluate("eligibility", &input, &outputs)
            .unwrap(),
        json!("book")
    );
    assert_eq!(
        definition.evaluate("capacity", &input, &outputs).unwrap(),
        json!("available")
    );
    let booking = definition.evaluate("book", &input, &outputs).unwrap();
    assert_eq!(booking["grant"], input["grant"]);
    assert_eq!(booking["appointment"]["admission"]["policyRevision"], 7);
    assert_eq!(
        booking["appointment"]["admission"]["start"],
        "2026-10-10T10:00:00Z"
    );
    let _: registry_scheduling_client::CreateAppointmentRequest =
        serde_json::from_value(booking["appointment"].clone()).unwrap();
    let scenarios = registry_coordinator::scenarios::load(&root.join("fixtures")).unwrap();
    let registry_coordinator::scenarios::Reply::Success { success: booked } =
        &scenarios.cases[0].replies["book"][0]
    else {
        panic!("the fixture books an appointment");
    };
    outputs.insert("book".into(), booked.clone());
    let notice = definition.evaluate("notify", &input, &outputs).unwrap();
    let _: registry_messaging_client::SubmitMessageRequest =
        serde_json::from_value(notice).unwrap();
    outputs.insert(
        "notify".into(),
        json!({"id":"00000000-0000-4000-8000-000000000002"}),
    );
    assert_eq!(
        definition.evaluate("accepted", &input, &outputs).unwrap(),
        json!({"appointmentId":"appointment-one","messageId":"00000000-0000-4000-8000-000000000002"})
    );
    outputs.insert("availability".into(), json!({"items":[],"nextCursor":null}));
    assert_eq!(
        definition.evaluate("capacity", &input, &outputs).unwrap(),
        json!("unavailable")
    );
}

#[test]
fn executable_scenarios_follow_real_graph_functions_and_frozen_commands() {
    for name in ["delayed-follow-up", "deferred-appointment"] {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join(format!("../../products/coordinator/examples/{name}"));
        let definition = Definition::load(&root).unwrap();
        let scenarios = registry_coordinator::scenarios::load(&root.join("fixtures")).unwrap();
        let reports = registry_coordinator::scenarios::check(&definition, &scenarios).unwrap();
        assert!(reports.iter().any(|report| report.elapsed_seconds == 960));
        assert!(reports.iter().any(|report| report.state == "uncertain"));
        assert!(reports
            .iter()
            .any(|report| report.call_attempts.values().any(|count| *count == 2)));
        let restored = Definition::from_snapshot(&definition.snapshot().unwrap()).unwrap();
        let repeat = registry_coordinator::scenarios::check(&restored, &scenarios).unwrap();
        assert_eq!(
            serde_json::to_value(reports).unwrap(),
            serde_json::to_value(repeat).unwrap()
        );
    }
}

#[test]
fn scenario_waits_expire_at_the_workflow_deadline_without_executing_next_steps() {
    let definition = load(
        &WORKFLOW.replace("deadlineSeconds: 2592000", "deadlineSeconds: 3600"),
        SOURCE,
    )
    .unwrap();
    for (name, due, elapsed, expired) in [
        ("past-due", "2026-10-09T08:00:00Z", 0, false),
        ("before-deadline", "2026-10-09T09:30:00Z", 1800, false),
        ("at-deadline", "2026-10-09T10:00:00Z", 3600, true),
        ("after-deadline", "2026-10-09T12:00:00Z", 3600, true),
    ] {
        let mut value = input();
        value["sendAfter"] = json!(due);
        let mut scenario: registry_coordinator::scenarios::Scenario =
            serde_json::from_value(json!({
                "name": name, "admittedAt": "2026-10-09T09:00:00Z",
                "input": value,
                "replies": if expired { json!({}) } else { json!({
                    "read-application": [{"success": record(json!({"noticeAllowed": false}))}]
                }) },
                "expect": if expired { json!({
                    "path": ["due"], "state": "deadline-exceeded", "elapsedSeconds": elapsed
                }) } else { json!({
                    "path": ["due", "read-application", "permission", "skipped"],
                    "state": "completed", "outcome": "no-current-permission", "elapsedSeconds": elapsed
                }) }
            }))
            .unwrap();
        let report = registry_coordinator::scenarios::run(&definition, &scenario).unwrap();
        assert_eq!(report.elapsed_seconds, elapsed, "{name}");
        assert_eq!(report.frozen_commands, 0, "{name}");
        if expired {
            assert!(report.call_attempts.is_empty(), "{name}");
            assert!(report.outcome.is_none(), "{name}");
            assert!(report.output.is_none(), "{name}");
        } else {
            assert_eq!(report.call_attempts["read-application"], 1, "{name}");
        }
        if name == "after-deadline" {
            scenario.expect.elapsed_seconds = Some(10_800);
            assert_eq!(
                registry_coordinator::scenarios::run(&definition, &scenario)
                    .err()
                    .unwrap()
                    .code,
                "scenario.expectation"
            );
        }
    }
}

#[test]
fn scenario_past_due_wait_does_not_rewind_an_advanced_clock() {
    let mut workflow = authored_value(WORKFLOW);
    workflow["workflow"]["deadlineSeconds"] = json!(3600);
    workflow["workflow"]["bindings"]["earlier"] = json!({
        "type": "wait-until", "waitUntil": {"type": "literal", "value":"2026-10-09T09:10:00Z"}
    });
    let earlier_bpmn = format!(
        "{}</bpmn:definitions>\n",
        PROCEDURE
            .split("  <bpmndi:BPMNDiagram")
            .next()
            .expect("procedure.bpmn has a BPMNDiagram section")
    )
    .replacen(
        "    <bpmn:serviceTask id=\"read-application\"",
        "    <bpmn:intermediateCatchEvent id=\"earlier\">\n      <bpmn:incoming>Flow_2</bpmn:incoming>\n      <bpmn:outgoing>Flow_earlier</bpmn:outgoing>\n      <bpmn:timerEventDefinition><bpmn:timeDate>waitUntil</bpmn:timeDate></bpmn:timerEventDefinition>\n    </bpmn:intermediateCatchEvent>\n    <bpmn:serviceTask id=\"read-application\"",
        1,
    )
    .replacen(
        "<bpmn:incoming>Flow_2</bpmn:incoming>\n      <bpmn:outgoing>Flow_3</bpmn:outgoing>",
        "<bpmn:incoming>Flow_earlier</bpmn:incoming>\n      <bpmn:outgoing>Flow_3</bpmn:outgoing>",
        1,
    )
    .replacen(
        "sourceRef=\"due\" targetRef=\"read-application\"",
        "sourceRef=\"due\" targetRef=\"earlier\"",
        1,
    )
    .replacen(
        "  </bpmn:process>",
        "    <bpmn:sequenceFlow id=\"Flow_earlier\" sourceRef=\"earlier\" targetRef=\"read-application\"/>\n  </bpmn:process>",
        1,
    );
    let root = project(
        &serde_norway::to_string(&workflow).unwrap(),
        &format!("{SOURCE}\nfn earlier_due(input) {{ \"2026-10-09T09:10:00Z\" }}"),
    );
    fs::write(root.path().join("procedure.bpmn"), earlier_bpmn).unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let mut value = input();
    value["sendAfter"] = json!("2026-10-09T09:30:00Z");
    let scenario = serde_json::from_value(json!({
        "name": "earlier-wait", "admittedAt": "2026-10-09T09:00:00Z", "input": value,
        "replies": {"read-application": [{"success": record(json!({"noticeAllowed": false}))}]},
        "expect": {
            "path": ["due", "earlier", "read-application", "permission", "skipped"],
            "state": "completed", "outcome": "no-current-permission", "elapsedSeconds": 1800
        }
    }))
    .unwrap();
    let report = registry_coordinator::scenarios::run(&definition, &scenario).unwrap();
    assert_eq!(report.elapsed_seconds, 1800);
    assert_eq!(report.call_attempts["read-application"], 1);
}

#[test]
fn scenario_recovery_is_explicit_and_freezes_each_mutation_once() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/deferred-appointment");
    let definition = Definition::load(&root).unwrap();
    let mut document = registry_coordinator::scenarios::load(&root.join("fixtures")).unwrap();
    let recovered = document
        .cases
        .iter_mut()
        .find(|case| case.name == "booking-response-loss-same-command")
        .unwrap();
    let report = registry_coordinator::scenarios::run(&definition, recovered).unwrap();
    assert_eq!(report.call_attempts["book"], 2);
    assert_eq!(
        report.frozen_commands, 2,
        "booking and notice each freeze once, recovery reuses booking"
    );
    recovered.recovery.clear();
    assert_eq!(
        registry_coordinator::scenarios::run(&definition, recovered)
            .err()
            .unwrap()
            .code,
        "scenario.recovery"
    );
}

#[test]
fn receipt_expiry_forbids_later_scenario_replies_for_retry_and_reconciliation() {
    use registry_coordinator::scenarios::{Recovery, Reply};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/deferred-appointment");
    let definition = Definition::load(&root).unwrap();
    let mut document = registry_coordinator::scenarios::load(&root.join("fixtures")).unwrap();
    let case = document
        .cases
        .iter_mut()
        .find(|case| case.name == "booking-response-loss-same-command")
        .unwrap();
    for recovery in [Recovery::RetrySame, Recovery::Reconcile] {
        case.recovery.insert("book".into(), recovery);
        let recovered = registry_coordinator::scenarios::run(&definition, case).unwrap();
        assert_eq!(recovered.state, "completed");
        assert_eq!(recovered.call_attempts["book"], 2);
        assert_eq!(recovered.frozen_commands, 2);
    }
    case.replies.get_mut("book").unwrap()[0] = Reply::ReceiptExpired {
        receipt_expired: true,
    };
    for recovery in [Recovery::RetrySame, Recovery::Reconcile] {
        case.recovery.insert("book".into(), recovery);
        let refused = registry_coordinator::scenarios::run(&definition, case)
            .err()
            .expect("an expired receipt cannot be followed by synthetic success");
        assert_eq!(refused.code, "scenario.receipt-expired");
        assert_eq!(refused.field.as_deref(), Some("/replies/book/1"));
        assert!(refused.message.contains("step book"), "{}", refused.message);
        assert!(refused
            .suggested_action
            .as_deref()
            .unwrap()
            .contains("Remove the replies after receipt-expired"));
    }
    case.replies.get_mut("book").unwrap().pop();
    case.expect.path.truncate(
        case.expect
            .path
            .iter()
            .position(|step| step == "book")
            .unwrap()
            + 1,
    );
    case.expect.state = "uncertain".into();
    case.expect.outcome = None;
    case.expect.output = None;
    for recovery in [Recovery::RetrySame, Recovery::Reconcile] {
        case.recovery.insert("book".into(), recovery);
        let report = registry_coordinator::scenarios::run(&definition, case).unwrap();
        assert_eq!(report.call_attempts["book"], 1);
        assert_eq!(report.frozen_commands, 1);
        assert_eq!(report.state, "uncertain");
        assert!(report.outcome.is_none());
        assert!(report.output.is_none());
    }
    case.recovery.clear();
    let report = registry_coordinator::scenarios::run(&definition, case).unwrap();
    assert_eq!(report.state, "uncertain");
}

#[path = "support/snapshot_boundary.rs"]
mod snapshot_boundary;

#[test]
fn authored_snapshot_must_fit_the_existing_restore_boundary() {
    let root = tempfile::tempdir().unwrap();
    snapshot_boundary::project_at_snapshot_size(root.path(), snapshot_boundary::SNAPSHOT_BOUND + 1);
    let error = refused(Definition::load(root.path()));
    assert_eq!(error.code, "coordinator.definition.snapshot-limit");
    assert!(!error.to_string().contains(&"x".repeat(100)));
}

#[test]
fn canonical_snapshot_boundary_and_fitting_noncanonical_inputs_restore_unchanged() {
    let root = tempfile::tempdir().unwrap();
    for size in [
        snapshot_boundary::SNAPSHOT_BOUND,
        snapshot_boundary::SNAPSHOT_BOUND - 64,
    ] {
        snapshot_boundary::project_at_snapshot_size(root.path(), size);
        let definition = Definition::load(root.path()).unwrap();
        let snapshot = definition.snapshot().unwrap();
        assert_eq!(snapshot.len(), size);
        let restored = Definition::from_snapshot(&snapshot).unwrap();
        assert_eq!(restored.digest, definition.digest);
        assert_eq!(restored.snapshot().unwrap(), snapshot);
        if size < snapshot_boundary::SNAPSHOT_BOUND {
            let object: Value = serde_json::from_str(&snapshot).unwrap();
            let fields = object
                .as_object()
                .unwrap()
                .iter()
                .rev()
                .map(|(key, value)| format!("{}:{}", serde_json::to_string(key).unwrap(), value))
                .collect::<Vec<_>>()
                .join(",");
            let reordered = format!(" {{ {fields} }} ");
            assert!(reordered.len() <= snapshot_boundary::SNAPSHOT_BOUND);
            let restored = Definition::from_snapshot(&reordered).unwrap();
            assert_eq!(restored.digest, definition.digest);
            assert_eq!(restored.snapshot().unwrap(), snapshot);
        } else {
            assert_eq!(
                refused(Definition::from_snapshot(&format!("{snapshot} "))).code,
                "definition.snapshot-limit"
            );
        }
    }
}

#[test]
fn bounded_noncanonical_input_cannot_expand_into_an_unrestorable_snapshot() {
    let root = tempfile::tempdir().unwrap();
    snapshot_boundary::project_at_snapshot_size(root.path(), snapshot_boundary::SNAPSHOT_BOUND);
    let snapshot = Definition::load(root.path()).unwrap().snapshot().unwrap();
    let mut value: Value = serde_json::from_str(&snapshot).unwrap();
    value["workflow"]["input"]["description"] = json!(format!(
        "{}x",
        value["workflow"]["input"]["description"].as_str().unwrap()
    ));
    let canonical = registry_platform_canonical_json::canonicalize_json(&value).unwrap();
    assert_eq!(canonical.len(), snapshot_boundary::SNAPSHOT_BOUND + 1);
    let compact = String::from_utf8(canonical)
        .unwrap()
        .replacen("0.000001", "1e-6", 1);
    assert!(compact.len() <= snapshot_boundary::SNAPSHOT_BOUND);
    assert_eq!(
        refused(Definition::from_snapshot(&compact)).code,
        "definition.snapshot-limit"
    );
}

#[test]
fn scenario_reconciliation_requires_an_uncertain_mutation() {
    use registry_coordinator::scenarios::{Recovery, Reply};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/deferred-appointment");
    let definition = Definition::load(&root).unwrap();
    let mut document = registry_coordinator::scenarios::load(&root.join("fixtures")).unwrap();
    let case = document
        .cases
        .iter_mut()
        .find(|case| case.name == "booking-response-loss-same-command")
        .unwrap();
    case.replies.get_mut("book").unwrap()[0] = Reply::Retryable {
        retryable: "rate-limited".into(),
    };
    case.recovery.insert("book".into(), Recovery::RetrySame);
    let retried = registry_coordinator::scenarios::run(&definition, case).unwrap();
    assert_eq!(retried.state, "completed");
    assert_eq!(retried.call_attempts["book"], 2);
    assert_eq!(retried.frozen_commands, 2);

    case.recovery.insert("book".into(), Recovery::Reconcile);
    let refused = registry_coordinator::scenarios::run(&definition, case)
        .err()
        .expect("a definite retryable rejection has no success receipt to observe");
    assert_eq!(refused.code, "scenario.recovery");

    case.replies.get_mut("book").unwrap()[0] = Reply::Uncertain {
        uncertain: "transport-uncertain".into(),
    };
    case.replies.get_mut("book").unwrap().insert(
        1,
        Reply::Retryable {
            retryable: "observation-unavailable".into(),
        },
    );
    let reconciled = registry_coordinator::scenarios::run(&definition, case).unwrap();
    assert_eq!(reconciled.state, "completed");
    assert_eq!(reconciled.call_attempts["book"], 3);
    assert_eq!(reconciled.frozen_commands, 2);
}

#[test]
fn a_workflow_review_block_is_refused_without_a_compatibility_shim() {
    let mut workflow = authored_value(WORKFLOW);
    workflow["workflow"]["review"] = json!({"outcomes": {"sent": {"status": "approved"}}});
    let error = refused(load(&workflow.to_string(), SOURCE));
    let message = error.to_string();
    assert!(
        message.contains("`review` is not a member of this mapping"),
        "{message}"
    );
}

fn invalid_workflow_ids() -> [String; 6] {
    [
        "follow_Up".into(),
        "1flow".into(),
        "-flow".into(),
        "_flow".into(),
        "a".repeat(65),
        "flöw".into(),
    ]
}

#[test]
fn workflow_id_accepts_local_id_bounds_and_preserves_non_local_version() {
    let max_local_id = format!("a-_0{}", "b".repeat(60));
    assert_eq!(max_local_id.len(), 64);
    let non_local_version = "1_Release-A";

    for valid_id in ["a", max_local_id.as_str()] {
        let mut authored = authored_value(WORKFLOW);
        authored["project"]["id"] = json!(valid_id);
        authored["project"]["version"] = json!(non_local_version);
        let definition = load(&authored.to_string(), SOURCE).unwrap();
        assert_eq!(definition.workflow.id, valid_id);
        assert_eq!(definition.workflow.version, non_local_version);

        let snapshot = definition.snapshot().unwrap();
        let restored = Definition::from_snapshot(&snapshot).unwrap();
        assert_eq!(restored.workflow.id, valid_id);
        assert_eq!(restored.workflow.version, non_local_version);
    }

    let original: Value = serde_json::from_str(&fixture().snapshot().unwrap()).unwrap();
    for valid_id in ["a", max_local_id.as_str()] {
        let mut value = original.clone();
        value["workflow"]["id"] = json!(valid_id);
        value["workflow"]["version"] = json!(non_local_version);
        let restored = Definition::from_snapshot(&canonical(&value)).unwrap();
        assert_eq!(restored.workflow.id, valid_id);
        assert_eq!(restored.workflow.version, non_local_version);
    }

    for invalid_id in invalid_workflow_ids() {
        let mut authored = authored_value(WORKFLOW);
        authored["project"]["id"] = json!(invalid_id);
        let error = refused(load(&authored.to_string(), SOURCE));
        assert_eq!(
            error.code, "config.invalid-value",
            "{invalid_id}: {error:?}"
        );
        assert!(
            error.diagnostics.iter().any(|diagnostic| {
                diagnostic.code == "config.invalid-value" && diagnostic.path == "/project/id"
            }),
            "{invalid_id}: {:?}",
            error.diagnostics
        );
    }
}

#[test]
fn workflow_id_snapshot_restore_refuses_non_local_ids() {
    let original: Value = serde_json::from_str(&fixture().snapshot().unwrap()).unwrap();
    for invalid_id in invalid_workflow_ids() {
        let mut value = original.clone();
        value["workflow"]["id"] = json!(invalid_id);
        let error = refused(Definition::from_snapshot(&canonical(&value)));
        assert_eq!(error.code, "definition.shape", "{invalid_id}: {error:?}");
        assert_eq!(
            error.file.as_deref().map(std::path::PathBuf::as_path),
            Some(std::path::Path::new("workflow.yaml")),
            "{invalid_id}: {error:?}"
        );
        assert_eq!(
            error.field.as_deref(),
            Some("project.id"),
            "{invalid_id}: {error:?}"
        );
        assert!(
            error.message.contains("not a valid local identifier"),
            "{invalid_id}: {error:?}"
        );
        assert!(
            !error.message.contains(&invalid_id),
            "{invalid_id}: {error:?}"
        );
        assert!(
            error
                .suggested_action
                .as_deref()
                .is_some_and(|action| action.contains("project.id") && action.contains("repackage")),
            "{invalid_id}: {error:?}"
        );
    }
}
