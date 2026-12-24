// SPDX-License-Identifier: Apache-2.0
//! Exercise event projection offline with a BReg-generated data contract.
use registry_coordinator::{definition::Definition, scenarios};
use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const RECORD: &str = "00000000-0000-4000-8000-000000000001";
const EVENT: &str = "00000000-0000-4000-8000-000000000002";
const SCHEMA: &str = "urn:example:application-created:v1";

fn project() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let data: Value = serde_json::from_str(include_str!(
        "fixtures/product-events/breg-application-created-v1.schema.json"
    ))
    .unwrap();
    let project = json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/project/v1",
        "kind":"CoordinatorProject", "project":{"id":"applications","version":"v1"},
        "workflow":{
            "input":{"type":"object","required":["application"],"additionalProperties":false,
                "properties":{"application":{"type":"string","format":"uuid"}}},
            "eventTriggers":{"submitted":{
                "source":"registry","eventType":"application-created-v1","dataSchema":SCHEMA,
                "event":{"type":"object","required":["data"],"properties":{"data":data}},
                "input":{"type":"fields","fields":{"application":{"type":"input","path":"/data/recordId"}}}
            }},
            "deadlineSeconds":3600, "procedure":"procedure.bpmn",
            "bindings":{"ready":{"type":"finish","outcome":"received"}},
            "outcomes":{"received":{"type":"null"}}
        }
    });
    fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    fs::write(root.path().join("procedure.bpmn"), r#"
        <definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:applications">
          <process id="applications" isExecutable="true">
            <startEvent id="Start"/>
            <sequenceFlow id="Flow" sourceRef="Start" targetRef="ready"/>
            <endEvent id="ready" name="Application received"/>
          </process>
        </definitions>"#).unwrap();
    root
}

fn fixture() -> Value {
    json!({
        "apiVersion":scenarios::API_VERSION, "kind":scenarios::KIND,
        "id":"application-created", "admittedAt":"2026-10-14T00:00:00Z",
        "source":{"trigger":"submitted","event":{
            "id":EVENT,"type":"application-created-v1","source":"urn:example:registry",
            "time":"2026-10-14T00:00:00Z","dataschema":SCHEMA,
            "subject":{"recordReference":"sha256:synthetic-record","recordRevision":1},
            "causation":{"root":EVENT,"hop":0},
            "data":{"recordType":"application","recordId":RECORD,"revision":1,
                "trigger":"created","packageRevision":"sha256:synthetic","values":{"tenant":"private-district"}}
        }},
        "replies":{}, "expect":{"input":{"application":RECORD},"path":["ready"],
            "state":"completed","outcome":{"type":"named","value":"received"}}
    })
}

fn cli(command: &str, root: &Path, more: &[&str]) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", command])
        .arg(root)
        .args(more)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&result.stdout).unwrap();
    assert!(result.status.success(), "{command}: {report}");
    report
}

#[test]
fn the_procedure_checks_tests_and_packages_from_an_event_offline() {
    let root = project();
    Definition::load(root.path()).unwrap();
    let dir = root.path().join("fixtures");
    fs::create_dir(&dir).unwrap();
    fs::write(dir.join("application.yaml"), fixture().to_string()).unwrap();
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("package");
    for (command, more) in [
        ("check", &["--explain"][..]),
        ("explain", &[]),
        ("test", &[]),
        ("package", &["--output", package.to_str().unwrap()]),
    ] {
        let report = cli(command, root.path(), more);
        for private in [EVENT, RECORD, "private-district"] {
            assert!(!report.to_string().contains(private));
        }
        if command == "check" {
            assert_eq!(
                report["procedureCases"],
                json!([{
                    "name":"application-created", "sourceTrigger":"submitted",
                    "path":["ready"], "state":"completed", "outcome":"received"
                }])
            );
        }
    }
}

// The check of a trigger's mapping looks at the mapping only. The target of the
// service limit is a step of the procedure, which that check does not hold.
#[test]
fn an_event_starts_a_procedure_with_a_service_limit() {
    let root = project();
    let path = root.path().join("workflow.yaml");
    let mut project: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    project["workflow"]["bindings"] = json!({
        "wait":{"type":"wait-until","waitUntil":{"type":"literal","value":"2026-10-14T00:10:00Z"}},
        "ready":{"type":"finish","outcome":"received"},
        "escalate":{"type":"finish","outcome":"late"}
    });
    project["workflow"]["outcomes"]["late"] = json!({"type":"null"});
    fs::write(&path, project.to_string()).unwrap();
    fs::write(root.path().join("procedure.bpmn"), r#"
        <definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
            xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" targetNamespace="urn:applications">
          <process id="applications" isExecutable="true" rs:serviceDeadlineSeconds="60" rs:onDeadline="escalate">
            <startEvent id="Start"/>
            <sequenceFlow id="Begin" sourceRef="Start" targetRef="wait"/>
            <intermediateCatchEvent id="wait"><timerEventDefinition><timeDate>waitUntil</timeDate></timerEventDefinition></intermediateCatchEvent>
            <sequenceFlow id="Flow" sourceRef="wait" targetRef="ready"/>
            <endEvent id="ready" name="Application received"/>
            <endEvent id="escalate" name="Application late"/>
          </process>
        </definitions>"#).unwrap();
    let mut case = fixture();
    case["expect"]["path"] = json!(["wait", "escalate"]);
    case["expect"]["outcome"]["value"] = json!("late");
    fs::create_dir(root.path().join("fixtures")).unwrap();
    fs::write(root.path().join("fixtures/late.yaml"), case.to_string()).unwrap();
    let checked = cli("check", root.path(), &["--explain"]);
    assert_eq!(checked["procedureCases"][0]["outcome"], "late", "{checked}");
    cli("test", root.path(), &[]);
    let output = tempfile::tempdir().unwrap();
    let package = output.path().join("package");
    cli(
        "package",
        root.path(),
        &["--output", package.to_str().unwrap()],
    );

    let mapped = "/workflow/eventTriggers/submitted/input/fields/application";
    *project.pointer_mut(&format!("{mapped}/path")).unwrap() = json!("/data/unknown");
    fs::write(&path, project.to_string()).unwrap();
    let error = Definition::load(root.path())
        .err()
        .expect("a wrong mapping");
    assert_eq!(
        error.field.as_deref(),
        Some(format!("{mapped}/path").as_str())
    );
}

#[test]
fn projection_uses_the_same_numeric_revision_as_a_decoded_product_event() {
    let root = project();
    let path = root.path().join("workflow.yaml");
    let mut project: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    project["workflow"]["input"]["properties"]["revision"] = json!({"type":"integer"});
    project["workflow"]["eventTriggers"]["submitted"]["event"]["properties"]["subject"] = json!({
        "type":"object", "required":["recordRevision"],
        "properties":{"recordRevision":{"type":"integer"}}
    });
    project["workflow"]["eventTriggers"]["submitted"]["input"]["fields"]["revision"] =
        json!({"type":"input","path":"/subject/recordRevision"});
    fs::write(path, project.to_string()).unwrap();
    let definition = Definition::load(root.path()).unwrap();
    let mut case = fixture();
    case["source"]["event"]["subject"]["recordRevision"] = json!(1.0);
    case["expect"]["input"]["revision"] = json!(1);
    let doc = scenarios::decode(&case.to_string(), "application.yaml").unwrap();
    let input = doc.cases[0].start_input(&definition).unwrap();
    assert_eq!(input["revision"].as_i64(), Some(1));
}

#[test]
fn event_and_input_are_exclusive_and_an_unchecked_projection_is_allowed() {
    let root = project();
    let definition = Definition::load(root.path()).unwrap();
    let mut case = fixture();
    case["expect"].as_object_mut().unwrap().remove("input");
    #[cfg(feature = "schema")]
    let schema: Value = serde_json::from_str(&scenarios::fixture_schema().unwrap()).unwrap();
    #[cfg(feature = "schema")]
    let validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema)
        .unwrap();
    let decode = |case: &Value| {
        let decoded = scenarios::decode(&case.to_string(), "application.yaml");
        #[cfg(feature = "schema")]
        assert_eq!(validator.is_valid(case), decoded.is_ok());
        decoded
    };
    scenarios::check(&definition, &decode(&case).unwrap()).unwrap();
    case["input"] = json!({"application":RECORD});
    let both = decode(&case).err().expect("competing starts");
    assert_eq!(both.code, "coordinator.scenarios.start");
    assert_eq!(both.field.as_deref(), Some("/source"));
    case.as_object_mut().unwrap().remove("source");
    scenarios::check(&definition, &decode(&case).unwrap()).unwrap();
    case.as_object_mut().unwrap().remove("input");
    let neither = decode(&case).err().expect("missing start");
    assert_eq!(neither.code, "coordinator.scenarios.start");
    assert_eq!(neither.field.as_deref(), Some(""));
}

#[test]
fn fixture_refusals_identify_the_field_without_disclosing_event_or_input_values() {
    let root = project();
    let definition = Definition::load(root.path()).unwrap();
    for (pointer, value, location) in [
        ("/source/trigger", json!("unknown"), "/source/trigger"),
        (
            "/source/event/time",
            json!("2026-10-14T00:00:00.000Z"),
            "/source/event/time",
        ),
        ("/source/event/type", json!("other"), "/source/event"),
        (
            "/source/event/dataschema",
            json!("urn:other"),
            "/source/event",
        ),
        ("/source/event/data/revision", json!(0), "/source/event"),
        (
            "/source/event/subject/recordRevision",
            json!(0),
            "/source/event",
        ),
        (
            "/expect/input/application",
            json!("unexpected-application"),
            "/expect/input",
        ),
    ] {
        let mut case = fixture();
        *case.pointer_mut(pointer).unwrap() = value;
        let doc = scenarios::decode(&case.to_string(), "application.yaml").unwrap();
        let error = scenarios::check(&definition, &doc).err().expect(pointer);
        assert_eq!(error.field.as_deref(), Some(location), "{pointer}");
        for private in [EVENT, RECORD, "private-district", "unexpected-application"] {
            assert!(!format!("{error:?}").contains(private));
        }
    }
}

/// A hand-written workflow that reads a record, started by a register event.
fn started_by(schema: &str, input: Value, reads: &str) -> registry_coordinator::Result<Definition> {
    Definition::load(project_started_by(schema, input, reads).path())
}

fn project_started_by(schema: &str, input: Value, reads: &str) -> tempfile::TempDir {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/revise-application");
    let root = tempfile::tempdir().unwrap();
    for file in ["procedure.bpmn", "functions.rhai"] {
        fs::copy(source.join(file), root.path().join(file)).unwrap();
    }
    let text = fs::read(source.join("workflow.yaml")).unwrap();
    let node = registry_platform_yaml::Reader::new("workflow.yaml").scan(&text);
    let mut project = node.unwrap().unwrap().to_json_value();
    let id = json!({"type":"string","format":"uuid"});
    project["types"]["workflow-input"] = json!({
        "type":"object", "properties":{
            "applicationId":id, "reference":id,
            "application":{"type":"object","required":["id"],"properties":{"id":id}}},
        "required":input.as_object().unwrap().keys().collect::<Vec<_>>()});
    project["workflow"]["bindings"]["read-application"]["input"]["fields"]["recordId"]["path"] =
        json!(reads);
    let event = json!({"type":"object","required":["subject","data"],"properties":{
        "subject":{"type":"object","required":["recordReference","proposalReference"],
            "properties":{"recordReference":id,"proposalReference":id}},
        "data":{"type":"object","required":["recordId"],"properties":{"recordId":id}}}});
    project["workflow"]["eventTriggers"] = json!({"submitted":{
        "source":"registry","eventType":"application-created-v1","dataSchema":schema,
        "event":event,"input":{"type":"fields","fields":input}}});
    fs::write(root.path().join("workflow.yaml"), project.to_string()).unwrap();
    root
}

// A step may have any name, also one that the check of a mapping uses itself.
#[test]
fn an_event_starts_a_procedure_whose_correction_gateway_has_any_name() {
    let input = json!({"applicationId":{"type":"input","path":"/data/recordId"}});
    let root = project_started_by(SCHEMA, input, "/applicationId");
    for file in ["workflow.yaml", "procedure.bpmn"] {
        let path = root.path().join(file);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains("\"decide\""), "{file}");
        fs::write(path, text.replace("\"decide\"", "\"event-input\"")).unwrap();
    }
    Definition::load(root.path()).unwrap();
}

const RECORD_EVENT: &str =
    "urn:breg:event-schema:applications:application:created:sha256:synthetic";

// BReg puts a keyed hash or a path in the subject. A workflow written by hand
// that hands it to the register could never open its own record.
#[test]
fn a_start_on_a_register_event_cannot_read_its_record_from_the_subject() {
    let proposal = "https://id.registrystack.org/contracts/breg/proposal-event/v1";
    let subject = |reference: &str| json!({"type":"input","path":format!("/subject/{reference}")});
    let nested =
        json!({"application":{"type":"fields","fields":{"id":subject("recordReference")}}});
    let base = "/workflow/eventTriggers/submitted/input/fields";
    for (schema, input, reads, place, identifier) in [
        (
            RECORD_EVENT,
            json!({"applicationId":subject("recordReference")}),
            "/applicationId",
            "applicationId",
            "/data/recordId",
        ),
        (
            RECORD_EVENT,
            nested,
            "/application/id",
            "application/fields/id",
            "/data/recordId",
        ),
        (
            proposal,
            json!({"applicationId":subject("proposalReference")}),
            "/applicationId",
            "applicationId",
            "/data/proposalId",
        ),
    ] {
        let error = started_by(schema, input, reads).err().expect(place);
        assert_eq!(
            error.field.as_deref(),
            Some(format!("{base}/{place}/path").as_str())
        );
        assert!(error.file.as_ref().unwrap().ends_with("workflow.yaml"));
        let action = error.suggested_action.unwrap();
        assert!(
            action.contains(identifier) && action.contains("not its identifier"),
            "{action}"
        );
    }
    // Another producer decides for itself what its subject holds.
    let input = json!({"applicationId":subject("recordReference")});
    started_by(SCHEMA, input, "/applicationId").unwrap();
}

// The keyed reference is a good name for the case when the identifier should
// not travel. It never reaches the register here.
#[test]
fn a_start_may_keep_the_keyed_reference_to_recognize_a_case() {
    let input = json!({
        "applicationId":{"type":"input","path":"/data/recordId"},
        "reference":{"type":"input","path":"/subject/recordReference"}});
    started_by(RECORD_EVENT, input, "/applicationId").unwrap();
}
