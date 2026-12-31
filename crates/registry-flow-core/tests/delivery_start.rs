// SPDX-License-Identifier: Apache-2.0
//! A message needs somebody or something that started the flow. A register
//! event does, without any person. The clock alone does not.
use registry_flow_core::{load, load_sources, Index};
use serde_json::{json, Value};

const REGISTER: &str = "contracts/providers/breg.licences.json";

fn notice(origins: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"notifications.offices","version":"1","operations":{"send":[{
            "activity":"send-message","recipient":"mail-service","purpose":"inform-office",
            "settings":{"sender":"registry","template":"licence-due","version":"1","locale":"en",
                "selector":"licensing-office"},
            "inputs":{"application":{"type":"reference","basis":"confirmed"},
                "licence":{"type":"reference","basis":"confirmed"}},
            "origins":origins}]}
    }))
    .unwrap()
}

const CALL: &str = r#"ref="offices.send" sender="registry" template="licence-due" version="1" locale="en" selector="licensing-office""#;

#[test]
fn a_register_event_without_any_person_can_inform_an_office() {
    let origin = |field: &str| {
        json!({"group":"change","field":field,"start":true,
            "trigger":{"provider":"breg.licences","event":"changed","version":"1"}})
    };
    let field = json!({"type":"reference","basis":"confirmed"});
    let register = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"breg.licences","version":"1",
        "events":{"changed":{"version":"1","fields":{"eventId":field,"record":field}}}
    });
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:inform"><message id="change" name="Licence changed"/><process id="inform" isExecutable="true">
<startEvent id="start"><extensionElements><flow:event ref="register.changed" version="1"/></extensionElements><messageEventDefinition messageRef="change"/></startEvent>
<serviceTask id="tell" name="Tell the office"><extensionElements><flow:call {CALL}><flow:input name="application" from="start.record"/><flow:input name="licence" from="start.eventId"/></flow:call></extensionElements></serviceTask>
<endEvent id="done"/><sequenceFlow id="a" sourceRef="start" targetRef="tell"/><sequenceFlow id="b" sourceRef="tell" targetRef="done"/></process></definitions>"#
    );
    let files: Index<Vec<u8>> = [
        ("flow.yaml".to_owned(), b"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\nproject: {id: inform, version: \"1\"}\nconnections: {register: breg.licences, offices: notifications.offices}\nprocesses:\n  inform:\n    file: processes/inform.bpmn\n    asService: {role: informer, products: [offices]}\n".to_vec()),
        ("processes/inform.bpmn".to_owned(), process.into_bytes()),
        (REGISTER.to_owned(), serde_json::to_vec(&register).unwrap()),
        ("contracts/providers/notifications.offices.json".to_owned(),
            notice(json!({"application":origin("record"),"licence":origin("eventId")}))),
    ]
    .into_iter()
    .collect();
    let project = match load_sources(files) {
        Ok(project) => project,
        Err(errors) => panic!("{errors:?}"),
    };
    let step = &project.plan.processes["inform"].steps["tell"];
    let op = project.plan.operation(step).unwrap();
    assert_eq!(op.recovery.maximum_attempts.get(), 10);
    assert_eq!(step.settings["evidence"], "accepted");
    let review = project.plan.owner_summary(None);
    let said = review.services["inform"].statements.join("\n");
    for filled in [
        "up to 10 times",
        "2 minutes apart",
        "at most 1 hour",
        "accepted",
    ] {
        assert!(said.contains(filled), "{filled}: {said}");
    }
}

/// The weekly flow of the calendar fixture with one more step in the procedure
/// that it calls for every row.
fn on_the_clock(name: &str, contract: Vec<u8>, call: &str) -> String {
    let mut files = load("tests/fixtures/calendar-start")
        .unwrap()
        .sources()
        .clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let replace = |files: &mut Index<Vec<u8>>, name: &str, from: &str, to: &str| {
        let text = String::from_utf8(files[name].clone()).unwrap();
        assert!(text.contains(from), "{name}");
        files.insert(name.into(), text.replace(from, to).into_bytes());
    };
    let manifest = "flow.yaml";
    replace(
        &mut files,
        manifest,
        "{register: breg.licences}",
        &format!("{{register: breg.licences, owner: {name}}}"),
    );
    replace(&mut files, manifest, "[register]", "[register, owner]");
    replace(
        &mut files,
        "processes/check.bpmn",
        r#"<sequenceFlow id="finish" sourceRef="read" targetRef="checked"/>"#,
        &format!(
            r#"<serviceTask id="tell" name="Tell the office"><extensionElements>{call}</extensionElements></serviceTask><sequenceFlow id="next" sourceRef="read" targetRef="tell"/><sequenceFlow id="finish" sourceRef="tell" targetRef="checked"/>"#
        ),
    );
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let outputs = &mut register["operations"]["read"][1]["outputs"];
    outputs["found"] = json!({"type":"reference","basis":"confirmed"});
    outputs["readAt"] = json!({"type":"instant","basis":"confirmed"});
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    files.insert(format!("contracts/providers/{name}.json"), contract);
    let Err(errors) = load_sources(files) else {
        panic!("the host has nobody to do this for");
    };
    errors[0].message.clone()
}

#[test]
fn a_flow_that_only_the_clock_starts_makes_and_opens_no_document_and_sends_no_message() {
    let origin = |field: &str| {
        json!({"group":"due","field":field,"provider":"breg.licences",
            "operation":"read","settings":{"projection":"licence"}})
    };
    let said = on_the_clock(
        "notifications.offices",
        notice(json!({"application":origin("found"),"licence":origin("found")})),
        &format!(
            r#"<flow:call {}><flow:input name="application" from="read.found"/><flow:input name="licence" from="read.found"/></flow:call>"#,
            CALL.replace("offices.send", "owner.send")
        ),
    );
    assert!(
        said.contains("\"Tell the office\" sends a message") && said.contains("the clock starts"),
        "{said}"
    );
    let document = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"document-generation.reports","version":"1","operations":{"make":[{
            "activity":"render-document","recipient":"document-service","purpose":"create-report",
            "settings":{"documentType":"report","version":"1","locale":"en"},
            "inputs":{"licence":{"type":"reference","basis":"confirmed"},
                "issuedAt":{"type":"instant","basis":"confirmed"}},
            "origins":{"licence":origin("found"),"issuedAt":origin("readAt")}}]}
    });
    let said = on_the_clock(
        "document-generation.reports",
        serde_json::to_vec(&document).unwrap(),
        r#"<flow:call ref="owner.make" documentType="report" version="1" locale="en"><flow:input name="licence" from="read.found"/><flow:input name="issuedAt" from="read.readAt"/></flow:call>"#,
    );
    assert!(
        said.contains("\"Tell the office\" makes a document") && said.contains("the clock starts"),
        "{said}"
    );
    // A date names nobody who applied.
    let field = json!({"type":"reference","basis":"confirmed"});
    let access = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"documents.archive","version":"1","operations":{"open":[{
            "activity":"grant-document-access","recipient":"archive","purpose":"open-report",
            "settings":{"policy":"reports","selector":"initiator","expiryHours":"24","granteeKind":"human"},
            "inputs":{"application":field,"document":field,"version":field},
            "origins":{"application":origin("found"),"document":origin("found"),"version":origin("found")}}]}
    });
    let said = on_the_clock(
        "documents.archive",
        serde_json::to_vec(&access).unwrap(),
        r#"<flow:call ref="owner.open" policy="reports" selector="initiator" expiryHours="24" granteeKind="human"><flow:input name="application" from="read.found"/><flow:input name="document" from="read.found"/><flow:input name="version" from="read.found"/></flow:call>"#,
    );
    assert!(
        said.contains("\"Tell the office\" gives access to a document")
            && said.contains("the clock starts"),
        "{said}"
    );
}
