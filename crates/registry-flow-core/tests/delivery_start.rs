// SPDX-License-Identifier: Apache-2.0
//! Whatever starts a flow, it can make a document and send a message: a
//! register event without any person, or the clock alone. Access to a document
//! needs somebody or something that started the flow.
use registry_flow_core::{load, load_sources, templates::Templates, Index, Project};
use serde_json::{json, Value};

const REGISTER: &str = "contracts/providers/breg.licences.json";

fn notice(origins: Value) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"notifications.offices","version":"1","operations":{"send":[{
            "activity":"send-message","recipient":"mail-service","purpose":"inform-office",
            "settings":{"sender":"registry","template":"licence-due","version":"1","locale":"en"},
            "inputs":{"to":{"type":"string","maximumLength":254,"constant":true},
                "application":{"type":"reference","basis":"confirmed"}},
            "origins":origins}]}
    }))
    .unwrap()
}

const CALL: &str =
    r#"ref="offices.send" sender="registry" template="licence-due" version="1" locale="en""#;

const CONDITIONS: &str = r#"xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" expressionLanguage="urn:registry:flow:condition:1""#;

fn message_routes(accepted: &str, missing: &str) -> String {
    format!(
        r#"<exclusiveGateway id="report"/>
<sequenceFlow id="result" sourceRef="tell" targetRef="report"/>
<sequenceFlow id="sent" sourceRef="report" targetRef="{accepted}">
  <conditionExpression xsi:type="tFormalExpression">tell.status = "accepted"</conditionExpression>
</sequenceFlow>
<sequenceFlow id="unsent" sourceRef="report" targetRef="{missing}">
  <conditionExpression xsi:type="tFormalExpression">tell.status = "no-recipient"</conditionExpression>
</sequenceFlow>"#
    )
}

/// A change in the register sends an office a message about the licence.
fn informs_an_office() -> Project {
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
    let routes = message_routes("done", "nobody");
    let process = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:flow="urn:registry:flow:1" {CONDITIONS} targetNamespace="urn:example:inform"><message id="change" name="Licence changed"/><process id="inform" isExecutable="true">
<startEvent id="start"><extensionElements><flow:event ref="register.changed" version="1"/></extensionElements><messageEventDefinition messageRef="change"/></startEvent>
<serviceTask id="tell" name="Tell the office"><extensionElements><flow:call {CALL}><flow:input name="to" value="licensing-office"/><flow:input name="application" from="start.eventId"/></flow:call></extensionElements></serviceTask>
<sequenceFlow id="a" sourceRef="start" targetRef="tell"/>
{routes}
<endEvent id="done"/><endEvent id="nobody"/></process></definitions>"#
    );
    let files: Index<Vec<u8>> = [
        ("flow.yaml".to_owned(), b"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2\nkind: FlowProject\nproject: {id: inform, version: \"1\"}\nconnections: {register: breg.licences, offices: notifications.offices}\nprocesses:\n  inform:\n    file: processes/inform.bpmn\n    asService: {role: informer, products: [offices]}\n".to_vec()),
        ("processes/inform.bpmn".to_owned(), process.into_bytes()),
        (REGISTER.to_owned(), serde_json::to_vec(&register).unwrap()),
        ("contracts/providers/notifications.offices.json".to_owned(),
            notice(json!({"application":origin("eventId")}))),
    ]
    .into_iter()
    .collect();
    match load_sources(files) {
        Ok(project) => project,
        Err(errors) => panic!("{errors:?}"),
    }
}

#[test]
fn a_register_event_without_any_person_can_inform_an_office() {
    let project = informs_an_office();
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
        "goes to the office \"licensing-office\"",
    ] {
        assert!(said.contains(filled), "{filled}: {said}");
    }
}

#[test]
fn the_address_of_a_message_is_not_compared_with_its_template() {
    let plan = informs_an_office().plan;
    let compare = |values: &[&str]| {
        let properties: Index<Value> = values
            .iter()
            .map(|name| ((*name).to_owned(), json!({"type":"string"})))
            .collect();
        let export = json!({
            "apiVersion":"id.registrystack.org/formats/notifications/template-contracts/v1",
            "kind":"NotificationsTemplateContracts",
            "templates":[{"id":"licence-due","version":"1","locales":["en"],"dataSchema":{
                "type":"object","additionalProperties":false,
                "properties":properties,"required":values}}]
        });
        let mut templates = Templates::default();
        if let Err(errors) = templates.add("notices.json", export.to_string().as_bytes()) {
            panic!("{errors:?}");
        }
        let (coverage, findings) = templates.compare(&plan);
        assert!(coverage.compared.contains("offices.send"));
        findings
            .iter()
            .map(|d| format!("{d:?}"))
            .collect::<Vec<_>>()
    };
    // A value is compared whatever its name is.
    assert_eq!(compare(&["application"]), [""; 0]);
    // The address never reaches the template, so it cannot fill a value there.
    let findings = compare(&["application", "to"]);
    assert_eq!(findings.len(), 1, "{findings:?}");
    assert!(findings[0].contains("requires to"), "{findings:?}");
}

/// The weekly flow of the calendar fixture with one more step in the procedure
/// that it calls for every row.
fn on_the_clock(name: &str, contract: Vec<u8>, call: &str) -> Vec<String> {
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
    let process = "processes/check.bpmn";
    let finish = if name == "notifications.offices" {
        replace(
            &mut files,
            process,
            "<definitions ",
            &format!("<definitions {CONDITIONS} "),
        );
        // The procedure returns that it checked the licence in either case.
        let routes = message_routes("join", "join");
        format!(
            r#"{routes}
<exclusiveGateway id="join" gatewayDirection="Converging"/>
<sequenceFlow id="finish" sourceRef="join" targetRef="checked"/>"#
        )
    } else {
        r#"<sequenceFlow id="finish" sourceRef="tell" targetRef="checked"/>"#.to_owned()
    };
    replace(
        &mut files,
        process,
        r#"<sequenceFlow id="finish" sourceRef="read" targetRef="checked"/>"#,
        &format!(
            r#"<serviceTask id="tell" name="Tell the office"><extensionElements>{call}</extensionElements></serviceTask><sequenceFlow id="next" sourceRef="read" targetRef="tell"/>{finish}"#
        ),
    );
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let outputs = &mut register["operations"]["read"][1]["outputs"];
    outputs["found"] = json!({"type":"reference","basis":"confirmed"});
    outputs["readAt"] = json!({"type":"instant","basis":"confirmed"});
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    files.insert(format!("contracts/providers/{name}.json"), contract);
    match load_sources(files) {
        Ok(_) => Vec::new(),
        Err(errors) => errors.iter().map(|e| e.message.clone()).collect(),
    }
}

fn due(field: &str) -> Value {
    json!({"group":"due","field":field,"provider":"breg.licences",
        "operation":"read","settings":{"projection":"licence"}})
}

#[test]
fn a_flow_that_only_the_clock_starts_makes_a_document_and_sends_a_message() {
    let said = on_the_clock(
        "notifications.offices",
        notice(json!({"application":due("found")})),
        &format!(
            r#"<flow:call {}><flow:input name="to" value="licensing-office"/><flow:input name="application" from="read.found"/></flow:call>"#,
            CALL.replace("offices.send", "owner.send")
        ),
    );
    assert!(said.is_empty(), "{said:?}");
    let document = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"document-generation.reports","version":"1","operations":{"make":[{
            "activity":"render-document","recipient":"document-service","purpose":"create-report",
            "settings":{"documentType":"report","version":"1","locale":"en"},
            "inputs":{"licence":{"type":"reference","basis":"confirmed"},
                "issuedAt":{"type":"instant","basis":"confirmed"}},
            "origins":{"licence":due("found"),"issuedAt":due("readAt")}}]}
    });
    let said = on_the_clock(
        "document-generation.reports",
        serde_json::to_vec(&document).unwrap(),
        r#"<flow:call ref="owner.make" documentType="report" version="1" locale="en"><flow:input name="licence" from="read.found"/><flow:input name="issuedAt" from="read.readAt"/></flow:call>"#,
    );
    assert!(said.is_empty(), "{said:?}");
}

/// A date names nobody who applied.
#[test]
fn a_flow_that_only_the_clock_starts_opens_no_document() {
    let field = json!({"type":"reference","basis":"confirmed"});
    let access = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"documents.archive","version":"1","operations":{"open":[{
            "activity":"grant-document-access","recipient":"archive","purpose":"open-report",
            "settings":{"policy":"reports","selector":"initiator","expiryHours":"24","granteeKind":"human"},
            "inputs":{"application":field,"document":field,"version":field},
            "origins":{"application":due("found"),"document":due("found"),"version":due("found")}}]}
    });
    let said = on_the_clock(
        "documents.archive",
        serde_json::to_vec(&access).unwrap(),
        r#"<flow:call ref="owner.open" policy="reports" selector="initiator" expiryHours="24" granteeKind="human"><flow:input name="application" from="read.found"/><flow:input name="document" from="read.found"/><flow:input name="version" from="read.found"/></flow:call>"#,
    )
    .join("\n");
    assert!(
        said.contains("\"Tell the office\" gives access to a document")
            && said.contains("the clock starts"),
        "{said}"
    );
}
