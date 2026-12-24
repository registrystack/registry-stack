// SPDX-License-Identifier: Apache-2.0
//! The authored diagram owns routing. Bindings only supply typed data.
use registry_coordinator::{
    definition::{Definition, Step},
    deployment, CoordinatorError,
};
use serde_json::json;
use std::fs;

const PROJECT: &str = r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: review, version: "1"}
workflow:
  input:
    type: object
    additionalProperties: false
    required: [answer]
    properties:
      answer: {type: string, enum: [approved, rejected]}
  deadlineSeconds: 60
  procedure: procedure.bpmn
  bindings:
    route:
      type: choose
      choose: {type: input, path: /answer}
      expected: approved
    issue: {type: finish, outcome: issued}
    decline: {type: finish, outcome: declined}
  outcomes:
    issued: {type: "null"}
    declined: {type: "null"}
"#;

const XML: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
 xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" targetNamespace="urn:review">
 <process id="Process_1" isExecutable="true">
   <startEvent id="Start"/>
   <sequenceFlow id="F1" sourceRef="Start" targetRef="route"/>
   <exclusiveGateway id="route" name="Issue permit?" rs:policy="Permit policy" rs:choices="approved rejected">
     <incoming>F1</incoming><outgoing>F2</outgoing><outgoing>F3</outgoing>
   </exclusiveGateway>
   <sequenceFlow id="F2" sourceRef="route" targetRef="issue"><conditionExpression>approved</conditionExpression></sequenceFlow>
   <sequenceFlow id="F3" sourceRef="route" targetRef="decline"><conditionExpression>rejected</conditionExpression></sequenceFlow>
   <endEvent id="issue" rs:outstanding="Send permit" rs:handoverOwner="Registrar"/>
   <endEvent id="decline"/>
 </process>
</definitions>"#;

fn project(yaml: &str, xml: &str) -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), yaml).unwrap();
    fs::write(root.path().join("procedure.bpmn"), xml).unwrap();
    root
}

fn refused(yaml: &str, xml: &str) -> CoordinatorError {
    Definition::load(project(yaml, xml).path())
        .err()
        .expect("must reject")
}

#[test]
fn explicit_bpmn_schema_defaults_leave_routing_and_revision_unchanged() {
    let xml = XML
        .replace("<definitions ", r#"<definitions expressionLanguage="http://www.w3.org/1999/XPath" typeLanguage="http://www.w3.org/2001/XMLSchema" "#)
        .replace("<process ", r#"<process isClosed="false" processType="None" "#)
        .replace("<startEvent ", r#"<startEvent isInterrupting="true" parallelMultiple="false" "#)
        .replace("<exclusiveGateway ", r#"<exclusiveGateway gatewayDirection="Unspecified" "#);
    let revision = |source| {
        Definition::load(project(PROJECT, source).path())
            .unwrap()
            .explain()
            .unwrap()["workflowRevision"]
            .clone()
    };
    assert!(revision(XML).is_string());
    assert_eq!(revision(XML), revision(&xml));
    let with_text = xml.replace(
        "<incoming>F1",
        "<documentation>Permit decision</documentation><incoming>F1",
    );
    let plain = with_text.replace(
        "<documentation>",
        r#"<documentation textFormat="text/plain">"#,
    );
    assert_eq!(revision(&with_text), revision(&plain));
    assert!(refused(PROJECT, &plain.replace("text/plain", "text/html"))
        .code
        .ends_with("procedure.invalid"));
    for (before, after) in [
        ("XPath", "OtherLanguage"),
        ("None", "Private"),
        ("isInterrupting=\"true\"", "isInterrupting=\"false\""),
        ("parallelMultiple=\"false\"", "parallelMultiple=\"true\""),
        ("Unspecified", "Diverging"),
    ] {
        assert!(refused(PROJECT, &xml.replace(before, after))
            .code
            .ends_with("procedure.invalid"));
    }
}

#[test]
fn package_compiles_one_route_and_retains_review_text() {
    let root = project(PROJECT, XML);
    let package = root.path().join("package");
    deployment::package(root.path(), &package).unwrap();
    fs::write(root.path().join("procedure.bpmn"), "<broken/>").unwrap();
    let text = fs::read_to_string(package.join("definition.json")).unwrap();
    let loaded = Definition::from_snapshot(&text).unwrap();
    let workflow = &loaded.workflow;
    assert_eq!(workflow.start, "route");
    let Step::Choose { cases, .. } = &workflow.steps["route"] else {
        panic!()
    };
    assert_eq!(cases["approved"], "issue");
    assert_eq!(cases["rejected"], "decline");
    assert_eq!(
        workflow.presentation.steps["route"]["procedure"]["choices"],
        json!(["approved", "rejected"])
    );
    assert_eq!(
        workflow.presentation.steps["issue"]["procedure"]["handoverOwner"],
        "Registrar"
    );
    assert_eq!(
        workflow.references["/workflow/procedure"].target,
        "asset:procedure.bpmn"
    );
    assert!(Definition::load(root.path()).is_err());
}

#[test]
fn refuses_lost_or_ambiguous_routes_and_reports_the_xml_location() {
    for (from, to) in [
        ("<startEvent", "<manualTask"),
        ("id=\"Start\"", "id=\"route\""),
        ("targetRef=\"issue\"", "targetRef=\"missing\""),
        ("<incoming>F1", "<incoming>F2"),
        ("<outgoing>F3</outgoing>", ""),
        (
            ">approved</conditionExpression>",
            ">rejected</conditionExpression>",
        ),
        (
            ">rejected</conditionExpression>",
            ">re<!--split-->jected</conditionExpression>",
        ),
        ("rs:handoverOwner=\"Registrar\"", ""),
        ("approved rejected", "approved unknown"),
        ("<process ", "<process unexpected=\"x\" "),
        (
            "<endEvent id=\"issue\"",
            "<endEvent xmlns=\"urn:fake\" id=\"issue\"",
        ),
        ("<exclusiveGateway ", "<exclusiveGateway default=\"F3\" "),
        ("<startEvent ", "<startEvent rs:correction=\"true\" "),
        ("<definitions ", "<!DOCTYPE definitions><definitions "),
    ] {
        let error = refused(PROJECT, &XML.replace(from, to));
        assert!(
            error.code.starts_with("coordinator.procedure."),
            "{from} {error}"
        );
        let source = error.diagnostics[0].source.as_ref().unwrap();
        assert!(
            source.file.ends_with("procedure.bpmn") && source.line.is_some(),
            "{error}"
        );
    }
}

#[test]
fn refuses_two_graphs_unused_bindings_and_binding_targets() {
    for (from, to) in [
        (
            "procedure: procedure.bpmn",
            "procedure: procedure.bpmn\n  start: route\n  steps: {}",
        ),
        ("procedure.bpmn", "../procedure.bpmn"),
        (
            "    route:",
            "    unused: {type: finish, outcome: issued}\n    route:",
        ),
        (
            "      expected: approved",
            "      cases: {approved: decline}",
        ),
        ("    issue: {type: finish, outcome: issued}", ""),
        ("      expected: approved", "      expected: missing"),
    ] {
        let error = refused(&PROJECT.replace(from, to), XML);
        assert!(!error.diagnostics.is_empty(), "{from} {error}");
    }
}

const REVIEW: &str = r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: review, version: "1"}
operations:
  request:
    uses: casework.submit-review-request/v1
    connection: review
workflow:
  input: {operationInput: request}
  deadlineSeconds: 2592000
  procedure: procedure.bpmn
  bindings:
    submit: {type: call, operation: request, input: {type: input}}
    wait: {type: wait-for, completion: {step: submit, name: result}}
    done: {type: finish, outcome: reviewed}
    late: {type: finish, outcome: late}
  outcomes:
    reviewed: {type: "null"}
    late: {type: "null"}
"#;

const WAIT: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
 xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" targetNamespace="urn:review">
 <message id="submit.result" name="Review result"/>
 <process id="P" isExecutable="true">
   <startEvent id="Start"/>
   <serviceTask id="submit" rs:responsible="Registrar"/>
   <subProcess id="wait">
     <startEvent id="S"/>
     <intermediateCatchEvent id="M"><messageEventDefinition messageRef="submit.result"/></intermediateCatchEvent>
     <endEvent id="E"/>
     <sequenceFlow id="inside1" sourceRef="S" targetRef="M"/>
     <sequenceFlow id="inside2" sourceRef="M" targetRef="E"/>
   </subProcess>
   <boundaryEvent id="timer" attachedToRef="wait" cancelActivity="true">
     <timerEventDefinition><timeDuration>P14D</timeDuration></timerEventDefinition>
   </boundaryEvent>
   <endEvent id="done"/>
   <endEvent id="late"/>
   <sequenceFlow id="F1" sourceRef="Start" targetRef="submit"/>
   <sequenceFlow id="F2" sourceRef="submit" targetRef="wait"/>
   <sequenceFlow id="F3" sourceRef="wait" targetRef="done"/>
   <sequenceFlow id="F4" sourceRef="timer" targetRef="late"/>
 </process>
</definitions>"#;

#[test]
fn interrupting_wait_is_bound_to_the_accepted_call_and_exact_message() {
    let root = project(REVIEW, WAIT);
    let definition = Definition::load(root.path()).unwrap();
    let Step::WaitFor {
        wait_for,
        timeout_seconds,
        next,
        on_timeout,
        ..
    } = &definition.workflow.steps["wait"]
    else {
        panic!()
    };
    assert_eq!(wait_for.step, "submit");
    assert_eq!(*timeout_seconds, Some(1209600));
    assert_eq!(next, "done");
    assert_eq!(on_timeout.as_deref(), Some("late"));
    assert_eq!(
        definition.workflow.references["/workflow/bindings/wait/completion/name"].target,
        "/operations/request/completions/result"
    );
    for (from, to) in [
        ("submit.result", "submit.another"),
        ("submit.result", "other.result"),
        ("submit.result", "Submit.result"),
        ("message id=\"submit.result\"", "message id=\"Other\""),
        ("messageRef=\"submit.result\"", "messageRef=\"Other\""),
        ("messageRef=\"submit.result\"", ""),
        ("P14D", "PT0S"),
        ("P14D", "P1M"),
        ("P14D", "PT99999999999999999999999999999S"),
        ("cancelActivity=\"true\"", "cancelActivity=\"false\""),
        ("attachedToRef=\"wait\"", "attachedToRef=\"submit\""),
        ("targetRef=\"M\"", "targetRef=\"E\""),
        ("sourceRef=\"timer\"", "sourceRef=\"S\""),
        (
            "<startEvent id=\"S\"/>",
            "<startEvent id=\"S\"/><manualTask id=\"task\"/>",
        ),
    ] {
        let error = refused(REVIEW, &WAIT.replace(from, to));
        assert!(
            error.code.starts_with("coordinator.procedure."),
            "{from} {error}"
        );
    }
}

#[test]
fn a_message_name_is_an_optional_caption() {
    let load = |xml: &str| Definition::load(project(REVIEW, xml).path()).unwrap();
    let original = load(WAIT);
    for name in [
        "",
        r#"name="""#,
        r#"name="Résultat de l’examen""#,
        r#"name="审查结果""#,
        r#"name="Cancel""#,
        r#"name="other.result""#,
    ] {
        let xml = WAIT.replace(r#"name="Review result""#, name);
        assert_ne!(xml, WAIT);
        assert_eq!(load(&xml).digest, original.digest, "{name}");
    }
    // A caption never stands in for the identity.
    let named = WAIT.replace(
        r#"id="submit.result" name="Review result""#,
        r#"id="Result" name="submit.result""#,
    );
    let linked = named.replace("messageRef=\"submit.result\"", "messageRef=\"Result\"");
    for xml in [&named, &linked] {
        let error = refused(REVIEW, xml);
        assert_eq!(error.code, "coordinator.procedure.invalid");
        assert!(error.to_string().contains("submit.result"), "{error}");
    }
}

#[test]
fn two_waits_cannot_exchange_their_messages() {
    // The appeal goes to another office, which has a connection of its own.
    let yaml = REVIEW
        .replace(
            "workflow:\n",
            "  request-appeal:\n    uses: casework.submit-review-request/v1\n    \
             connection: board\nworkflow:\n",
        )
        .replace(
            "    done: {type",
            "    appeal: {type: call, operation: request-appeal, input: {type: input}}\n    \
             wait-appeal: {type: wait-for, completion: {step: appeal, name: result}}\n    \
             done: {type",
        );
    let (start, rest) = WAIT.split_once("   <subProcess").unwrap();
    let (body, end) = rest.split_once("   <endEvent id=\"done\"/>").unwrap();
    let first = format!("   <subProcess{body}");
    let second = first
        .replace("submit.result", "appeal.result")
        .replace("\"wait\"", "\"wait-appeal\"")
        .replace("\"timer\"", "\"timer-appeal\"")
        .replace("\"S\"", "\"S2\"")
        .replace("\"M\"", "\"M2\"")
        .replace("\"E\"", "\"E2\"")
        .replace("\"inside", "\"appeal-inside");
    let xml = format!("{start}{first}{second}   <endEvent id=\"done\"/>{end}")
        .replace(
            " <process",
            " <message id=\"appeal.result\" name=\"Appeal result\"/>\n <process",
        )
        .replace(
            r#"sourceRef="wait" targetRef="done"/>"#,
            r#"sourceRef="wait" targetRef="appeal"/>
   <serviceTask id="appeal"/>
   <sequenceFlow id="F5" sourceRef="appeal" targetRef="wait-appeal"/>
   <sequenceFlow id="F6" sourceRef="wait-appeal" targetRef="done"/>
   <sequenceFlow id="F7" sourceRef="timer-appeal" targetRef="late"/>"#,
        );
    Definition::load(project(&yaml, &xml).path()).unwrap();
    let swap = |text: &str, one: &str, two: &str| {
        let changed = text.replace(one, "@").replace(two, one).replace('@', two);
        assert_ne!(changed, text);
        changed
    };
    let crossed = swap(
        &xml,
        "messageRef=\"submit.result\"",
        "messageRef=\"appeal.result\"",
    );
    let captions = swap(&crossed, "Review result", "Appeal result");
    for xml in [&crossed, &captions] {
        assert_eq!(refused(&yaml, xml).code, "coordinator.procedure.invalid");
    }
    // The binding has to agree, and a wait still needs its call to come first.
    let bindings = swap(&yaml, "{step: submit,", "{step: appeal,");
    assert_eq!(
        refused(&bindings, &xml).code,
        "coordinator.procedure.invalid"
    );
    let error = refused(&bindings, &crossed);
    assert!(
        error.to_string().contains("not submitted on every route"),
        "{error}"
    );
}

#[test]
fn diagram_elements_are_presentation_only_and_refer_to_real_elements() {
    let diagram = r#"<d:BPMNDiagram xmlns:d="http://www.omg.org/spec/BPMN/20100524/DI"
 xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI">
   <d:BPMNPlane bpmnElement="Process_1">
     <d:BPMNShape bpmnElement="route"><dc:Bounds x="4" y="10" width="50" height="50"/></d:BPMNShape>
     <d:BPMNEdge bpmnElement="F1"><di:waypoint x="0" y="3"/><di:waypoint x="4" y="10"/></d:BPMNEdge>
   </d:BPMNPlane>
 </d:BPMNDiagram></definitions>"#;
    let xml = XML.replace("</definitions>", diagram);
    let loaded = Definition::load(project(PROJECT, &xml).path()).unwrap();
    let plain = Definition::load(project(PROJECT, XML).path()).unwrap();
    assert_eq!(loaded.digest, plain.digest);
    for (from, to) in [
        ("bpmnElement=\"route\"", "bpmnElement=\"F2\""),
        ("bpmnElement=\"F1\"", "bpmnElement=\"missing\""),
        ("width=\"50\"", "width=\"NaN\""),
        ("<d:BPMNPlane ", "<d:BPMNPlane rs:correction=\"true\" "),
        ("</d:BPMNPlane>", "<manualTask id=\"fake\"/></d:BPMNPlane>"),
    ] {
        assert!(refused(PROJECT, &xml.replace(from, to))
            .code
            .starts_with("coordinator.procedure."));
    }
}

#[test]
fn named_gateway_flows_must_show_the_exact_case() {
    let named = XML.replace("id=\"F2\"", r#"id="F2" name="approved""#);
    let plain = Definition::load(project(PROJECT, XML).path()).unwrap();
    let loaded = Definition::load(project(PROJECT, &named).path()).unwrap();
    assert_eq!(plain.digest, loaded.digest);
    for name in ["rejected", "Approved", "approved ", ""] {
        let xml = named.replace("name=\"approved\"", &format!("name=\"{name}\""));
        let error = refused(PROJECT, &xml);
        assert_eq!(error.code, "coordinator.procedure.invalid");
        assert!(error.to_string().contains("conditionExpression"), "{error}");
    }
}

#[test]
fn duplicate_bpmn_labels_point_to_the_bound_nodes_and_explain_where_to_rename_them() {
    let xml = XML.replace("<endEvent ", r#"<endEvent name="Decision" "#);
    let root = project(PROJECT, &xml);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(root.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    let warning = &report["diagnostics"][0];
    assert_eq!(
        warning["code"], "coordinator.project.duplicate-step-label",
        "{report}"
    );
    assert_eq!(warning["path"], "/workflow/bindings/issue");
    assert!(warning["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("procedure.bpmn"));
}

#[test]
fn subprocess_diagrams_are_optional_scoped_and_presentation_only() {
    let root = r#"<d:BPMNDiagram><d:BPMNPlane bpmnElement="P">
      <d:BPMNShape bpmnElement="wait"><dc:Bounds x="2" y="8" width="50" height="40"/></d:BPMNShape>
    </d:BPMNPlane></d:BPMNDiagram>"#;
    // bpmn-js adds an empty plane when saving a collapsed subprocess.
    let empty = r#"<d:BPMNDiagram><d:BPMNPlane bpmnElement="wait" /></d:BPMNDiagram>"#;
    let nested = r#"<d:BPMNDiagram><d:BPMNPlane bpmnElement="wait">
      <d:BPMNShape bpmnElement="M"><dc:Bounds x="4" y="1" width="30" height="30"/><d:BPMNLabel/></d:BPMNShape>
      <d:BPMNEdge bpmnElement="inside1"><di:waypoint x="0" y="2"/><di:waypoint x="4" y="1"/></d:BPMNEdge>
    </d:BPMNPlane></d:BPMNDiagram>"#;
    let with_diagrams = |diagrams: &str| {
        WAIT.replace("<definitions ", r#"<definitions xmlns:d="http://www.omg.org/spec/BPMN/20100524/DI"
 xmlns:dc="http://www.omg.org/spec/DD/20100524/DC" xmlns:di="http://www.omg.org/spec/DD/20100524/DI" "#)
        .replace("</definitions>", &format!("{diagrams}</definitions>"))
    };
    let plain = Definition::load(project(REVIEW, WAIT).path()).unwrap();
    for diagrams in [format!("{root}{empty}"), format!("{nested}{root}")] {
        let loaded = Definition::load(project(REVIEW, &with_diagrams(&diagrams)).path()).unwrap();
        assert_eq!(plain.digest, loaded.digest);
    }
    for diagrams in [
        format!("{root}{empty}{nested}"),
        format!("{root}{root}"),
        root.replace("\"wait\"", "\"S\""),
        format!("{root}{empty}")
            .replace("Plane bpmnElement=\"wait\"", "Plane bpmnElement=\"submit\""),
        format!("{root}{nested}").replace("\"M\"", "\"submit\""),
        format!("{root}{nested}").replace("\"inside1\"", "\"F1\""),
        format!("{root}{nested}").replace("height=\"30\"", "height=\"-1\""),
        format!("{root}{nested}").replace("<d:BPMNLabel/>", "<d:BPMNLabel/><d:BPMNLabel/>"),
    ] {
        assert_eq!(
            refused(REVIEW, &with_diagrams(&diagrams)).code,
            "coordinator.procedure.invalid"
        );
    }
}

#[test]
fn inline_projects_reject_an_ambiguous_source_and_ignore_inactive_drafts() {
    let inline = PROJECT
        .replace(
            "procedure: procedure.bpmn\n  bindings:",
            "start: route\n  steps:",
        )
        .replace(
            "expected: approved",
            "cases: {approved: issue, rejected: decline}",
        );
    let root = project(&inline, XML);
    let error = Definition::load(root.path())
        .err()
        .expect("two routing sources");
    assert_eq!(error.code, "coordinator.procedure.source");
    fs::rename(
        root.path().join("procedure.bpmn"),
        root.path().join("inspection.draft.bpmn"),
    )
    .unwrap();
    let loaded = Definition::load(root.path()).unwrap();
    let bpmn = Definition::load(project(PROJECT, XML).path()).unwrap();
    assert_eq!(loaded.digest, bpmn.digest);
    assert!(!loaded.snapshot().unwrap().contains("Send permit"));
}

#[test]
fn timer_date_and_service_deadline_come_from_the_process() {
    let yaml = r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: calendar, version: "1"}
workflow:
  input:
    type: object
    properties:
      at: {type: string, format: date-time}
    required: [at]
    additionalProperties: false
  deadlineSeconds: 3600
  procedure: procedure.bpmn
  bindings:
    wait: {type: wait-until, waitUntil: {type: input, path: /at}}
    done: {type: finish, outcome: done}
    escalate: {type: finish, outcome: late}
  outcomes:
    done: {type: "null"}
    late: {type: "null"}
"#;
    let xml = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
 xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" targetNamespace="urn:review">
 <process id="P" isExecutable="true" rs:serviceDeadlineSeconds="60" rs:onDeadline="escalate">
   <startEvent id="Start"/>
   <intermediateCatchEvent id="wait"><timerEventDefinition><timeDate>waitUntil</timeDate></timerEventDefinition></intermediateCatchEvent>
   <endEvent id="done"/>
   <endEvent id="escalate"/>
   <sequenceFlow id="F1" sourceRef="Start" targetRef="wait"/>
   <sequenceFlow id="F2" sourceRef="wait" targetRef="done"/>
 </process>
</definitions>"#;
    let loaded = Definition::load(project(yaml, xml).path()).unwrap();
    let deadline = loaded.workflow.service_deadline.unwrap();
    assert_eq!(deadline.seconds, 60);
    assert_eq!(deadline.next, "escalate");
    for (from, to) in [
        ("waitUntil", "now"),
        ("rs:onDeadline=\"escalate\"", ""),
        ("rs:onDeadline=\"escalate\"", "rs:onDeadline=\"unknown\""),
    ] {
        assert!(refused(yaml, &xml.replace(from, to))
            .code
            .starts_with("coordinator.procedure."));
    }
}

#[test]
fn cancellation_is_separate_from_the_terminal_timeout() {
    let xml = WAIT.replace("<process ",r#"<message id="Cancel" name="Stop waiting"/><process "#)
        .replace("<endEvent id=\"done\"/>",r#"<endEvent id="done"/>
          <boundaryEvent id="cancel" attachedToRef="wait"><messageEventDefinition messageRef="Cancel"/></boundaryEvent>
          <sequenceFlow id="F5" sourceRef="cancel" targetRef="late"/>
          <endEvent id="Expired" rs:terminal="timeout"/>"#)
        .replace("sourceRef=\"timer\" targetRef=\"late\"", "sourceRef=\"timer\" targetRef=\"Expired\"");
    let loaded = Definition::load(project(REVIEW, &xml).path()).unwrap();
    let Step::WaitFor {
        on_timeout,
        on_cancel,
        ..
    } = &loaded.workflow.steps["wait"]
    else {
        panic!()
    };
    assert_eq!(on_cancel.as_deref(), Some("late"));
    assert!(on_timeout.is_none());
    for name in ["", r#"name="Annuler""#, r#"name="submit.result""#] {
        let renamed = xml.replace(r#"name="Stop waiting""#, name);
        assert_ne!(renamed, xml);
        assert_eq!(
            Definition::load(project(REVIEW, &renamed).path())
                .unwrap()
                .digest,
            loaded.digest
        );
    }
    let crossed = xml
        .replace("messageRef=\"Cancel\"", "messageRef=\"@\"")
        .replace("messageRef=\"submit.result\"", "messageRef=\"Cancel\"")
        .replace("messageRef=\"@\"", "messageRef=\"submit.result\"");
    for changed in [
        xml.replace("messageRef=\"Cancel\"", "messageRef=\"submit.result\""),
        xml.replace("messageRef=\"submit.result\"", "messageRef=\"Cancel\""),
        crossed
            .replace("Stop waiting", "@")
            .replace("Review result", "Stop waiting")
            .replace('@', "Review result"),
        crossed,
        xml.replace("\"Cancel\"", "\"cancelled\""),
        xml.replace("message id=\"Cancel\"", "message id=\"Other\""),
    ] {
        assert_ne!(changed, xml);
        assert_eq!(
            refused(REVIEW, &changed).code,
            "coordinator.procedure.invalid"
        );
    }
    assert!(refused(
        REVIEW,
        &xml.replace("targetRef=\"late\"", "targetRef=\"Expired\"")
    )
    .code
    .starts_with("coordinator.procedure."));
}

#[cfg(feature = "schema")]
#[test]
fn generated_schema_enforces_source_exclusivity_and_no_binding_routes() {
    let schema: serde_json::Value =
        serde_json::from_str(&registry_coordinator::authoring::project_schema().unwrap()).unwrap();
    let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
    let mut document = registry_platform_yaml::Reader::new("workflow.yaml")
        .scan(PROJECT.as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    assert!(validator.is_valid(&document));
    document["workflow"]["start"] = json!("route");
    assert!(!validator.is_valid(&document));
    document["workflow"]
        .as_object_mut()
        .unwrap()
        .remove("start");
    document["workflow"]["bindings"]["route"]["cases"] = json!({"approved":"decline"});
    assert!(!validator.is_valid(&document));
}

#[test]
fn a_policy_can_offer_a_subset_of_gateway_statuses_to_an_officer() {
    let xml = XML.replace("approved rejected", "approved");
    let loaded = Definition::load(project(PROJECT, &xml).path()).unwrap();
    assert_eq!(
        loaded.workflow.presentation.steps["route"]["procedure"]["choices"],
        json!(["approved"])
    );
    for choices in ["", "approved approved", "unknown"] {
        assert!(refused(PROJECT, &XML.replace("approved rejected", choices))
            .code
            .starts_with("coordinator.procedure."));
    }
}

#[test]
fn errors_resolve_to_typed_call_routes_and_still_obey_operation_contracts() {
    let yaml = PROJECT.replace("workflow:", "operations:\n  lookup: {uses: breg.read-record/v1, connection: registry}\nworkflow:")
        .replace("    route:\n      type: choose\n      choose: {type: input, path: /answer}\n      expected: approved", r#"    lookup:
      type: call
      operation: lookup
      input:
        type: fields
        fields:
          collection: {type: literal, value: people}
          recordId: {type: literal, value: synthetic-record}"#);
    let xml = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:registry">
        <error id="Unavailable" errorCode="failure"/>
        <process id="P" isExecutable="true">
          <startEvent id="Start"/>
          <serviceTask id="lookup"/>
          <boundaryEvent id="fault" attachedToRef="lookup"><errorEventDefinition errorRef="Unavailable"/></boundaryEvent>
          <endEvent id="issue"/>
          <endEvent id="decline"/>
          <sequenceFlow id="F1" sourceRef="Start" targetRef="lookup"/>
          <sequenceFlow id="F2" sourceRef="lookup" targetRef="issue"/>
          <sequenceFlow id="F3" sourceRef="fault" targetRef="decline"/>
        </process>
    </definitions>"#;
    let loaded = Definition::load(project(&yaml, xml).path()).unwrap();
    let Step::Call {
        on_failure,
        on_declared_refusal,
        ..
    } = &loaded.workflow.steps["lookup"]
    else {
        panic!()
    };
    assert_eq!(on_failure.as_deref(), Some("decline"));
    assert!(on_declared_refusal.is_none());
    let party = yaml
        .replace("workflow:", "workflow:\n  actingFor: {type: context}")
        .replace("operation: lookup", "operation: lookup\n      as: party");
    let root = project(&party, xml);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(root.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    let warning = &report["diagnostics"][0];
    assert_eq!(warning["path"], "/workflow/bindings/lookup/as");
    assert!(warning["suggestedAction"]
        .as_str()
        .unwrap()
        .contains("procedure.bpmn"));
    let mismatch = refused(&yaml, &xml.replace("failure", "declared-refusal"));
    assert_eq!(mismatch.field.as_deref(), Some("/workflow/bindings/lookup"));
    assert!(mismatch.diagnostics[0]
        .source
        .as_ref()
        .unwrap()
        .line
        .is_some());
    for (from, to) in [
        ("errorRef=\"Unavailable\"", "errorRef=\"Unknown\""),
        ("failure", "unknown"),
    ] {
        assert!(refused(&yaml, &xml.replace(from, to))
            .code
            .starts_with("coordinator.procedure."));
    }
}

#[cfg(unix)]
#[test]
fn the_procedure_must_be_a_bounded_regular_asset_in_the_project() {
    let root = project(PROJECT, XML);
    let path = root.path().join("procedure.bpmn");
    let draft = root.path().join("inspection.draft.bpmn");
    fs::rename(&path, &draft).unwrap();
    let err = || {
        Definition::load(root.path())
            .err()
            .expect("invalid procedure file")
    };
    assert_eq!(err().code, "coordinator.procedure.read");
    std::os::unix::fs::symlink(&draft, &path).unwrap();
    assert_eq!(err().code, "coordinator.procedure.read");
    assert_eq!(
        refused(PROJECT, &" ".repeat(1_048_577)).code,
        "coordinator.procedure.size"
    );
}

#[test]
fn certification_requires_correlated_reports_and_an_independent_decision() {
    use registry_coordinator::scenarios::{self, Wait};
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/seed-certification");
    let definition = Definition::load(&root).unwrap();
    for (stage, field, wrong) in [
        ("inspection", "application", json!("another")),
        ("inspection", "visitRecorded", json!(false)),
        ("assignment", "revision", json!("another")),
        ("assignment", "lot", json!(null)),
        ("laboratory", "lot", json!("another")),
        ("laboratory", "germination", json!(null)),
        ("laboratory", "cleaning", json!(null)),
        ("laboratory", "cleaning", json!("failed")),
        ("laboratory", "germination", json!("failed")),
        ("review", "report", json!("laboratory")),
        ("review", "review", json!(null)),
        ("decision", "review", json!("another")),
        ("decision", "separateOfficer", json!(false)),
        ("decision", "finding", json!("recommended")),
    ] {
        let mut fixture = scenarios::load(&root.join("fixtures/certified.yaml")).unwrap();
        let case = &mut fixture.cases[0];
        let Wait::Observations { responses } =
            case.waits.get_mut(&format!("await-{stage}")).unwrap()
        else {
            panic!()
        };
        let body = responses.last_mut().unwrap()["body"]
            .as_object_mut()
            .unwrap();
        if wrong.is_null() {
            assert!(body.remove(field).is_some());
        } else {
            body.insert(field.into(), wrong);
        }
        let finding = scenarios::run(&definition, case)
            .err()
            .expect("mismatched evidence must never certify a lot");
        assert!(
            finding.code.ends_with("wait-observation"),
            "{stage}/{field} {finding}"
        );
    }
}

#[test]
fn only_an_explicit_casework_subprocess_can_select_completion_time() {
    let marked = WAIT.replace("<subProcess ", r#"<subProcess rs:cutoff="completedAt" "#);
    let initial = Definition::load(project(REVIEW, WAIT).path()).unwrap();
    let original: serde_json::Value = serde_json::from_str(&initial.snapshot().unwrap()).unwrap();
    assert!(original["workflow"].get("completionCutoffs").is_none());
    let changed = Definition::load(project(REVIEW, &marked).path()).unwrap();
    assert_ne!(initial.digest, changed.digest);
    let restored = Definition::from_snapshot(&changed.snapshot().unwrap()).unwrap();
    let frozen = serde_json::to_value(&restored.workflow).unwrap();
    assert_eq!(frozen["completionCutoffs"], json!(["wait"]));
    assert_eq!(
        restored.explain().unwrap()["presentation"]["steps"]["wait"]["procedure"]["cutoff"],
        "completedAt"
    );
    for xml in [
        marked.replace("completedAt", "readAt"),
        marked.replace("rs:cutoff", "cutoff"),
        WAIT.replace("<serviceTask ", r#"<serviceTask rs:cutoff="completedAt" "#),
        WAIT.replace(
            "<boundaryEvent ",
            r#"<boundaryEvent rs:cutoff="completedAt" "#,
        ),
        WAIT.replace(
            "<intermediateCatchEvent ",
            r#"<intermediateCatchEvent rs:cutoff="completedAt" "#,
        ),
    ] {
        assert_eq!(refused(REVIEW, &xml).code, "coordinator.procedure.invalid");
    }
    assert_eq!(
        refused(
            &REVIEW.replace("type: wait-for,", "type: wait-for, cutoff: completedAt,"),
            WAIT
        )
        .code,
        "coordinator.procedure.cutoff"
    );
}

#[test]
fn bpmn_warnings_name_the_bound_wait_and_the_timer_that_needs_changing() {
    let invalid = refused(REVIEW, &WAIT.replace("P14D", "P31D"));
    assert_eq!(invalid.field.as_deref(), Some("/workflow/bindings/wait"));
    assert!(invalid
        .suggested_action
        .as_deref()
        .unwrap()
        .contains("procedure.bpmn"));
    let yaml = REVIEW
        .replace(
            "operations:",
            "contracts:\n  facilities: {type: breg, source: facilities.json}\noperations:",
        )
        .replace(
            "casework.submit-review-request/v1",
            "breg.read-proposal/v1\n    action: {contract: facilities, id: correct-address}",
        )
        .replace("name: result", "name: proposal")
        .replace("2592000", "31536000")
        .replace("    late: {type: finish, outcome: late}\n", "")
        .replace("    late: {type: \"null\"}\n", "");
    let xml = WAIT
        .replace("submit.result", "submit.proposal")
        .replace("P14D", "P91D")
        .replace("id=\"late\"", "id=\"late\" rs:terminal=\"timeout\"");
    let root = project(&yaml, &xml);
    fs::write(
        root.path().join("facilities.json"),
        include_str!("fixtures/breg-contracts/facilities.contract.json"),
    )
    .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "check"])
        .arg(root.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(output.status.success(), "{report}");
    let (unowned, warnings): (Vec<_>, Vec<_>) = report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["code"] != "coordinator.case.long")
        .partition(|finding| finding["code"] == "coordinator.follow-up.stopped-unowned");
    assert_eq!((unowned.len(), warnings.len()), (1, 2), "{report}");
    for finding in warnings {
        assert_eq!(finding["path"], "/workflow/bindings/wait");
        assert!(
            finding["suggestedAction"]
                .as_str()
                .unwrap()
                .contains("procedure.bpmn"),
            "{finding}"
        );
        assert!(!finding["message"].as_str().unwrap().contains("onTimeout"));
    }
    fs::write(
        root.path().join("procedure.bpmn"),
        xml.replace("<subProcess ", r#"<subProcess rs:cutoff="completedAt" "#),
    )
    .unwrap();
    let invalid = Definition::load(root.path())
        .err()
        .expect("a Proposal follow has no Casework completion time");
    assert!(invalid.code.ends_with("definition.cutoff"), "{invalid}");
}
