// SPDX-License-Identifier: Apache-2.0
//! A conditional notice is a side effect of one wait, never a second decision path.
use registry_coordinator::definition::{Definition, Step};
use std::fs;

const PROJECT: &str = r#"apiVersion: id.registrystack.org/formats/coordinator/project/v1
kind: CoordinatorProject
project: {id: review, version: "1"}
operations:
  request: {uses: casework.submit-review-request/v1, connection: review}
  notify: {uses: messaging.submit-message/v1, connection: notices}
workflow:
  input: {operationInput: request}
  deadlineSeconds: 2592000
  procedure: procedure.bpmn
  processId: permit
  workLists:
    permits: {label: Permits office}
    operations: {label: Operations}
  deadlineFollowUp: {office: operations, work: Check outstanding work}
  bindings:
    submit: {type: call, operation: request, input: {type: input}}
    wait: {type: wait-for, cutoff: completedAt, completion: {step: submit, name: result}}
    remind:
      type: call
      operation: notify
      input:
        type: literal
        value:
          senderProfile: transactional
          to: {email: permits@example.invalid}
          template: {id: pending-review, version: "1"}
          locale: en
          data: {}
    done: {type: finish, outcome: reviewed}
    late:
      type: finish
      outcome: late
      followUp: {office: permits, work: Check the original request}
  outcomes:
    reviewed: {type: "null"}
    late: {type: "null"}
"#;

const XML: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" targetNamespace="urn:permit">
 <message id="submit.result" name="Review result"/>
 <process id="permit" isExecutable="true">
   <startEvent id="Start"/>
   <serviceTask id="submit"/>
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
   <boundaryEvent id="notice" attachedToRef="wait" cancelActivity="false">
     <timerEventDefinition><timeDuration>P7D</timeDuration></timerEventDefinition>
   </boundaryEvent>
   <exclusiveGateway id="check" name="Review still pending?"/>
   <serviceTask id="remind" name="Ask the office to check the review"/>
   <endEvent id="sent"/>
   <sequenceFlow id="N1" sourceRef="notice" targetRef="check"/>
   <sequenceFlow id="N2" sourceRef="check" targetRef="remind"><conditionExpression>pending</conditionExpression></sequenceFlow>
   <sequenceFlow id="N3" sourceRef="check" targetRef="sent"><conditionExpression>settled</conditionExpression></sequenceFlow>
   <sequenceFlow id="N4" sourceRef="remind" targetRef="sent"/>
   <endEvent id="done"/>
   <endEvent id="late"/>
   <sequenceFlow id="F1" sourceRef="Start" targetRef="submit"/>
   <sequenceFlow id="F2" sourceRef="submit" targetRef="wait"/>
   <sequenceFlow id="F3" sourceRef="wait" targetRef="done"/>
   <sequenceFlow id="F4" sourceRef="timer" targetRef="late"/>
 </process>
</definitions>"#;

fn load(project: &str, xml: &str) -> registry_coordinator::Result<Definition> {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), project).unwrap();
    fs::write(root.path().join("procedure.bpmn"), xml).unwrap();
    Definition::load(root.path())
}

#[test]
fn a_reminder_survives_packaging_without_entering_the_main_path() {
    let definition = load(PROJECT, XML).unwrap();
    let restored = Definition::from_snapshot(&definition.snapshot().unwrap()).unwrap();
    let flow = &restored.workflow;
    assert_eq!(flow.steps.len(), 4);
    assert!(
        matches!(&flow.steps["wait"], Step::WaitFor { timeout_seconds: Some(1209600), next, on_timeout: Some(late), .. } if next == "done" && late == "late")
    );
    assert_eq!(flow.reminders["wait"].after_seconds, 604800);
    assert_eq!(flow.reminders["wait"].call.alias, "notify");
    assert!(flow.connections.contains_key("notices"));
    assert_eq!(flow.follow_up["late"].office, "permits");
    assert_eq!(
        flow.deadline_follow_up.as_ref().unwrap().office,
        "operations"
    );
    assert_eq!(
        flow.presentation.steps["late"]["procedure"]["handoverOwner"],
        "Permits office"
    );
    assert_eq!(
        flow.presentation.steps["wait"]["procedure"]["reminder"]["task"],
        "remind"
    );
}

#[test]
fn only_an_isolated_pending_branch_can_send_before_the_cutoff() {
    for (from, to) in [
        ("P7D", "P14D"),
        ("P7D", "P15D"),
        ("P7D", "PT0S"),
        ("cancelActivity=\"false\"", "cancelActivity=\"true\""),
        (
            "attachedToRef=\"wait\" cancelActivity=\"false\"",
            "attachedToRef=\"submit\" cancelActivity=\"false\"",
        ),
        ("targetRef=\"check\"", "targetRef=\"remind\""),
        (">pending<", ">settled<"),
        (">settled<", ">unknown<"),
        (
            "sourceRef=\"remind\" targetRef=\"sent\"",
            "sourceRef=\"remind\" targetRef=\"wait\"",
        ),
        ("targetRef=\"done\"", "targetRef=\"remind\""),
        ("targetRef=\"late\"", "targetRef=\"sent\""),
        ("id=\"permit\"", "id=\"different\""),
    ] {
        let error = load(PROJECT, &XML.replace(from, to)).err().expect(from);
        assert_eq!(
            error.code, "coordinator.procedure.invalid",
            "{from} {error}"
        );
    }
}

#[test]
fn reminder_needs_a_review_cutoff_and_a_messaging_binding() {
    for (from, to) in [
        ("cutoff: completedAt, ", ""),
        ("completedAt", "readAt"),
        ("operation: notify", "operation: request"),
        ("operation: notify", "operation: missing"),
        ("    remind:", "    elsewhere:"),
    ] {
        assert!(load(&PROJECT.replace(from, to), XML).is_err(), "{from}");
    }
}

#[test]
fn both_handover_sites_must_resolve_a_prepared_list() {
    for (name, site) in [("permits", "late"), ("operations", "deadlineFollowUp")] {
        let project = PROJECT.replace(&format!("office: {name}"), "office: missing");
        let error = load(&project, XML).err().expect(name);
        let diagnostic = format!("{error:?}");
        assert!(
            diagnostic.contains(site) && diagnostic.contains("missing"),
            "{diagnostic}"
        );
    }
}

#[test]
fn permit_cli_reports_submission_and_handover_separately() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let run = std::process::Command::new(env!("CARGO_BIN_EXE_coordinatorctl"))
        .args(["--format", "json", "test"])
        .arg(project)
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert!(run.status.success(), "{report}");
    let case = |name: &str| {
        report["fixtures"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()
    };
    let early = case("approved-assessed-and-recorded");
    assert!(early.get("reminders").is_none());
    let late = case("reply-on-day-ten");
    assert_eq!(late["reminders"][0]["elapsedSeconds"], 604800);
    assert_eq!(late["outcome"], "approved");
    assert!(late.get("followUp").is_none());
    let expired = case("review-times-out");
    assert_eq!(expired["reminders"][0]["status"], "uncertain");
    assert_eq!(expired["followUp"], "permits");
    let deadline = case("run-deadline");
    assert_eq!(deadline["state"], "deadline-exceeded");
    assert_eq!(deadline["followUp"], "permits");
    assert!(deadline.get("reminders").is_none());
}

#[test]
fn an_unresolved_decision_requires_handover_at_both_limits() {
    for (key, site) in [
        ("deadlineFollowUp:", "deadlineFollowUp"),
        ("followUp:", "late"),
    ] {
        let project = PROJECT
            .lines()
            .filter(|line| !line.trim_start().starts_with(key))
            .collect::<Vec<_>>()
            .join("\n");
        let error = load(&project, XML).err().expect(site);
        assert_eq!(error.code, "coordinator.procedure.handover", "{error}");
        assert!(error
            .field
            .as_deref()
            .is_some_and(|path| path.contains(site)));
    }
}

#[test]
fn shortening_the_stop_to_the_reminder_instant_requires_removing_the_notice() {
    let shortened = XML.replace("P14D", "P7D");
    assert!(load(PROJECT, &shortened).is_err());
    let mut xml = shortened;
    xml.replace_range(
        xml.find("<boundaryEvent id=\"notice\"").unwrap()
            ..xml.find("<endEvent id=\"done\"").unwrap(),
        "",
    );
    assert!(
        load(PROJECT, &xml).is_err(),
        "a stranded notice binding must fail"
    );
    let mut project = PROJECT.to_string();
    project.replace_range(
        project.find("    remind:").unwrap()..project.find("    done:").unwrap(),
        "",
    );
    let definition = load(&project, &xml).unwrap();
    assert!(definition.workflow.reminders.is_empty());
    assert!(matches!(
        definition.workflow.steps["wait"],
        Step::WaitFor {
            timeout_seconds: Some(604800),
            ..
        }
    ));
    assert_eq!(definition.workflow.follow_up["late"].office, "permits");
    assert!(load(&project.replace("cutoff: completedAt, ", ""), &xml).is_err());
}

#[test]
fn duplicate_cutoffs_cannot_compete_for_authority() {
    let xml = XML.replace("<subProcess ", r#"<subProcess xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" rs:cutoff="completedAt" "#);
    let error = load(PROJECT, &xml).err().unwrap();
    assert_eq!(error.code, "coordinator.procedure.invalid");
    assert!(error.message.contains("cutoff"));
}

#[test]
fn shared_decision_endings_keep_four_distinct_paths_and_labels() {
    for (project, end) in [
        ("permit-decision", "not-decided"),
        ("revise-application", "not-approved"),
    ] {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/examples")
            .join(project)
            .join("procedure.bpmn");
        let source = fs::read_to_string(path).unwrap();
        let doc = roxmltree::Document::parse(&source).unwrap();
        let mut paths = std::collections::BTreeSet::new();
        let mut labels = Vec::new();
        for flow in doc.descendants().filter(|node| {
            node.attribute("sourceRef") == Some("decide")
                && node.attribute("targetRef") == Some(end)
        }) {
            let edge = doc
                .descendants()
                .find(|node| node.attribute("bpmnElement") == flow.attribute("id"))
                .unwrap();
            let point = |n: roxmltree::Node<'_, '_>, attr: &str| {
                n.attribute(attr).unwrap().parse::<i32>().unwrap()
            };
            let path: Vec<_> = edge
                .children()
                .filter(|n| n.tag_name().name() == "waypoint")
                .map(|n| (point(n, "x"), point(n, "y")))
                .collect();
            assert!(path.len() >= 2 && path.windows(2).all(|p| p[0] != p[1]));
            assert!(paths.insert(path), "{project} overlapping decision routes");
            let bounds = edge
                .descendants()
                .find(|n| n.tag_name().name() == "Bounds")
                .expect("Position each outcome label");
            let (x, y) = (point(bounds, "x"), point(bounds, "y"));
            let (right, bottom) = (x + point(bounds, "width"), y + point(bounds, "height"));
            assert!(
                labels
                    .iter()
                    .all(|&(left, top, r, b)| x >= r || right <= left || y >= b || bottom <= top),
                "{project} overlapping labels"
            );
            labels.push((x, y, right, bottom));
        }
        assert_eq!(paths.len(), 4);
    }
}

#[test]
fn permit_deployment_can_monitor_and_resolve_its_own_outstanding_work() {
    use registry_coordinator::{deployment, runtime::RuntimeConfig};
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let root = tempfile::tempdir().unwrap();
    let package = root.path().canonicalize().unwrap().join("package");
    let digest = deployment::package(&project, &package).unwrap();
    let runtime = fs::read_to_string(project.join("runtime.yaml"))
        .unwrap()
        .replace(
            "/opt/registry-coordinator/package",
            package.to_str().unwrap(),
        )
        .replace(&format!("sha256:{}", "0".repeat(64)), &digest);
    let path = root.path().canonicalize().unwrap().join("runtime.yaml");
    fs::write(&path, runtime).unwrap();
    let runtime = RuntimeConfig::load(&path).unwrap();
    let workflows = deployment::load_workflows(deployment::config(&runtime).unwrap()).unwrap();
    workflows.validate(&runtime).unwrap();
}

#[test]
fn late_decisions_require_the_named_wait_and_both_checked_paths() {
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let root = tempfile::tempdir().unwrap();
    fs::create_dir(root.path().join("generated")).unwrap();
    for file in [
        "generated/permits.contract.json",
        "functions.rhai",
        "procedure.bpmn",
    ] {
        fs::copy(project.join(file), root.path().join(file)).unwrap();
    }
    let original = fs::read_to_string(project.join("workflow.yaml")).unwrap();
    let enabled=original.replace("work: Check whether the officer task is still open.","work: Check whether the officer task is still open.\n        lateDecision: {from: await-review, policy: accept-late, limit: P2D}");
    let load = |source: &str| {
        fs::write(root.path().join("workflow.yaml"), source).unwrap();
        Definition::load(root.path())
    };
    let definition = load(&enabled).unwrap();
    let restored = Definition::from_snapshot(&definition.snapshot().unwrap()).unwrap();
    assert_eq!(
        restored.workflow.follow_up["review-timed-out"]
            .late_decision
            .as_ref()
            .unwrap()
            .limit_seconds,
        172800
    );
    assert_ne!(definition.digest, load(&original).unwrap().digest);
    for change in [
        enabled.replace("from: await-review", "from: request-review"),
        enabled.replace(
            "operation: refuse-application",
            "operation: approve-application",
        ),
    ] {
        let err = load(&change).err().unwrap();
        assert_eq!(err.code, "coordinator.definition.follow-up-evidence");
    }
    for duration in ["PT0S", "P367D", "PT", "2 days"] {
        let err = load(&enabled.replace("limit: P2D", &format!("limit: {duration}")))
            .err()
            .unwrap();
        assert_eq!(err.code, "coordinator.procedure.work-list");
    }
}

#[test]
fn both_permit_writes_use_the_reviewed_content_and_require_a_register_receipt() {
    use registry_coordinator::scenarios;
    use registry_platform_yaml::Reader;
    use serde_json::json;
    let project = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/examples/permit-decision");
    let definition = Definition::load(&project).unwrap();
    for (fixture, step) in [
        ("approved-assessed-and-recorded", "approve"),
        ("rejected-recorded-without-assessment", "refuse"),
    ] {
        let bytes = fs::read(project.join(format!("fixtures/{fixture}.yaml"))).unwrap();
        let mut case = Reader::new("fixture.yaml")
            .scan(&bytes)
            .unwrap()
            .unwrap()
            .to_json_value();
        let record = &case["replies"]["read-application"][0]["value"];
        let outputs =
            std::collections::BTreeMap::from([("read-application".to_owned(), record.clone())]);
        let command = definition.evaluate(step, &case["input"], &outputs).unwrap();
        let data = &record["data"];
        let reviewed = &case["waits"]["await-review"]["value"]["subject"];
        assert_eq!(data["recordId"], reviewed["id"]);
        assert_eq!(data["revisionId"], reviewed["version"]);
        // Only BReg issues the action-specific condition at preparation.
        assert_eq!(
            command,
            json!({"input":{
                "applicationId":reviewed["id"],
                "activity":data["domainData"]["activity"],
                "site":data["domainData"]["site"],
            }})
        );

        let mut mismatched = case.clone();
        mismatched["waits"]["await-review"]["value"]["subject"]["version"] = json!("2");
        let cases = scenarios::decode(&mismatched.to_string(), "fixture.yaml").unwrap();
        let error = scenarios::run(&definition, &cases.cases[0])
            .err()
            .expect("reject a different revision");
        assert_eq!(
            error.field.as_deref(),
            Some("/waits/await-review/value/subject")
        );

        case["replies"][step] = json!([{"type":"refused","code":"product-refused"}]);
        let mut path = case["expect"]["path"].as_array().unwrap().clone();
        path.pop();
        case["expect"] = json!({"path":path,"state":"refused","outcome":{"type":"none"}});
        let cases = scenarios::decode(&case.to_string(), "fixture.yaml").unwrap();
        let report = scenarios::run(&definition, &cases.cases[0]).unwrap();
        assert_eq!(report.path.last().map(String::as_str), Some(step));
        assert_eq!(report.state, "refused");
        assert!(report.outcome.is_none());
    }
}
