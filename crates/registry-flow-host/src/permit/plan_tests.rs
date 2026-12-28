// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_flow_core::{load, load_sources, Index};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

const PROCESS: &str = "processes/issue.bpmn";
const OFFICE: &str = "contracts/providers/casework.municipal.json";

fn policy(id: &str, version: &str) -> Policy {
    serde_json::from_value(json!({"id": id, "version": version, "digest": sha256_uri(b"test")}))
        .unwrap()
}

fn sources() -> Index<Vec<u8>> {
    load("../../products/flow/examples/permit")
        .unwrap()
        .sources()
        .clone()
}

fn reread_before(xml: &str, target: &str) -> String {
    let read = &xml[xml.find("<serviceTask").unwrap()..xml.find("<businessRuleTask").unwrap()];
    let again = read
        .replace("id=\"read\"", "id=\"again\"")
        .replace("id=\"submitted\"", "id=\"fresh\"");
    xml.replace(&format!(r#"targetRef="{target}""#), r#"targetRef="again""#)
        .replace("</process>", &format!(r#"
          {again}
          <sequenceFlow id="check" sourceRef="again" targetRef="fresh"/>
          <sequenceFlow id="still_current" sourceRef="fresh" targetRef="{target}">
            <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "current"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="changed_after_review" sourceRef="fresh" targetRef="replaced">
            <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "superseded"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="withdrawn_after_review" sourceRef="fresh" targetRef="withdrawals">
            <conditionExpression xsi:type="bpmn:tFormalExpression">again.status = "withdrawn"</conditionExpression>
          </sequenceFlow>
        </process>"#))
}

#[test]
fn another_read_after_approval_would_make_the_issue_proof_ambiguous() {
    let mut files = sources();
    let xml = reread_before(std::str::from_utf8(&files[PROCESS]).unwrap(), "issue");
    files.insert(PROCESS.into(), xml.into_bytes());
    let approved = files.get_mut("examples/approved.json").unwrap();
    let mut example: Value = serde_json::from_slice(approved).unwrap();
    example["responses"]["again"] = example["responses"]["read"].clone();
    let calls = example["expect"]["calls"].as_array_mut().unwrap();
    let mut extra = calls[0].clone();
    extra["step"] = json!("again");
    calls.insert(2, extra);
    *approved = serde_json::to_vec(&example).unwrap();
    let project = load_sources(files).unwrap();
    let report = project.test();
    assert!(report.diagnostics.is_empty(), "{:?}", report.diagnostics);
    assert_eq!(
        report.examples["examples/approved.json"].end.as_deref(),
        Some("issued")
    );
    assert_eq!(
        check_plan(&project.plan, &policy("street_event", "1")),
        Err(Error::Incompatible)
    );
}

#[test]
fn the_installed_policy_must_be_exported_even_without_a_local_review() {
    let project = load("../../products/flow/examples/quote").unwrap();
    assert_eq!(
        check_plan(&project.plan, &policy("street_event", "1")),
        Err(Error::Incompatible)
    );
    let permit = load("../../products/flow/examples/permit").unwrap();
    assert_eq!(
        check_plan(&permit.plan, &policy("street_event", "3")),
        Err(Error::Incompatible)
    );
}

#[test]
fn an_unused_exported_policy_does_not_authorize_the_selected_review() {
    let mut files = sources();
    let office = files.get_mut(OFFICE).unwrap();
    let mut export: Value = serde_json::from_slice(office).unwrap();
    let choices = export["operations"]["review"].as_array_mut().unwrap();
    let mut other = choices[0].clone();
    other["settings"]["policy"] = json!("other");
    choices.push(other);
    *office = serde_json::to_vec(&export).unwrap();
    let project = load_sources(files).unwrap();
    check_plan(&project.plan, &policy("street_event", "1")).unwrap();
    assert_eq!(
        check_plan(&project.plan, &policy("other", "1")),
        Err(Error::Incompatible)
    );
}

fn question(id: &str, office: &str, policy: &str, field: &str, code: &str, next: &str) -> String {
    format!(
        r#"
    <userTask id="{id}" name="Ask {office}">
      <extensionElements><flow:call ref="offices.ask" policy="{policy}" office="{office}" version="1">
        <flow:input name="subject" from="read.application"/>
        <flow:input name="venue" from="read.venue"/>
        <flow:input name="day" from="read.day"/>
      </flow:call></extensionElements>
    </userTask>
    <boundaryEvent id="{id}_limit" attachedToRef="{id}" cancelActivity="true">
      <timerEventDefinition><timeDuration>PT48H</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <exclusiveGateway id="{id}_status" gatewayDirection="Diverging" default="{id}_unable"/>
    <exclusiveGateway id="{id}_result" gatewayDirection="Diverging" default="{id}_no"/>
    <sequenceFlow id="{id}_done" sourceRef="{id}" targetRef="{id}_status"/>
    <sequenceFlow id="{id}_answered" sourceRef="{id}_status" targetRef="{id}_result">
      <conditionExpression xsi:type="bpmn:tFormalExpression">{id}.status = "answered"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="{id}_changed" sourceRef="{id}_status" targetRef="replaced">
      <conditionExpression xsi:type="bpmn:tFormalExpression">{id}.status = "superseded"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="{id}_withdrawn" sourceRef="{id}_status" targetRef="withdrawals">
      <conditionExpression xsi:type="bpmn:tFormalExpression">{id}.status = "withdrawn"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="{id}_yes" sourceRef="{id}_result" targetRef="{next}">
      <conditionExpression xsi:type="bpmn:tFormalExpression">{id}.{field} = "{code}"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="{id}_timeout" sourceRef="{id}_limit" targetRef="stopped"/>
    <sequenceFlow id="{id}_unable" sourceRef="{id}_status" targetRef="stopped"/>
    <sequenceFlow id="{id}_no" sourceRef="{id}_result" targetRef="stopped"/>
    "#
    )
}

fn office_sources(first: &str, extra: &str) -> Index<Vec<u8>> {
    let mut files = sources();
    files.retain(|name, _| !name.starts_with("examples/"));
    for name in [OFFICE, "contracts/providers/breg.events.json"] {
        files.insert(
            name.into(),
            std::fs::read(format!(
                "../../products/flow/examples/permit-resources/{name}"
            ))
            .unwrap(),
        );
    }
    let xml = std::str::from_utf8(&files[PROCESS]).unwrap()
        .replace("projection=\"permit_review\"", "projection=\"permit_review_attendance\"")
        .replace("policy=\"street_event\">", r#"policy="street_event" version="2">
          <flow:input name="attendance" from="read.attendance"/>"#)
        .replace(r#"<flow:input name="band" from="fee.band"/>"#, r#"
          <flow:input name="band" from="fee.band"/>
          <flow:input name="site" from="places.site"/>
          <flow:input name="access" from="fire.access"/>
          <flow:input name="capacity" from="fire.capacity"/>
          <flow:input name="conditions" from="fire.conditions"/>"#)
        .replace(r#"<extensionElements><flow:output name="reason" from="review.publicReason"/></extensionElements>"#, "")
        .replace(r#"sourceRef="known" targetRef="review""#, &format!(r#"sourceRef="known" targetRef="{first}""#))
        .replace("</process>", &format!(r#"
        {extra}
        {}
        {}
        <exclusiveGateway id="stopped" gatewayDirection="Converging"/>
        <sequenceFlow id="stop" sourceRef="stopped" targetRef="no_clearance"/>
        <endEvent id="no_clearance" name="No clearance"/>
      </process>"#, question("places","places","public_places","site","free","fire"),
        question("fire","fire","fire_safety","access","clear","review")));
    files.insert(PROCESS.into(), xml.into_bytes());
    files
}

fn offices(first: &str, extra: &str) -> Plan {
    load_sources(office_sources(first, extra)).unwrap().plan
}

pub(in crate::permit) fn hosted_offices() -> Plan {
    let mut files = office_sources("places", "");
    let manifest = std::str::from_utf8(&files["flow.yaml"])
        .unwrap()
        .replace("permit_issue:", "request:")
        .replace("version: \"1\"", "version: \"2\"");
    files.insert("flow.yaml".into(), manifest.into_bytes());
    files.insert(
        PROCESS.into(),
        std::fs::read("../../products/flow/integration/offices.bpmn").unwrap(),
    );
    load_sources(files).unwrap().plan
}

#[test]
fn hosted_offices_use_only_the_mapped_assessment_and_follow_replacements() {
    let plan = hosted_offices();
    let example: Value = serde_json::from_slice(&sources()["examples/approved.json"]).unwrap();
    let mut read = example["responses"]["read"].clone();
    read["attendance"] = json!(240);
    let subject = read["application"].clone();
    let mut replies = Index::new();
    for id in ["read", "places", "fire", "second", "review", "issue"] {
        for (status, end) in [
            ("superseded", "application_changed"),
            ("withdrawn", "withdrawn"),
        ] {
            let mut closed = json!({"status":status});
            if matches!(id, "places" | "fire" | "second") {
                closed["subject"] = subject.clone();
            }
            replies.insert(id.into(), closed);
            let progress = plan
                .advance("request", &example["input"], &replies)
                .unwrap();
            assert_eq!(progress.end.as_deref(), Some(end));
            assert_eq!(progress.calls.len(), replies.len());
            assert_eq!(progress.output, json!({}));
        }
        let answer = match id {
            "read" => read.clone(),
            "review" => example["responses"]["review"].clone(),
            "issue" => break,
            "places" => json!({"status":"answered","subject":subject,"site":"free"}),
            _ => {
                json!({"status":"answered","subject":subject,"access":"clear","capacity":240,"conditions":"Keep exit clear"})
            }
        };
        replies.insert(id.into(), answer);
    }
    let policy = policy("street_event", "2");
    check_plan(&plan, &policy).unwrap();
    for step in ["review", "issue"] {
        let selected = plan.processes["request"].receipt_sources(step).unwrap();
        assert!(selected.contains_key("fire") && selected.contains_key("places"));
        assert!(!selected.contains_key("second"));
        let mut mixed = plan.clone();
        mixed
            .processes
            .get_mut("request")
            .unwrap()
            .steps
            .get_mut(step)
            .unwrap()
            .inputs
            .insert(
                "capacity".into(),
                registry_flow_core::Mapping::From("second.capacity".into()),
            );
        assert_eq!(check_plan(&mixed, &policy), Err(Error::Incompatible));
    }
}

#[test]
fn an_extra_answer_is_still_in_the_run_when_only_the_second_answer_is_mapped() {
    let policy = policy("street_event", "2");
    check_plan(&offices("places", ""), &policy).unwrap();
    let extra = question("early", "places", "public_places", "site", "free", "places");
    let plan = offices("early", &extra);
    let example: Value = serde_json::from_slice(&sources()["examples/approved.json"]).unwrap();
    let mut read = example["responses"]["read"].clone();
    read["attendance"] = json!(240);
    let places = json!({"status":"answered","subject":read["application"],"site":"free"});
    let fire = json!({"status":"answered","subject":read["application"],"access":"clear","capacity":240,"conditions":"Keep exit clear"});
    let replies = Index::from([
        ("read".into(), read),
        ("early".into(), places.clone()),
        ("places".into(), places),
        ("fire".into(), fire),
    ]);
    let progress = plan
        .advance("permit_issue", &example["input"], &replies)
        .unwrap();
    assert_eq!(progress.next.unwrap().step, "review");
    assert_eq!(
        plan.processes["permit_issue"].steps["review"].evidence_sources(),
        ["places.site", "fire.access"]
    );
    check_plan(&plan, &policy).unwrap();
    for step in ["review", "issue"] {
        let selected = plan.processes["permit_issue"]
            .receipt_sources(step)
            .unwrap();
        assert!(selected.contains_key("places") && !selected.contains_key("early"));
    }
}

#[test]
fn an_expired_office_step_also_leaves_a_confirmed_effect() {
    let extra = question(
        "early",
        "places",
        "public_places",
        "site",
        "free",
        "stopped",
    )
    .replace(
        r#"sourceRef="early_limit" targetRef="stopped""#,
        r#"sourceRef="early_limit" targetRef="places""#,
    );
    let plan = offices("early", &extra);
    check_plan(&plan, &policy("street_event", "2")).unwrap();
    let selected = plan.processes["permit_issue"]
        .receipt_sources("review")
        .unwrap();
    assert!(selected.contains_key("places") && !selected.contains_key("early"));
}

#[test]
fn the_same_office_on_a_separate_route_does_not_contribute_a_proof() {
    let alternative = question(
        "early",
        "places",
        "public_places",
        "site",
        "free",
        "stopped",
    );
    let split = format!(
        r#"
        <exclusiveGateway id="choice" gatewayDirection="Diverging" default="ordinary"/>
        <sequenceFlow id="ordinary" sourceRef="choice" targetRef="places"/>
        <sequenceFlow id="other" sourceRef="choice" targetRef="early">
          <conditionExpression xsi:type="bpmn:tFormalExpression">fee.band = "lower"</conditionExpression>
        </sequenceFlow>
        {alternative}"#
    );
    check_plan(&offices("choice", &split), &policy("street_event", "2")).unwrap();
}

#[test]
fn the_shipped_ordinary_and_timed_permits_still_bind() {
    for name in ["permit", "permit-timed"] {
        let project = load(format!("../../products/flow/examples/{name}")).unwrap();
        check_plan(&project.plan, &policy("street_event", "1")).unwrap();
    }
}

fn publication(mut files: Index<Vec<u8>>, reread: Option<&str>) -> Plan {
    let mut manifest = String::from_utf8(files["flow.yaml"].clone())
        .unwrap()
        .replace(
            "[register, offices]",
            "[register, offices, renderer, store, notices]",
        );
    for (alias, provider) in [
        ("renderer", "render.certificates"),
        ("store", "documents.municipal"),
        ("notices", "messaging.counter"),
    ] {
        manifest.push_str(&format!("\n  {alias}: {provider}\n"));
        let name = format!("contracts/providers/{provider}.json");
        let bytes = std::fs::read(format!(
            "../../products/flow/examples/permit-resources/{name}"
        ))
        .unwrap();
        files.insert(name, bytes);
    }
    files.insert("flow.yaml".into(), manifest.into_bytes());
    let mut xml = std::str::from_utf8(&files[PROCESS]).unwrap()
        .replace(r#"targetRef="issued""#, r#"targetRef="make""#)
        .replace(r#"targetRef="refused""#, r#"targetRef="reason""#)
        .replace("</process>", r#"
        <serviceTask id="make" name="Render"><extensionElements>
          <flow:call ref="renderer.render" template="permit" version="1" documentType="permit">
            <flow:input name="permit" from="issue.permit"/>
            <flow:input name="capacity" from="issue.capacity"/>
            <flow:input name="conditions" from="issue.conditions"/>
            <flow:input name="issuedAt" from="issue.issuedAt"/>
          </flow:call>
        </extensionElements></serviceTask>
        <serviceTask id="store" name="Store"><extensionElements>
          <flow:call ref="store.reserve_and_upload" policy="issued_certificates" custodian="office">
            <flow:input name="content" from="make.content"/>
            <flow:input name="digest" from="make.digest"/>
            <flow:input name="length" from="make.length"/>
            <flow:input name="mediaType" from="make.mediaType"/>
          </flow:call>
        </extensionElements></serviceTask>
        <exclusiveGateway id="stored" gatewayDirection="Diverging" default="failed"/>
        <serviceTask id="grant" name="Grant"><extensionElements>
          <flow:call ref="store.grant" granteeKind="human" expiryHours="48" selector="counter">
            <flow:input name="document" from="store.document"/>
            <flow:input name="version" from="store.version"/>
            <flow:input name="application" from="read.application"/>
          </flow:call>
        </extensionElements></serviceTask>
        <serviceTask id="notice" name="Notify"><extensionElements>
          <flow:call ref="notices.send" sender="counter" template="ready" version="2" locale="en" evidence="delivered" selector="counter">
            <flow:input name="application" from="read.application"/>
            <flow:input name="document" from="store.document"/>
          </flow:call>
        </extensionElements></serviceTask>
        <serviceTask id="reason" name="Refusal"><extensionElements>
          <flow:call ref="notices.send" sender="counter" template="refused" version="1" locale="en" evidence="delivered" selector="counter">
            <flow:input name="application" from="read.application"/>
            <flow:input name="reason" from="review.publicReason"/>
          </flow:call>
        </extensionElements></serviceTask>
        <sequenceFlow id="rendered" sourceRef="make" targetRef="store"/>
        <sequenceFlow id="saved" sourceRef="store" targetRef="stored"/>
        <sequenceFlow id="ready" sourceRef="stored" targetRef="grant">
          <conditionExpression xsi:type="bpmn:tFormalExpression">store.status = "ready"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="failed" sourceRef="stored" targetRef="stopped"/>
        <sequenceFlow id="granted" sourceRef="grant" targetRef="notice"/>
        <sequenceFlow id="delivered" sourceRef="notice" targetRef="issued"/>
        <sequenceFlow id="notified" sourceRef="reason" targetRef="refused"/>
      </process>"#);
    if let Some(target) = reread {
        xml = reread_before(&xml, target);
    }
    files.insert(PROCESS.into(), xml.into_bytes());
    load_sources(files).unwrap().plan
}

#[test]
fn approval_and_refusal_recheck_the_original_proofs_at_every_publication_step() {
    let policy = policy("street_event", "2");
    let baseline = publication(office_sources("places", ""), None);
    check_plan(&baseline, &policy).unwrap();
    let early = question("early", "places", "public_places", "site", "free", "places");
    let repeated = publication(office_sources("early", &early), None);
    check_plan(&repeated, &policy).unwrap();
    let documents = load("../../products/flow/examples/documents").unwrap();
    let mut accepted = Vec::new();
    for branch in ["approved", "refused"] {
        let example: Value =
            serde_json::from_slice(&sources()[&format!("examples/{branch}.json")]).unwrap();
        let mut replies: Index<Value> =
            serde_json::from_value(example["responses"].clone()).unwrap();
        replies.get_mut("read").unwrap()["attendance"] = json!(240);
        let subject = &example["responses"]["read"]["application"];
        replies.insert(
            "places".into(),
            json!({"status":"answered","subject":subject,"site":"free"}),
        );
        replies.insert("fire".into(), json!({"status":"answered","subject":subject,"access":"clear","capacity":240,"conditions":"Keep exit clear"}));
        let steps: &[&str] = if branch == "approved" {
            replies.insert("issue".into(), json!({"status":"committed","permit":"fixture:permit-1","capacity":240,"conditions":"Keep exit clear","issuedAt":"2027-04-04T10:00:00Z"}));
            for step in ["make", "store", "grant", "notice"] {
                replies.insert(
                    step.into(),
                    documents.examples["examples/approved.json"].responses[step].clone(),
                );
            }
            &["make", "store", "grant", "notice"]
        } else {
            replies.insert(
                "reason".into(),
                json!({"status":"delivered","message":"fixture:sms-2"}),
            );
            &["reason"]
        };
        let end = if branch == "approved" {
            "issued"
        } else {
            "refused"
        };
        let replay = |plan: &Plan, responses: &Index<Value>| {
            let progress = plan
                .advance("permit_issue", &example["input"], responses)
                .unwrap();
            assert_eq!(progress.end.as_deref(), Some(end));
        };
        replay(&baseline, &replies);
        replies.insert("early".into(), replies["places"].clone());
        replay(&repeated, &replies);
        let sources = repeated.processes["permit_issue"]
            .receipt_sources(steps.last().unwrap())
            .unwrap();
        assert!(sources.contains_key("places") && !sources.contains_key("early"));
        replies.remove("early");
        replies.insert("again".into(), replies["read"].clone());
        for step in steps {
            let plan = publication(office_sources("places", ""), Some(step));
            replay(&plan, &replies);
            match check_plan(&plan, &policy) {
                Err(Error::Incompatible) => {}
                Ok(()) => accepted.push(*step),
                Err(error) => panic!("unexpected failure for {step}: {error}"),
            }
        }
    }
    assert!(
        accepted.is_empty(),
        "ambiguous publication steps: {accepted:?}"
    );
}
