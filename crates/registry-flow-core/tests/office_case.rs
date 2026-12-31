// SPDX-License-Identifier: Apache-2.0
//! An office takes a case from any start. Without a filed record the case is
//! the run, and no value of the run stands for a person who asked.
use registry_flow_core::{
    export::export, load_sources, owner_review::proposal, Errors, Index, Stimulus,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::fs;

const OFFICE: &str = "contracts/providers/casework.support.json";
const PROCESS: &str = "processes/refund.bpmn";

fn mapping(activity: &str) -> Value {
    let question = activity == "ask-an-office";
    let codes = if question {
        json!(["answered", "superseded", "cancelled"])
    } else {
        json!([
            "approved",
            "rejected",
            "changes-requested",
            "superseded",
            "cancelled"
        ])
    };
    json!({
        "apiVersion":"id.registrystack.org/formats/flow/mapping/v1alpha2","kind":"FlowMapping",
        "provider":"casework.support","version":"1",
        "owner":{"product":"casework","project":"support"},
        "operations":{"review":[{
            "contract":{"activity":activity,"recipient":"support","purpose":"refund",
                "settings":{"policy":"refund","version":"1"},
                "inputs":{},"origins":{},
                "outputs":{"status":{"type":"code","basis":"confirmed","codes":codes}},
                "recovery":{"method":"lookup","protection":"business-key","maximumAttempts":3,
                    "retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":86400,
                    "settlement":"by-key","reconciliationIntervalSeconds":30}},
            "inputs":{"amount":"amount","reason":"reason"},"outputs":{}
        }]}
    })
}

fn report(purpose: &str) -> Value {
    let outcomes = if purpose == "answer" {
        json!([{"id":"answer","settlement":"answered"}])
    } else {
        json!([{"id":"refund","settlement":"approved"},{"id":"refuse","settlement":"rejected"},
            {"id":"ask-again","settlement":"changes-requested"}])
    };
    json!({"command":"explain","ok":true,"kind":"CaseworkReport",
    "apiVersion":"id.registrystack.org/formats/casework/report/v1",
    "project":{"id":"support"},"reviewPolicies":[{
        "binding":{"id":"refund","version":"1","digest":sha256_uri(b"refund")},
        "purpose":purpose,"outcomes":outcomes,
        "stages":[{"id":"first","excludeInitiator":false},{"id":"second","excludeInitiator":false}],
        "displaySchema":{"required":["amount","reason"],"properties":{
            "amount":{"type":"integer","minimum":0,"maximum":5000},
            "reason":{"type":"string","minLength":1,"maxLength":200}}}
    }]})
}

fn compile(mapping: &Value, report: &Value) -> Result<Vec<u8>, Errors> {
    let dir = tempfile::tempdir().unwrap();
    let paths = ["mapping", "report", "contract"].map(|name| dir.path().join(name));
    fs::write(&paths[0], serde_json::to_vec(mapping).unwrap()).unwrap();
    fs::write(&paths[1], serde_json::to_vec(report).unwrap()).unwrap();
    export(&paths[0], &paths[1], &paths[2], None)?;
    Ok(fs::read(&paths[2]).unwrap())
}

/// One request from a form or another program, one office step, and one end
/// for each answer of the office.
fn project(office: Vec<u8>) -> Index<Vec<u8>> {
    let contract: Value = serde_json::from_slice(&office).unwrap();
    let codes = contract["operations"]["review"][0]["outputs"]["status"]["codes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|code| code.as_str().unwrap());
    let mut ends = String::new();
    for code in codes {
        let id = code.replace('-', "_");
        ends.push_str(&format!(
            r#"<endEvent id="{id}"/>
    <sequenceFlow id="to_{id}" sourceRef="route" targetRef="{id}">
      <conditionExpression xsi:type="bpmn:tFormalExpression">ask.status = "{code}"</conditionExpression>
    </sequenceFlow>"#
        ));
    }
    let bpmn = format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
    xmlns:bpmn="http://www.omg.org/spec/BPMN/20100524/MODEL"
    xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:refund"
    expressionLanguage="urn:registry:flow:condition:1">
  <process id="refund" isExecutable="true">
    <startEvent id="start"><extensionElements><flow:request ref="desk.submit"/></extensionElements></startEvent>
    <userTask id="ask"><extensionElements><flow:call ref="offices.review" policy="refund" version="1">
      <flow:input name="amount" from="start.amount"/>
      <flow:input name="reason" from="start.reason"/>
    </flow:call></extensionElements></userTask>
    <exclusiveGateway id="route"/>
    <sequenceFlow id="in" sourceRef="start" targetRef="ask"/>
    <sequenceFlow id="out" sourceRef="ask" targetRef="route"/>
    {ends}
  </process>
</definitions>"#
    );
    let desk = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"desk.public","version":"1",
        "requests":{"submit":{"version":"1","fields":{
            "amount":{"type":"integer","minimum":0,"maximum":5000,"basis":"proposed"},
            "reason":{"type":"string","maximumLength":200,"basis":"proposed"}}}}});
    let manifest = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: refund, version: "1"}
processes:
  refund:
    file: processes/refund.bpmn
    callers: {machine: {roles: [website]}}
    asService: {role: refund-worker, products: [offices]}
connections: {desk: desk.public, offices: casework.support}
"#;
    Index::from([
        ("flow.yaml".to_owned(), manifest.as_bytes().to_vec()),
        (PROCESS.to_owned(), bpmn.into_bytes()),
        (
            "contracts/providers/desk.public.json".to_owned(),
            serde_json::to_vec(&desk).unwrap(),
        ),
        (OFFICE.to_owned(), office),
    ])
}

#[test]
fn an_office_step_takes_a_case_from_a_form_or_another_program() {
    for (activity, purpose) in [
        ("request-decision", "approval"),
        ("ask-an-office", "answer"),
    ] {
        let office = compile(&mapping(activity), &report(purpose)).unwrap();
        let contract: Value = serde_json::from_slice(&office).unwrap();
        let review = &contract["operations"]["review"][0];
        assert!(review.get("initiator").is_none(), "nobody is invented");
        for field in ["amount", "reason"] {
            assert_eq!(review["inputs"][field]["basis"], "proposed", "{field}");
        }
        let project = load_sources(project(office)).unwrap_or_else(|e| panic!("{activity}: {e:?}"));
        let input = json!({"amount":120,"reason":"The parcel came back."});
        let start = project.plan.begin("one", "refund", &input, 0).unwrap();
        let next = project.plan.decide(&start, 0, Stimulus::Wake).unwrap();
        let [intent] = next.intents.as_slice() else {
            panic!("one case for the office")
        };
        assert_eq!(intent.call.values, input);
        assert_eq!(intent.call.initiator, None);
        let plan = proposal(&project, None).unwrap().text();
        assert!(plan.contains("names nobody who asked"), "{plan}");
    }
}

#[test]
fn the_author_draws_where_a_returned_case_goes() {
    let office = compile(&mapping("request-decision"), &report("approval")).unwrap();
    let plan = load_sources(project(office)).unwrap().plan;
    let input = json!({"amount":120,"reason":"The parcel came back."});
    let start = plan.begin("one", "refund", &input, 0).unwrap();
    let asked = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let returned = plan
        .decide(
            &asked.state,
            1,
            Stimulus::Verified {
                key: asked.intents[0].occurrence.key().unwrap(),
                output: json!({"status":"changes-requested"}),
                receipt: "returned".into(),
            },
        )
        .unwrap();
    assert_eq!(
        returned.state.progress.end.as_deref(),
        Some("changes_requested")
    );
}

#[test]
fn a_rule_that_needs_a_person_or_a_filed_record_is_named_at_export() {
    let says = |mapping: &Value, report: &Value, parts: &[&str]| {
        let errors = compile(mapping, report).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, "flow.review.case");
        assert!(errors[0].path.starts_with("/operations/review/0/contract/"));
        let text = errors[0].render_human();
        for part in parts {
            assert!(text.contains(part), "{part} in {text}");
        }
    };
    let decision = mapping("request-decision");
    let mut policy = report("approval");
    policy["reviewPolicies"][0]["stages"][1]["excludeInitiator"] = json!(true);
    says(
        &decision,
        &policy,
        &[
            "Stage \"second\" of the policy \"refund\" keeps the person who asked away from the decision, and this step names nobody who asked.",
            "Remove excludeInitiator: true from that stage in casework.yaml",
            "read a filed record first",
        ],
    );
    for rule in ["answerRoles", "requiredAnswers"] {
        let mut policy = report("approval");
        policy["reviewPolicies"][0][rule] = json!({"check":{}});
        says(&decision, &policy, &[&format!("\"refund\" has {rule}")]);
    }
    let mut policy = report("approval");
    policy["reviewPolicies"][0]["displaySchema"]["x-registry-office"] = json!({"formalReturn":{}});
    says(&decision, &policy, &["\"refund\" has x-registry-office"]);
    let mut extra = decision.clone();
    extra["operations"]["review"][0]["contract"]["inputs"]["subject"] =
        json!({"type":"reference","basis":"confirmed"});
    says(
        &extra,
        &report("approval"),
        &[
            "The step sends \"subject\"",
            "name the person who filed the record with initiator",
        ],
    );
}

#[test]
fn a_filed_record_needs_a_policy_that_keeps_its_filer_away() {
    let filed: Value = serde_json::from_slice(
        &fs::read("../../products/flow/mappings/renewal/casework.v1alpha2.json").unwrap(),
    )
    .unwrap();
    let date = json!({"type":"string","format":"date"});
    let mut policy = json!({"command":"explain","ok":true,"kind":"CaseworkReport",
        "apiVersion":"id.registrystack.org/formats/casework/report/v1",
        "project":{"id":"licensing"},"reviewPolicies":[{
            "binding":{"id":"licence_renewal","version":"1","digest":sha256_uri(b"renewal")},
            "purpose":"approval",
            "outcomes":[{"id":"renew","settlement":"approved"},{"id":"decline","settlement":"rejected"}],
            "stages":[{"id":"review","excludeInitiator":true}],
            "displaySchema":{"required":["currentExpiry","newExpiry","registrationNumber"],
                "properties":{"currentExpiry":date,"newExpiry":date,
                    "registrationNumber":{"type":"string","minLength":1,"maxLength":64}}}}]});
    compile(&filed, &policy).unwrap();
    policy["reviewPolicies"][0]["stages"][0]["excludeInitiator"] = json!(false);
    let text = compile(&filed, &policy).unwrap_err()[0].render_human();
    assert!(
        text.contains("Set excludeInitiator: true on that stage in casework.yaml."),
        "{text}"
    );
}
