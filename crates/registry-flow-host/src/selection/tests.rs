// SPDX-License-Identifier: Apache-2.0
//! Use a checked renewal graph and actual occurrences. No hand-picked
//! receipt role or alternate evaluator can supply the owner arguments.
use super::*;
use registry_flow_core::{load, load_sources, Frame, Intent, Occurrence, Stimulus};
use serde_json::json;
use uuid::Uuid;

fn renewal() -> (registry_flow_core::Index<Vec<u8>>, Value) {
    let source = load("../../products/flow/examples/renewal").unwrap();
    let mut files = source.sources().clone();
    let example: Value = serde_json::from_slice(&files["examples/success.json"]).unwrap();
    files.retain(|name, _| !name.starts_with("examples/"));
    (files, example)
}

fn response(example: &Value, step: &str) -> Value {
    example["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["step"] == step)
        .unwrap()["response"]
        .clone()
}

/// The proof that the register returns with the filed record.
fn filed(case: &Value) -> Value {
    json!({"source":"licensing","recordType":"licence","recordId":case["input"]["recordId"],
        "revision":2})
}

fn request(plan: &Plan, run: Uuid, intent: &Intent, proofs: Value) -> Invocation {
    let mut protected = json!({"process":"renewal","procedure":intent.process,
        "occurrence":intent.occurrence,"step":intent.call.step,"roles":intent.roles,"steps":proofs});
    if let Some(initiator) = &intent.call.initiator {
        protected["initiator"] = json!(initiator);
        protected["workId"] = json!(Uuid::new_v4());
        protected["round"] = json!(1);
    }
    Invocation {
        run,
        step: intent.occurrence.key().unwrap(),
        operation: intent.call.operation.clone(),
        operation_key: intent
            .occurrence
            .effect(
                "test",
                "renewal",
                &intent.call.operation,
                "local",
                "business",
            )
            .unwrap(),
        destination: "local".into(),
        audience: "owner".into(),
        service_role: "licensing-worker".into(),
        binding_revision: "original".into(),
        call: plan.invocation(&intent.process, &intent.call).unwrap(),
        protected,
        deadline_seconds: None,
    }
}

#[test]
fn occurrence_selection_requires_the_frozen_filing_in_the_same_scope() {
    let (files, example) = renewal();
    let plan = load_sources(files).unwrap().plan;
    let run = Uuid::new_v4();
    let admitted = plan
        .begin(&run.to_string(), "renewal", &example["input"], 1)
        .unwrap();
    let first = plan.decide(&admitted, 2, Stimulus::Wake).unwrap();
    let read = &first.intents[0];
    let load = request(&plan, run, read, json!({}));
    let selected =
        select(&plan, &load).expect("a start-bound read requires no prior owner evidence");
    assert_eq!(selected.step, "read");
    let output = response(&example, "read");
    let next = plan
        .decide(
            &first.state,
            3,
            Stimulus::Verified {
                key: load.step.clone(),
                output: output.clone(),
                receipt: "read-receipt".into(),
            },
        )
        .unwrap();
    let review = &next.intents[0];
    let proofs = json!({(&load.step):{"output":output,"operation":load.operation,"operationKey":load.operation_key,"evidence":{"verified":true},
        "occurrence":read.occurrence,"procedure":read.process}});
    let original = request(&plan, run, review, proofs);
    let canonical = json!(&original);
    let selected = select(&plan, &original).unwrap();
    assert_eq!(selected.step, "review");
    assert_eq!(selected.protected["steps"]["read"]["output"], output);
    assert_eq!(selected.protected["steps"].as_object().unwrap().len(), 1);
    assert_eq!(selected.operation_key, original.operation_key);
    assert_eq!(json!(&original), canonical);
    let mut wrong = original.clone();
    wrong.protected["roles"]["filing"] = json!([original.step]);
    assert!(select(&plan, &wrong).is_err());
    let mut sibling = original.clone();
    let other = Occurrence {
        run: run.to_string(),
        scope: vec![Frame::Call {
            site: "other".into(),
            target: "renewal".into(),
            digest: "other".into(),
        }],
        step: "read".into(),
    };
    let key = other.key().unwrap();
    let mut receipt = sibling.protected["steps"][&load.step].clone();
    receipt["occurrence"] = json!(other);
    sibling.protected["steps"] = json!({(&key):receipt});
    sibling.protected["roles"]["filing"] = json!([key]);
    assert!(select(&plan, &sibling).is_err());
    let mut changed = original.clone();
    changed.protected["occurrence"]["run"] = json!(Uuid::new_v4());
    assert!(select(&plan, &changed).is_err());
    let mut forged = original;
    forged.protected["procedure"] = json!("other");
    assert!(select(&plan, &forged).is_err());
}

#[test]
fn a_round_uses_its_own_approval_even_for_the_same_filing() {
    use registry_review_protocol::ContentDigest;
    let (mut files, case) = renewal();
    let provider = files
        .get_mut("contracts/providers/breg.licensing.json")
        .unwrap();
    let mut registry: Value = serde_json::from_slice(provider).unwrap();
    let outputs = &mut registry["operations"]["action"][0]["outputs"];
    outputs["status"]["codes"] = json!(["committed", "refused"]);
    for field in ["licence", "revision"] {
        outputs[field]["on"] = json!(["committed"]);
    }
    *provider = serde_json::to_vec(&registry).unwrap();
    let drawing = files.get_mut("processes/service.bpmn").unwrap();
    *drawing = std::str::from_utf8(drawing)
        .unwrap()
        .replace(
            r#"sourceRef="start" targetRef="read"/>"#,
            r#"sourceRef="start" targetRef="again"/>
            <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
            <sequenceFlow id="last" sourceRef="again" targetRef="unsaved"/>
            <endEvent id="unsaved"/>
            <sequenceFlow id="body" sourceRef="again" targetRef="read"/>"#,
        )
        .replace(
            r#"sourceRef="renew" targetRef="done"/>"#,
            r#"sourceRef="renew" targetRef="saved"/>
            <exclusiveGateway id="saved" default="back"/>
            <sequenceFlow id="back" sourceRef="saved" targetRef="again"/>
            <sequenceFlow id="ok" sourceRef="saved" targetRef="done">
              <conditionExpression xsi:type="bpmn:tFormalExpression">renew.status = "committed"</conditionExpression>
            </sequenceFlow>"#,
        )
        .into_bytes();
    let plan = load_sources(files).unwrap().plan;
    let run = Uuid::new_v4();
    let begin = plan
        .begin(&run.to_string(), "renewal", &case["input"], 0)
        .unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut approvals = Vec::new();
    let mut history = json!({});
    for step in ["read", "review", "renew", "read", "review", "renew"] {
        let intent = &next.intents[0];
        assert_eq!(intent.call.step, step);
        let ticket = request(&plan, run, intent, history.clone());
        let selected = select(&plan, &ticket).unwrap();
        let key = ticket.step.clone();
        let mut output = response(&case, step);
        let mut prior = json!({"operation":ticket.operation,"operationKey":ticket.operation_key,
            "procedure":intent.process,"occurrence":intent.occurrence,"evidence":filed(&case)});
        if step == "review" {
            approvals.push(key.clone());
            output["receipt"] = json!(format!("fixture:approval-{}", approvals.len()));
            let review = &plan.processes["renewal"].steps["review"];
            let op = plan.operation(review).unwrap();
            prior["acceptance"] = json!({"binding":{"receipt":{
                "accepted":{"requestId":Uuid::new_v4(),
                    "subject":{"source":"licensing","type":"licence","id":case["input"]["recordId"],
                        "version":"2","digest":ContentDigest::for_bytes(b"filing")},
                    "policy":{"id":"licence_renewal","version":"1","digest":op.native.as_ref().unwrap().revision},
                    "submissionDigest":ContentDigest::for_bytes(b"question")},
                "createdAt":"2026-03-15T10:00:00Z","recoveryDeadline":"2026-03-18T10:00:00Z"
            }}});
        } else if step == "renew" {
            let current = approvals.last().unwrap();
            assert_eq!(selected.protected["steps"]["review"], history[current]);
            assert_eq!(
                ticket.call["values"]["approval"],
                history[current]["output"]["receipt"]
            );
            if approvals.len() == 2 {
                let mut stale = ticket;
                stale.protected["roles"]["approval"] = json!([approvals[0]]);
                assert!(select(&plan, &stale).is_err());
                assert_ne!(approvals[0], approvals[1]);
                return;
            }
            output = json!({"status":"refused"});
        }
        prior["output"] = output.clone();
        history[&key] = prior;
        next = plan
            .decide(
                &next.state,
                1,
                Stimulus::Verified {
                    key,
                    output,
                    receipt: format!("{step}-verified"),
                },
            )
            .unwrap();
    }
    panic!("expected a second write");
}

/// The renewal, with a payment to a partner in place of the register change.
/// Its contract requires the approval of the same filing.
fn partner_payment() -> (registry_flow_core::Index<Vec<u8>>, Value) {
    let (mut files, mut case) = renewal();
    case["events"][2]["response"] = json!({"status":"paid"});
    let registry: Value =
        serde_json::from_slice(&files["contracts/providers/breg.licensing.json"]).unwrap();
    let approval = &registry["operations"]["action"][0]["origins"]["approval"];
    let contract = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"partner.payments","version":"1",
        "operations":{"pay":[{"activity":"call-external","decision":"required","recipient":"bank","purpose":"payment",
            "settings":{"version":"1"},
            "inputs":{"number":{"type":"string","maximumLength":64,"basis":"confirmed"}},
            "origins":{"number":approval["inputs"]["registrationNumber"]},"requires":[approval],
            "outputs":{"status":{"type":"code","codes":["paid"],"basis":"proposed"}},
            "http":{"type":"direct","destination":"fixed","method":"POST","effect":"write",
                "path":"/payments","mediaType":"application/json",
                "body":{"json":{"/licence":{"from":"number"},"/requestKey":{"from":"operationKey"}}},
                "responses":{"201":{"status":"paid"}}},
            "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
                "maximumAttempts":2,"retryDelaySeconds":1,"windowSeconds":90,"evidenceSeconds":300}}]}});
    files.insert(
        "contracts/providers/partner.payments.json".into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let project = String::from_utf8(files["flow.yaml"].clone()).unwrap();
    let project = project.replace("[register, offices]", "[register, offices, payments]")
        + "  payments: partner.payments\n";
    files.insert("flow.yaml".into(), project.into_bytes());
    let drawing = String::from_utf8(files["processes/service.bpmn"].clone()).unwrap();
    let (before, task) = drawing.split_once(r#"<serviceTask id="renew">"#).unwrap();
    let (_, after) = task.split_once("</serviceTask>").unwrap();
    let drawing = format!(
        r#"{before}<serviceTask id="renew"><extensionElements><flow:call ref="payments.pay" version="1">
        <flow:input name="number" from="read.registrationNumber"/></flow:call></extensionElements></serviceTask>{after}"#
    );
    files.insert("processes/service.bpmn".into(), drawing.into_bytes());
    (files, case)
}

/// The payment inside a procedure. The caller passes the receipt and the number.
fn called_payment() -> (registry_flow_core::Index<Vec<u8>>, Value) {
    let (mut files, case) = partner_payment();
    let drawing = String::from_utf8(files["processes/service.bpmn"].clone()).unwrap();
    let (before, task) = drawing.split_once(r#"<serviceTask id="renew">"#).unwrap();
    let (pay, after) = task.split_once("</serviceTask>").unwrap();
    let pay = pay.replace("read.registrationNumber", "start.registrationNumber");
    let call = r#"<callActivity id="renew" calledElement="settle"><extensionElements>
        <flow:input name="receipt" from="review.receipt"/>
        <flow:input name="registrationNumber" from="read.registrationNumber"/></extensionElements></callActivity>"#;
    files.insert(
        "processes/service.bpmn".into(),
        format!("{before}{call}{after}").into_bytes(),
    );
    let head = &drawing[drawing.find("<definitions").unwrap()..];
    let head = &head[..=head.find('>').unwrap()];
    files.insert(
        "processes/settle.bpmn".into(),
        format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>{head}<process id="settle" isExecutable="true">
            <startEvent id="start"/><serviceTask id="renew">{pay}</serviceTask><endEvent id="paid"/>
            <sequenceFlow id="in" sourceRef="start" targetRef="renew"/>
            <sequenceFlow id="out" sourceRef="renew" targetRef="paid"/></process></definitions>"#
        )
        .into_bytes(),
    );
    let project = String::from_utf8(files["flow.yaml"].clone()).unwrap();
    let project = project.replacen(
        "processes:\n",
        "processes:
  settle:
    file: processes/settle.bpmn
    callable:
      inputs:
        receipt: {type: reference, basis: confirmed}
        registrationNumber: {type: string, maximumLength: 64, basis: confirmed}
      returns: {paid: {}}
",
        1,
    );
    files.insert("flow.yaml".into(), project.into_bytes());
    (files, case)
}

/// The payment request with the saved steps before it, and the keys of the
/// read and the decision.
fn approved_payment(plan: &Plan, case: &Value) -> (Invocation, String, String) {
    use registry_review_protocol::ContentDigest;
    let run = Uuid::new_v4();
    let begin = plan
        .begin(&run.to_string(), "renewal", &case["input"], 0)
        .unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut history = json!({});
    let mut keys = Vec::new();
    for step in ["read", "review"] {
        let intent = &next.intents[0];
        assert_eq!(intent.call.step, step);
        let ticket = request(plan, run, intent, history.clone());
        let key = ticket.step.clone();
        let output = response(case, step);
        let mut prior = json!({"operation":ticket.operation,"operationKey":ticket.operation_key,
            "procedure":intent.process,"occurrence":intent.occurrence,"output":output,
            "evidence":filed(case)});
        if step == "review" {
            let review = &plan.processes["renewal"].steps["review"];
            let digest = &plan
                .operation(review)
                .unwrap()
                .native
                .as_ref()
                .unwrap()
                .revision;
            prior["evidence"] = json!({"verified":true});
            prior["acceptance"] = json!({"binding":{"receipt":{
                "accepted":{"requestId":Uuid::new_v4(),
                    "subject":{"source":"licensing","type":"licence","id":case["input"]["recordId"],
                        "version":"2","digest":ContentDigest::for_bytes(b"filing")},
                    "policy":{"id":"licence_renewal","version":"1","digest":digest},
                    "submissionDigest":ContentDigest::for_bytes(b"question")},
                "createdAt":"2026-03-15T10:00:00Z","recoveryDeadline":"2026-03-18T10:00:00Z"}}});
        }
        history[&key] = prior;
        next = plan
            .decide(
                &next.state,
                1,
                Stimulus::Verified {
                    key: key.clone(),
                    output,
                    receipt: format!("{step}-verified"),
                },
            )
            .unwrap();
        keys.push(key);
    }
    let intent = &next.intents[0];
    let [read, review] = <[String; 2]>::try_from(keys).unwrap();
    assert!(intent.producers.contains(&review));
    let mut payment = request(plan, run, intent, history);
    payment.protected["process"] = json!("renewal");
    (payment, read, review)
}

/// The payment after a change to its contract.
fn changed_payment(
    called: bool,
    change: impl Fn(&mut Value),
) -> (registry_flow_core::Index<Vec<u8>>, Value) {
    let (mut files, case) = if called {
        called_payment()
    } else {
        partner_payment()
    };
    let path = "contracts/providers/partner.payments.json";
    let mut text: Value = serde_json::from_slice(&files[path]).unwrap();
    change(&mut text["operations"]["pay"][0]);
    files.insert(path.into(), serde_json::to_vec(&text).unwrap());
    (files, case)
}

#[test]
fn a_payment_can_leave_out_the_receipt_of_another_office() {
    for called in [false, true] {
        let (files, case) = changed_payment(called, |pay| {
            let mut other = pay["requires"][0].clone();
            other["group"] = json!("countersign");
            pay["inputs"]["stamp"] =
                json!({"type":"reference","basis":"confirmed","optional":true});
            pay["origins"]["stamp"] = other;
            pay["http"]["body"]["json"]["/stamp"] = json!({"from":"stamp"});
        });
        let plan = load_sources(files).unwrap().plan;
        let (payment, ..) = approved_payment(&plan, &case);
        select(&plan, &payment).unwrap();
    }
}

/// An office can decide about the run itself. Then the run is the subject.
#[test]
fn a_decision_without_a_filed_record_belongs_to_its_run() {
    let (mut files, case) = partner_payment();
    let path = "contracts/providers/casework.licensing.json";
    let mut text: Value = serde_json::from_slice(&files[path]).unwrap();
    let review = text["operations"]["review"][0].as_object_mut().unwrap();
    review.remove("initiator").unwrap();
    files.insert(path.into(), serde_json::to_vec(&text).unwrap());
    let plan = load_sources(files).unwrap().plan;
    let (mut payment, _, review) = approved_payment(&plan, &case);
    assert!(select(&plan, &payment).is_err(), "the subject is a record");
    let run = payment.run;
    let subject = payment.protected["steps"][&review]
        .pointer_mut("/acceptance/binding/receipt/accepted/subject")
        .unwrap();
    subject["type"] = json!("flow-run");
    subject["version"] = json!("1");
    subject["id"] = json!(run);
    select(&plan, &payment).unwrap();
    let mut other = payment;
    other.protected["steps"][&review]["acceptance"]["binding"]["receipt"]["accepted"]["subject"]
        ["id"] = json!(Uuid::new_v4());
    assert!(select(&plan, &other).is_err(), "another run");
}

#[test]
fn the_host_compares_the_demanded_code() {
    let (files, case) = changed_payment(false, |pay| {
        pay["requires"][0]["field"] = json!("status");
        pay["requires"][0]["code"] = json!("approved");
    });
    let plan = load_sources(files).unwrap().plan;
    let (mut payment, _, review) = approved_payment(&plan, &case);
    select(&plan, &payment).unwrap();
    payment.protected["steps"][&review]["output"]["status"] = json!("rejected");
    assert!(select(&plan, &payment).is_err());
}

/// The checker accepted the route. Before each send the host proves the saved
/// decision again, so a changed history cannot let the payment leave.
#[test]
fn a_partner_request_needs_the_saved_receipt_of_its_own_decision() {
    use registry_review_protocol::ContentDigest;
    for (files, case) in [partner_payment(), called_payment()] {
        let plan = load_sources(files).unwrap().plan;
        let (payment, read, review) = approved_payment(&plan, &case);
        let selected = select(&plan, &payment).unwrap();
        let receipts = if selected.protected["process"] == "renewal" {
            &selected.protected["steps"]["review"]
        } else {
            &selected.protected["ancestorProofs"]["approval"]
        };
        assert_eq!(receipts, &payment.protected["steps"][&review]);
        // The partner gets neither the receipt nor any sign of it.
        assert_eq!(payment.call["values"], json!({"number":"L-121"}));

        let accepted = "/acceptance/binding/receipt/accepted";
        for (case, step, path, value) in [
            (
                "another policy",
                &review,
                format!("{accepted}/policy/id"),
                json!("site_visit"),
            ),
            (
                "another version",
                &review,
                format!("{accepted}/policy/version"),
                json!("2"),
            ),
            (
                "a policy with other rules",
                &review,
                format!("{accepted}/policy/digest"),
                json!(ContentDigest::for_bytes(b"other rules")),
            ),
            (
                "a refusal",
                &review,
                "/output/status".into(),
                json!("rejected"),
            ),
            (
                "another application",
                &review,
                format!("{accepted}/subject/id"),
                json!(Uuid::new_v4()),
            ),
            (
                "an older version of the application",
                &review,
                format!("{accepted}/subject/version"),
                json!("1"),
            ),
            (
                "another register",
                &review,
                format!("{accepted}/subject/source"),
                json!("fishing"),
            ),
            (
                "an application that was read again",
                &read,
                "/evidence/revision".into(),
                json!(3),
            ),
            (
                "another run",
                &review,
                "/occurrence/run".into(),
                json!(Uuid::new_v4()),
            ),
            (
                "another step",
                &review,
                "/occurrence/step".into(),
                json!("read"),
            ),
            (
                "another operation",
                &review,
                "/operation".into(),
                json!("register.read"),
            ),
            (
                "another procedure",
                &review,
                "/procedure".into(),
                json!("other"),
            ),
            ("no receipt", &review, "/acceptance".into(), json!(null)),
        ] {
            let mut changed = payment.clone();
            *changed.protected["steps"][step].pointer_mut(&path).unwrap() = value;
            assert!(select(&plan, &changed).is_err(), "{case}");
        }
        let mut missing = payment.clone();
        missing.protected["steps"]
            .as_object_mut()
            .unwrap()
            .remove(&review);
        assert!(select(&plan, &missing).is_err());
        let mut unrelated = payment.clone();
        unrelated.protected["roles"]["approval"] = json!([read]);
        assert!(select(&plan, &unrelated).is_err());
        let mut unnamed = payment;
        unnamed.protected["roles"]
            .as_object_mut()
            .unwrap()
            .remove("approval");
        assert!(select(&plan, &unnamed).is_err());
    }
}

#[path = "../../../registry-flow-core/tests/support/call_origin.rs"]
mod nested;

#[test]
fn an_answer_in_a_child_selects_only_the_exact_ancestor_filing() {
    let (files, example) = nested::example();
    let plan = load_sources(files).unwrap().plan;
    let run = Uuid::new_v4();
    let state = plan
        .begin(&run.to_string(), "enquiry", &example["input"], 0)
        .unwrap();
    let first = plan.decide(&state, 0, Stimulus::Wake).unwrap();
    let read = &first.intents[0];
    let load = request(&plan, run, read, json!({}));
    let output = response(&example, "read");
    let next = plan
        .decide(
            &first.state,
            1,
            Stimulus::Verified {
                key: load.step.clone(),
                output: output.clone(),
                receipt: "filed".into(),
            },
        )
        .unwrap();
    let mut call = request(
        &plan,
        run,
        &next.intents[0],
        json!({(&load.step):{
            "output":output,"operation":load.operation,"operationKey":load.operation_key,"evidence":{"verified":true},
            "occurrence":read.occurrence,"procedure":read.process
        }}),
    );
    call.protected["process"] = json!("enquiry");
    let selected = select(&plan, &call)
        .expect("child must resolve the root filing, not search by provider name");
    assert_eq!(
        selected.protected["ancestorProofs"]["filing"]["output"],
        output
    );
    assert_eq!(selected.protected["process"], "inspect_record");
    assert_eq!(selected.protected["steps"], json!({}));
    let mut wrong = call.clone();
    wrong.protected["roles"]["filing"] = json!([call.step]);
    assert!(select(&plan, &wrong).is_err());
    let mut sibling = call;
    sibling.protected["steps"][&load.step]["occurrence"]["scope"] =
        json!(next.intents[0].occurrence.scope);
    assert!(select(&plan, &sibling).is_err());
}

#[path = "../../../registry-flow-core/tests/support/findings.rs"]
mod findings;

fn with_finding(plan: &Plan, case: &Value) -> (Invocation, String) {
    use registry_review_protocol::ContentDigest;
    let run = Uuid::new_v4();
    let begin = plan
        .begin(&run.to_string(), "enquiry", &case["input"], 0)
        .unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut history = json!({});
    let mut answer_key = String::new();
    for step in ["read", "inspect"] {
        let intent = &next.intents[0];
        let ticket = request(plan, run, intent, json!({}));
        let key = ticket.step.clone();
        let data = response(case, step);
        let mut prior = json!({"operation":ticket.operation,"operationKey":ticket.operation_key,
            "procedure":intent.process,"occurrence":intent.occurrence,"output":data,"evidence":{"verified":true}});
        if step == "inspect" {
            answer_key = key.clone();
            let op = plan
                .operation(&plan.processes[&intent.process].steps[step])
                .unwrap();
            prior["workId"] = ticket.protected["workId"].clone();
            prior["round"] = json!(1);
            let accepted = json!({
                "requestId":Uuid::new_v4(),
                "subject":{"source":"licensing","type":"licence","id":Uuid::new_v4(),"version":"2","digest":ContentDigest::for_bytes(b"filing")},
                "policy":{"id":"premises_inspection","version":"1","digest":op.native.as_ref().unwrap().revision},
                "submissionDigest":ContentDigest::for_bytes(b"question")
            });
            prior["acceptance"] = json!({"binding":{"receipt":{"accepted":accepted,"createdAt":"2026-03-15T10:00:00Z",
                 "recoveryDeadline":"2026-03-18T10:00:00Z"}}});
        }
        history[&key] = prior;
        next = plan
            .decide(
                &next.state,
                1,
                Stimulus::Verified {
                    key,
                    output: data,
                    receipt: format!("{step}-verified"),
                },
            )
            .unwrap();
    }
    let mut decision = request(plan, run, &next.intents[0], history);
    decision.protected["process"] = json!("enquiry");
    (decision, answer_key)
}

#[test]
fn an_answer_in_a_child_reaches_only_its_declared_decision_role() {
    let (files, case) = findings::question();
    let plan = load_sources(files).unwrap().plan;
    let (mut decision, answer_key) = with_finding(&plan, &case);
    let selected =
        select(&plan, &decision).expect("the exact reviewed child returns a finding to its role");
    assert_eq!(
        selected.protected["findings"]["file"],
        json!([decision.protected["steps"][&answer_key]])
    );
    assert_eq!(selected.protected["steps"].as_object().unwrap().len(), 1);
    for path in [
        "/occurrence/scope/0/site",
        "/occurrence/scope/0/digest",
        "/procedure",
        "/operation",
        "/acceptance/binding/receipt/accepted/policy/id",
    ] {
        let mut other = decision.clone();
        *other.protected["steps"][&answer_key]
            .pointer_mut(path)
            .unwrap() = json!("unrelated");
        assert!(select(&plan, &other).is_err(), "{path}");
    }
    decision.protected["roles"]["file"] = json!([&answer_key, &answer_key]);
    assert!(select(&plan, &decision).is_err());
}

fn round_finding(before_review: bool) -> (Plan, Value) {
    let (mut files, case) = findings::question();
    let drawing = files.get_mut("processes/service.bpmn").unwrap();
    let (from, end) = if before_review {
        ("route", "unavailable")
    } else {
        ("decided", "declined")
    };
    *drawing = std::str::from_utf8(drawing)
        .unwrap()
        .replace(
            &format!(r#"sourceRef="{from}" targetRef="{end}""#),
            &format!(r#"sourceRef="{from}" targetRef="again""#),
        )
        .replace(
            r#"sourceRef="read" targetRef="visit"/>"#,
            &format!(
                r#"sourceRef="read" targetRef="again"/>
            <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
            <sequenceFlow id="last" sourceRef="again" targetRef="{end}"/>
            <sequenceFlow id="body" sourceRef="again" targetRef="visit"/>"#
            ),
        )
        .into_bytes();
    (load_sources(files).unwrap().plan, case)
}

#[test]
fn round_source_selects_a_child_finding_on_ordinary_exit() {
    let (plan, case) = round_finding(true);
    let (mut ticket, answer) = with_finding(&plan, &case);
    assert_eq!(ticket.protected["occurrence"]["scope"], json!([]));
    let selected = select(&plan, &ticket).unwrap();
    assert_eq!(
        selected.protected["findings"]["file"],
        json!([ticket.protected["steps"][&answer]])
    );
    // A second visit in the frozen causes would leave the final pass ambiguous.
    let mut other = ticket.protected["steps"][&answer].clone();
    let mut visit: Occurrence = serde_json::from_value(other["occurrence"].clone()).unwrap();
    visit.scope[0] = Frame::Pass {
        site: "again".into(),
        pass: 2,
    };
    other["occurrence"] = json!(visit);
    ticket.protected["steps"][visit.key().unwrap()] = other;
    assert!(matches!(select(&plan, &ticket), Err(Error::Invalid)));
}

#[test]
fn a_round_selects_the_shared_filing_and_only_its_own_child_answer() {
    let (plan, case) = round_finding(false);
    let (first, answer) = with_finding(&plan, &case);
    let selected = select(&plan, &first).unwrap();
    assert_eq!(
        selected.protected["steps"]["read"]["occurrence"]["scope"],
        json!([])
    );
    let round = |pass| Frame::Pass {
        site: "again".into(),
        pass,
    };
    let mut current: Occurrence =
        serde_json::from_value(first.protected["occurrence"].clone()).unwrap();
    assert_eq!(current.scope, [round(1)]);
    for pass in [0, 2, 3] {
        let mut next = first.clone();
        current.scope[0] = round(pass);
        next.protected["occurrence"] = json!(current);
        next.step = current.key().unwrap();
        // The first answer agrees with the policy, filing and step, but
        // belongs only to round one.
        assert!(select(&plan, &next).is_err(), "pass {pass}");
        let mut prior = first.protected["steps"][&answer].clone();
        let mut child: Occurrence = serde_json::from_value(prior["occurrence"].clone()).unwrap();
        child.scope[0] = round(pass);
        let key = child.key().unwrap();
        prior["occurrence"] = json!(child);
        next.protected["steps"][&key] = prior.clone();
        next.protected["roles"]["file"] = json!([key]);
        let selected = select(&plan, &next);
        if pass == 2 {
            assert_eq!(
                selected.unwrap().protected["findings"]["file"],
                json!([prior])
            );
        } else {
            assert!(selected.is_err(), "pass {pass}");
        }
    }
}

// Apply the same selection code to the installed occurrence request shape.
// These local proofs exercise binding only. The live owners remain independent.
#[test]
fn branch_selection_binds_each_item_and_only_its_preceding_pass() {
    use registry_review_protocol::{canonical_bytes, ContentDigest};
    let plan = load("../../products/flow/examples/renewal-sites")
        .unwrap()
        .plan;
    let run = Uuid::new_v4();
    let id = Uuid::from_u128(22);
    let a = Uuid::from_u128(1);
    let b = Uuid::from_u128(2);
    let rows = json!([{"site":a,"version":1,"name":"East"},{"site":b,"version":2,"name":"West"}]);
    let begin = plan
        .begin(
            &run.to_string(),
            "renewal",
            &json!({"recordId":id,"revision":2}),
            0,
        )
        .unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut history = json!({});
    let mut keys = std::collections::BTreeMap::new();
    let answer =
        |code: &str| json!({"status":"answered","subject":"fixture:filing","finding":code});
    for (path, output) in [
        (
            "read".to_owned(),
            json!({"status":"current","subject":"fixture:filing","initiator":"fixture:clerk","licence":id,"registrationNumber":"R-1","currentExpiry":"2027-01-31","proposedExpiry":"2028-01-31","category":"retail"}),
        ),
        (
            "members".to_owned(),
            json!({"status":"current","sites":rows}),
        ),
        (
            format!("site_path/survey[{b}]/reassess[1]/ask"),
            answer("clear"),
        ),
        (
            format!("site_path/survey[{a}]/reassess[1]/ask"),
            answer("revisit"),
        ),
        ("file_path/file/ask".to_owned(), answer("clear")),
        (
            format!("site_path/survey[{a}]/reassess[2]/ask"),
            answer("clear"),
        ),
        ("decide".to_owned(), Value::Null),
    ] {
        if path.contains("reassess[2]") {
            next = plan.decide(&next.state, 172800000, Stimulus::Wake).unwrap();
        }
        let intent = next
            .state
            .pending
            .values()
            .find(|i| i.occurrence.example_path() == path)
            .unwrap();
        let proofs: serde_json::Map<String, Value> = intent
            .producers
            .iter()
            .map(|k| (k.clone(), history[k].clone()))
            .collect();
        let ticket = request(&plan, run, intent, Value::Object(proofs));
        let key = ticket.step.clone();
        let selected =
            select(&plan, &ticket).unwrap_or_else(|e| panic!("selection for {path}: {e:?}"));
        let mut prior = json!({"operation":ticket.operation,"operationKey":ticket.operation_key,
            "procedure":intent.process,"occurrence":intent.occurrence,"output":output,"evidence":{"verified":true}});
        if path == "members" {
            prior["evidence"] = json!({"members":[{"recordId":a,"revision":1},{"recordId":b,"revision":2}],
                 "relationship":"sites","projectionDigest":ContentDigest::for_bytes(&canonical_bytes(&rows).unwrap())});
        }
        if path.ends_with("/ask") {
            prior["evidence"]["result"] = json!({"status":"answered","outcome":output["finding"]});
            let op = plan
                .operation(&plan.processes[&intent.process].steps["ask"])
                .unwrap();
            let accepted = json!({
                "requestId":Uuid::new_v4(),
                "subject":{"source":"licensing","type":"licence","id":id,"version":"2","digest":ContentDigest::for_bytes(b"filing")},
                "policy":{"id":intent.process,"version":"1","digest":op.native.as_ref().unwrap().revision},
                "submissionDigest":ContentDigest::for_bytes(b"question")
            });
            prior["acceptance"] = json!({"binding":{"receipt":{"accepted":accepted,"createdAt":"2026-03-15T10:00:00Z",
                 "recoveryDeadline":"2026-03-18T10:00:00Z"}}});
            prior["workId"] = ticket.protected["workId"].clone();
            prior["round"] = json!(1);
            if path.starts_with("site_path") {
                let east = path.contains(&a.to_string());
                assert_eq!(
                    selected.protected["member"],
                    if east {
                        json!({"key":a,"version":1})
                    } else {
                        json!({"key":b,"version":2})
                    }
                );
                assert_eq!(
                    selected.protected["ancestorProofs"]["membership"]["output"]["name"],
                    if east { "East" } else { "West" }
                );
                let mut wrong = ticket.clone();
                wrong.protected["steps"][&keys["members"]]["evidence"]["members"][0]["recordId"] =
                    json!(b);
                assert!(select(&plan, &wrong).is_err());
                if path.contains("reassess[2]") {
                    assert_eq!(
                        selected.protected["previous"]["output"]["finding"],
                        "revisit"
                    );
                    let mut wrong = ticket.clone();
                    wrong.protected["roles"]["@previous"] =
                        json!([keys[&format!("site_path/survey[{b}]/reassess[1]/ask")]]);
                    assert!(select(&plan, &wrong).is_err());
                }
            }
        }
        if path == "decide" {
            assert_eq!(
                selected.protected["findings"]["sites"]
                    .as_array()
                    .unwrap()
                    .len(),
                2
            );
            let mut swapped = ticket.clone();
            swapped.protected["roles"]["sites"]
                .as_array_mut()
                .unwrap()
                .reverse();
            assert!(select(&plan, &swapped).is_err());
            let mut early = ticket.clone();
            early.protected["roles"]["sites"][0] =
                json!(keys[&format!("site_path/survey[{a}]/reassess[1]/ask")]);
            assert!(select(&plan, &early).is_err());
            break;
        }
        keys.insert(path, key.clone());
        history[&key] = prior;
        next = plan
            .decide(
                &next.state,
                next.state.logical_time,
                Stimulus::Verified {
                    key,
                    output,
                    receipt: "approved-test".into(),
                },
            )
            .unwrap();
    }
}

#[path = "../../../registry-flow-core/tests/support/recheck.rs"]
mod recheck;

#[test]
fn a_repeated_read_is_selected_only_for_the_step_that_waits_for_it() {
    let plan = load_sources(recheck::project(&recheck::two_events()))
        .unwrap()
        .plan;
    let run = Uuid::new_v4();
    let state = plan
        .begin(&run.to_string(), "case", &json!({"record":"case-1"}), 1)
        .unwrap();
    let first = plan.decide(&state, 2, Stimulus::Wake).unwrap();
    let asked = plan
        .decide(
            &first.state,
            3,
            Stimulus::Verified {
                key: first.intents[0].occurrence.key().unwrap(),
                output: json!({"record":"case-1","status":"found","state":"current"}),
                receipt: "read-receipt".into(),
            },
        )
        .unwrap();
    let mut again = request(&plan, run, &asked.intents[1], json!({}));
    again.protected["process"] = json!("case");
    let selected = select(&plan, &again).unwrap();
    assert_eq!(selected.step, "filing", "the access of the earlier step");
    assert_eq!(selected.operation, "office.read");
    for site in ["filing", "decision", "absent"] {
        let mut other = asked.intents[1].clone();
        other.occurrence.scope = vec![Frame::Recheck { site: site.into() }];
        let mut other = request(&plan, run, &other, json!({}));
        other.protected["process"] = json!("case");
        assert!(select(&plan, &other).is_err(), "{site}");
    }
}
