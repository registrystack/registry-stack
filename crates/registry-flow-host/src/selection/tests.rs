// SPDX-License-Identifier: Apache-2.0
//! Use a checked renewal graph and actual occurrences. No hand-picked
//! receipt role or alternate evaluator can supply the owner arguments.
use super::*;
use registry_flow_core::{load, load_sources, Frame, Intent, Occurrence, Stimulus};
use serde_json::json;
use uuid::Uuid;

fn project() -> (Plan, Value) {
    let source = load("../../products/flow/examples/renewal").unwrap();
    let mut files = source.sources().clone();
    let example: Value = serde_json::from_slice(&files["examples/success.json"]).unwrap();
    files.retain(|name, _| !name.starts_with("examples/"));
    let yaml = String::from_utf8(files.remove("flow.yaml").unwrap()).unwrap();
    files.insert(
        "flow.yaml".into(),
        yaml.replace("v1alpha1", "v1alpha2")
            .replace("capabilityVersion: 2\n", "")
            .into_bytes(),
    );
    for bytes in files
        .iter_mut()
        .filter(|(k, _)| k.starts_with("contracts/providers/"))
        .map(|(_, b)| b)
    {
        let mut v: Value = serde_json::from_slice(bytes).unwrap();
        v["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha2");
        v.as_object_mut().unwrap().remove("capabilityVersion");
        for variants in v["operations"].as_object_mut().unwrap().values_mut() {
            for op in variants.as_array_mut().unwrap() {
                if op["activity"] != "read-record" {
                    op["recovery"]["settlement"] = json!("by-key")
                }
                if op["activity"] == "request-decision" {
                    op["recovery"]["reconciliationIntervalSeconds"] = json!(30)
                }
            }
        }
        *bytes = serde_json::to_vec(&v).unwrap();
    }
    (load_sources(files).unwrap().plan, example)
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
    let (plan, example) = project();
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
    let output = example["responses"]["read"].clone();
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
    let output = example["responses"]["read"].clone();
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

#[test]
fn an_answer_in_a_child_reaches_only_its_declared_decision_role() {
    use registry_review_protocol::ContentDigest;
    let (files, case) = findings::question();
    let plan = load_sources(files).unwrap().plan;
    let run = Uuid::new_v4();
    let begin = plan
        .begin(&run.to_string(), "enquiry", &case["input"], 0)
        .unwrap();
    let mut next = plan.decide(&begin, 0, Stimulus::Wake).unwrap();
    let mut history = json!({});
    let mut answer_key = String::new();
    for step in ["read", "inspect"] {
        let intent = &next.intents[0];
        let ticket = request(&plan, run, intent, json!({}));
        let key = ticket.step.clone();
        let data = case["responses"][step].clone();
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
    let mut decision = request(&plan, run, &next.intents[0], history);
    decision.protected["process"] = json!("enquiry");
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
