// SPDX-License-Identifier: Apache-2.0
//! A step that hands an answer to an earlier wait opens a second way to the
//! step after that wait. A drawn procedure accepts it inside a decision
//! activity, accepts no other way around the wait, and follows it when it
//! looks for a review that a cancel would drop.
use registry_coordinator::definition::Definition;
use serde_json::{json, Value};
use std::{fmt::Write as _, fs, path::Path};

/// A flow from one step to another, with the case that a decision takes it on.
type Flow = (&'static str, &'static str, &'static str);

/// Draw a procedure from its flows. The first word of a step says what it is.
/// The limit and the cancel of a wait leave from `<wait>/limit` and
/// `<wait>/cancel`.
fn drawing(flows: &[Flow]) -> String {
    let mut nodes = Vec::new();
    for name in flows.iter().flat_map(|(from, to, _)| [*from, *to]) {
        if !nodes.contains(&name) {
            nodes.push(name);
        }
    }
    let mut messages = String::from("<message id=\"Cancel\" name=\"Cancelled\"/>");
    let mut body = String::new();
    for name in nodes {
        let id = name.replace('/', "-");
        if let Some((wait, exit)) = name.split_once('/') {
            let event = match exit {
                "limit" => {
                    "<timerEventDefinition><timeDuration>P2D</timeDuration></timerEventDefinition>"
                }
                _ => "<messageEventDefinition messageRef=\"Cancel\"/>",
            };
            write!(body, "<boundaryEvent id=\"{id}\" attachedToRef=\"{wait}\" cancelActivity=\"true\">{event}</boundaryEvent>").unwrap();
            continue;
        }
        let kind = match name.split('-').next().unwrap() {
            "Start" => "startEvent",
            "submit" | "withdraw" => "serviceTask",
            "decide" => "exclusiveGateway",
            "end" => "endEvent",
            "await" => {
                let request = request_of(name);
                let result = format!(
                    "{request}.{}",
                    if request == REPORT {
                        "terminal"
                    } else {
                        "result"
                    }
                );
                if !messages.contains(&result) {
                    write!(messages, "<message id=\"{result}\" name=\"Result\"/>").unwrap();
                }
                write!(body, "<subProcess id=\"{id}\"><startEvent id=\"{id}-in\"/><intermediateCatchEvent id=\"{id}-on\"><messageEventDefinition messageRef=\"{result}\"/></intermediateCatchEvent><endEvent id=\"{id}-out\"/><sequenceFlow id=\"{id}-1\" sourceRef=\"{id}-in\" targetRef=\"{id}-on\"/><sequenceFlow id=\"{id}-2\" sourceRef=\"{id}-on\" targetRef=\"{id}-out\"/></subProcess>").unwrap();
                continue;
            }
            _ => panic!("unexpected step {name}"),
        };
        write!(body, "<{kind} id=\"{id}\"/>").unwrap();
    }
    for (at, (from, to, case)) in flows.iter().enumerate() {
        let from = from.replace('/', "-");
        let condition = match *case {
            "" => String::new(),
            case => format!("<conditionExpression>{case}</conditionExpression>"),
        };
        write!(body, "<sequenceFlow id=\"Flow_{at}\" sourceRef=\"{from}\" targetRef=\"{to}\">{condition}</sequenceFlow>").unwrap();
    }
    format!("<definitions xmlns=\"http://www.omg.org/spec/BPMN/20100524/MODEL\" targetNamespace=\"urn:review\">{messages}<process id=\"standalone-review\" isExecutable=\"true\">{body}</process></definitions>")
}

/// The step that asks a service for a report instead of an office.
const REPORT: &str = "submit-report";

/// `await-a` and `await-a-again` wait for the request of `submit-a`.
fn request_of(wait: &str) -> String {
    format!("submit-{}", wait.split('-').nth(1).unwrap())
}

/// The binding of a step, which its name decides, with `result_of` on the
/// steps it names. An ending called `end-dropped` hands nothing over.
fn binding(name: &str, result_of: &[(&str, &str)]) -> Value {
    let mut step = match name.split('-').next().unwrap() {
        // A report has no office to hand over to, so its wait has no cutoff.
        "submit" if name == REPORT => json!({"type":"call","operation":"read-job","input":{
            "type":"transform","transform":"job-request",
            "inputs":{"request":{"type":"literal","value":{"jobId":"job-1"}}}}}),
        "await" if request_of(name) == REPORT => {
            json!({"type":"wait-for","completion":{"step":REPORT,"name":"terminal"}})
        }
        // Request b goes to an office with a connection of its own.
        "submit" if name == "submit-b" => {
            json!({"type":"call","operation":"request-board","input":{"type":"input"}})
        }
        "submit" => json!({"type":"call","operation":"request-review","input":{"type":"input"}}),
        "await" => {
            json!({"type":"wait-for","cutoff":"completedAt","completion":{"step":request_of(name),"name":"result"}})
        }
        "decide" => {
            json!({"type":"choose","choose":{"type":"step","step":name.replace("decide", "await"),"path":"/status"}})
        }
        "withdraw" => {
            json!({"type":"call","operation":"withdraw-review","input":{"type":"fields","fields":{
            "request":{"type":"step","step":name.replace("withdraw", "submit")},
            "reason":{"type":"literal","value":"No decision in time."}}}})
        }
        _ => json!({"type":"finish","outcome":"ended"}),
    };
    if name.starts_with("end") && name != "end-dropped" {
        step["followUp"] = json!({"office":"review","work":"Check the request."});
    }
    if let Some((_, wait)) = result_of.iter().find(|(step, _)| *step == name) {
        step["resultOf"] = json!(wait);
    }
    step
}

fn load(
    flows: &[Flow],
    result_of: &[(&str, &str)],
    activities: Value,
) -> Result<Definition, String> {
    let examples =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/coordinator/examples");
    let example = |name: &str| {
        registry_platform_yaml::Reader::new("workflow.yaml")
            .scan(&fs::read(examples.join(name).join("workflow.yaml")).unwrap())
            .unwrap()
            .unwrap()
            .to_json_value()
    };
    let mut project = example("standalone-review");
    let root = tempfile::tempdir().unwrap();
    if flows.iter().any(|(from, _, _)| *from == REPORT) {
        let mut job = example("external-job");
        project["types"] = job["types"].take();
        project["transforms"] = job["transforms"].take();
        project["operations"]["read-job"] = job["operations"]["read-job"].take();
        fs::copy(
            examples.join("external-job/functions.rhai"),
            root.path().join("functions.rhai"),
        )
        .unwrap();
    }
    if flows.iter().any(|(from, _, _)| *from == "submit-b") {
        project["operations"]["request-board"] =
            json!({"uses":"casework.submit-review-request/v1","connection":"board"});
    }
    let bindings = flows
        .iter()
        .flat_map(|(from, to, _)| [*from, *to])
        .filter(|name| *name != "Start" && !name.contains('/'))
        .map(|name| (name.to_owned(), binding(name, result_of)))
        .collect::<serde_json::Map<_, _>>();
    let flow = &mut project["workflow"];
    flow["bindings"] = bindings.into();
    flow["outcomes"] = json!({"ended":{"type":"null"}});
    flow["activities"] = activities;
    fs::write(root.path().join("procedure.bpmn"), drawing(flows)).unwrap();
    fs::write(
        root.path().join("workflow.yaml"),
        serde_norway::to_string(&project).unwrap(),
    )
    .unwrap();
    Definition::load(root.path()).map_err(|refusal| refusal.to_string())
}

/// The decision on request `a` as an activity, with these flows around it.
fn decision(around: &[Flow], result_of: &[(&str, &str)]) -> Result<Definition, String> {
    let mut flows = vec![
        ("submit-a", "await-a", ""),
        ("await-a", "decide-a", ""),
        ("decide-a", "end-approved", "approved"),
    ];
    flows.extend(
        [
            "rejected",
            "changes-requested",
            "answered",
            "cancelled",
            "superseded",
        ]
        .map(|status| ("decide-a", "end-other", status)),
    );
    flows.extend(around);
    load(
        &flows,
        result_of,
        json!({"review":{
            "kind":"ask-for-decision","label":"Decide","elements":["submit-a","await-a","decide-a"],
            "outputs":{"approval":{"onExit":"approved"}}
        }}),
    )
}

#[track_caller]
fn bypassed(loaded: Result<Definition, String>, step: &str) {
    let refusal = loaded.err().expect("a bypass is refused");
    assert!(
        refusal.contains(&format!("A route can bypass the entry to {step}.")),
        "{refusal}"
    );
}

const START: Flow = ("Start", "submit-a", "");

#[test]
fn a_decision_activity_takes_an_answer_that_came_before_the_withdrawal() {
    let around = [
        START,
        ("await-a/limit", "withdraw-a", ""),
        ("withdraw-a", "end-withdrawn", ""),
    ];
    for result_of in [&[][..], &[("withdraw-a", "await-a")]] {
        let loaded = decision(&around, result_of);
        assert!(loaded.is_ok(), "{result_of:?}: {:?}", loaded.err());
    }
}

#[test]
fn a_decision_activity_takes_the_answer_of_a_second_wait() {
    let around = |answer, limit| {
        [
            START,
            ("await-a/limit", "await-a-again", ""),
            ("await-a-again", answer, ""),
            ("await-a-again/limit", limit, ""),
        ]
    };
    let named = [("await-a-again", "await-a")];
    let loaded = decision(&around("decide-a", "end-late"), &named);
    assert!(loaded.is_ok(), "{:?}", loaded.err());
    // Its own limit brings no answer, and neither does a wait that keeps the
    // answer under its own name.
    bypassed(
        decision(&around("end-late", "decide-a"), &named),
        "decide-a",
    );
    bypassed(decision(&around("decide-a", "end-late"), &[]), "decide-a");
}

#[test]
fn a_decision_activity_refuses_the_reply_of_the_withdrawal_as_an_answer() {
    let around = [
        START,
        ("await-a/limit", "withdraw-a", ""),
        ("withdraw-a", "decide-a", ""),
    ];
    for result_of in [&[][..], &[("withdraw-a", "await-a")]] {
        bypassed(decision(&around, result_of), "decide-a");
    }
}

/// `resultOf` on another request leads where that request's wait leads.
#[test]
fn a_decision_activity_refuses_the_answer_to_another_request() {
    bypassed(
        decision(
            &[
                ("Start", "submit-b", ""),
                ("submit-b", "await-b", ""),
                ("await-b", "decide-a", ""),
                ("await-b/limit", "withdraw-b", ""),
                ("withdraw-b", "submit-a", ""),
                ("await-a/limit", "end-late", ""),
            ],
            &[("withdraw-b", "await-b")],
        ),
        "decide-a",
    );
    // Naming the wait of the activity does not make it the same request.
    let refusal = decision(
        &[
            ("Start", "submit-b", ""),
            ("submit-b", "submit-a", ""),
            ("await-a/limit", "withdraw-b", ""),
            ("withdraw-b", "end-withdrawn", ""),
        ],
        &[("withdraw-b", "await-a")],
    )
    .err()
    .expect("another request");
    assert!(refusal.contains("another review request"), "{refusal}");
}

/// A withdrawal that a route reaches without the wait proves nothing about it.
#[test]
fn a_decision_activity_refuses_a_withdrawal_reached_without_the_wait() {
    bypassed(
        decision(
            &[
                ("Start", "submit-b", ""),
                ("submit-b", "await-b", ""),
                ("await-b", "submit-a", ""),
                ("await-b/limit", "withdraw-a", ""),
                ("await-a/limit", "withdraw-a", ""),
                ("withdraw-a", "end-withdrawn", ""),
            ],
            &[("withdraw-a", "await-a")],
        ),
        "decide-a",
    );
}

/// While request `b` is open, the answer to `a` leads to a wait for a report
/// whose cancel would end the run and drop `b`.
#[test]
fn an_answer_through_a_withdrawal_does_not_hide_an_open_review_from_a_cancel() {
    let load = |end| {
        load(
            &[
                START,
                ("submit-a", "await-a", ""),
                ("await-a", "submit-report", ""),
                ("await-a/limit", "submit-b", ""),
                ("submit-b", "withdraw-a", ""),
                ("withdraw-a", "await-b", ""),
                ("await-b", "end-answered", ""),
                ("await-b/limit", "end-late", ""),
                ("submit-report", "await-report", ""),
                ("await-report", "end-answered", ""),
                ("await-report/limit", "end-late", ""),
                ("await-report/cancel", end, ""),
            ],
            &[("withdraw-a", "await-a")],
            json!({}),
        )
    };
    let handed_over = load("end-cancelled");
    assert!(handed_over.is_ok(), "{:?}", handed_over.err());
    let refusal = load("end-dropped").err().expect("the open review of b");
    assert!(
        refusal.contains("Ending end-dropped can leave the review at await-b outstanding"),
        "{refusal}"
    );
}
