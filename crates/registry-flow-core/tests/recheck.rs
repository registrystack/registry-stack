// SPDX-License-Identifier: Apache-2.0
//! While a step waits, an earlier read is repeated. An answer that the author
//! drew an event for ends the wait. Every other answer leaves it open.
use registry_flow_core::{
    load_sources, owner_review::proposal, Execution, Index, Occurrence, Plan, Stimulus,
};
use serde_json::{json, Value};

#[path = "support/recheck.rs"]
mod support;
use support::{event, project, provider, two_events, PROVIDER};

const EXAMPLE: &str = "examples/one.json";

fn plan(files: Index<Vec<u8>>) -> Plan {
    load_sources(files).unwrap_or_else(|e| panic!("{e:?}")).plan
}

fn answer(state: &str) -> Value {
    json!({"record":"case-1","status":"found","state":state})
}

fn key(at: &Occurrence) -> String {
    at.key().unwrap()
}

fn verified(key: &str, output: Value) -> Stimulus {
    Stimulus::Verified {
        key: key.to_owned(),
        output,
        receipt: format!("receipt of {key}"),
    }
}

/// A run whose office works and whose record was read once. Returns the
/// reservations of the office and of the repeated read.
fn waiting(plan: &Plan) -> (Execution, String, String) {
    let start = plan
        .begin("one", "case", &json!({"record":"case-1"}), 0)
        .unwrap();
    let read = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let asked = plan
        .decide(
            &read.state,
            1,
            verified(&key(&read.intents[0].occurrence), answer("current")),
        )
        .unwrap();
    let [office, again] = asked.intents.as_slice() else {
        panic!("one case for the office and one repeated read")
    };
    assert_eq!(office.call.step, "review");
    assert_eq!(again.call.step, "filing");
    assert_eq!(again.call.operation, "office.read");
    assert_eq!(again.call.values, json!({"record":"case-1"}));
    assert_ne!(again.occurrence, read.intents[0].occurrence);
    assert_eq!(asked.dropped, Vec::<String>::new());
    let keys = (key(&office.occurrence), key(&again.occurrence));
    (asked.state, keys.0, keys.1)
}

/// The state as the worker stores and loads it.
fn stored(state: &Execution) -> Execution {
    serde_json::from_value(serde_json::to_value(state).unwrap()).unwrap()
}

#[test]
fn each_answer_takes_its_own_event_after_the_work_is_closed() {
    let plan = plan(project(&two_events()));
    for (state, end) in [("withdrawn", "withdrawn_end"), ("replaced", "replaced_end")] {
        let (asked, office, again) = waiting(&plan);
        assert_eq!(asked.leaving(&office), None);
        let left = plan
            .decide(&asked, 2, verified(&again, answer(state)))
            .unwrap();
        assert_eq!(left.state.leaving(&office), Some(state));
        assert_eq!(left.state.progress.end, None, "the office may have decided");
        let closed = plan
            .decide(
                &stored(&left.state),
                3,
                Stimulus::Closed {
                    key: office.clone(),
                },
            )
            .unwrap();
        assert_eq!(closed.state.progress.end.as_deref(), Some(end));
        assert_eq!(closed.state.leaving(&office), None);
        assert!(!closed.state.completed.contains_key(&office), "no result");
        assert!(closed.state.completed.contains_key(&again));
    }
}

#[test]
fn any_other_answer_leaves_the_step_open_and_the_read_reserved() {
    let plan = plan(project(&two_events()));
    let (asked, office, again) = waiting(&plan);
    assert!(asked.recheck(&plan, &again).is_some());
    assert!(asked.recheck(&plan, &office).is_none());
    let mut state = asked;
    for at in 2..5 {
        let next = plan
            .decide(&state, at, verified(&again, answer("current")))
            .unwrap();
        assert_eq!(next.state.leaving(&office), None);
        assert_eq!(next.intents.len(), 0, "the reservation is the same");
        state = stored(&next.state);
    }
    // An answer about another record is no answer to this question.
    let mut other = answer("withdrawn");
    other["record"] = json!("case-2");
    assert!(plan.decide(&state, 6, verified(&again, other)).is_err());
    // Nothing was read into the run, so the first answer is still its value.
    let done = plan
        .decide(&state, 7, verified(&office, json!({"status":"approved"})))
        .unwrap();
    assert_eq!(done.state.progress.end.as_deref(), Some("approved"));
    assert_eq!(done.dropped, [again]);
}

#[test]
fn a_decision_that_came_first_counts() {
    let plan = plan(project(&two_events()));
    let (asked, office, again) = waiting(&plan);
    let left = plan
        .decide(&asked, 2, verified(&again, answer("withdrawn")))
        .unwrap();
    // The office answers the request to close with its earlier decision.
    let decided = plan
        .decide(
            &stored(&left.state),
            3,
            verified(&office, json!({"status":"rejected"})),
        )
        .unwrap();
    assert_eq!(decided.state.progress.end.as_deref(), Some("rejected"));
    assert!(decided.state.completed.contains_key(&again), "both stay");
    assert!(decided.state.completed.contains_key(&office));

    // The answer of the read arrives after the decision was taken.
    let decided = plan
        .decide(&asked, 2, verified(&office, json!({"status":"rejected"})))
        .unwrap();
    let late = plan
        .decide(&decided.state, 3, verified(&again, answer("withdrawn")))
        .unwrap();
    assert_eq!(late.state.progress.end.as_deref(), Some("rejected"));
    assert_eq!(late.dropped, Vec::<String>::new());
}

#[test]
fn nothing_is_left_without_a_matching_answer() {
    let plan = plan(project(&two_events()));
    let (asked, office, _) = waiting(&plan);
    assert!(plan
        .decide(&asked, 2, Stimulus::Closed { key: office })
        .is_err());
}

#[test]
fn a_repeated_read_is_no_call_of_the_route_and_the_review_names_it() {
    let checked = load_sources(project(&two_events())).unwrap();
    let (asked, _, _) = waiting(&checked.plan);
    let calls: Vec<_> = asked.progress.calls.iter().map(|c| &c.step).collect();
    assert_eq!(calls, ["filing", "review"]);
    let text = proposal(&checked, None).unwrap().text();
    for part in [
        "repeats case.filing at most every 5 minutes",
        "replaced if filing.state is replaced, withdrawn if filing.state is withdrawn",
        "No answer, a refusal or any other answer leaves case.review open",
    ] {
        assert!(text.contains(part), "{part} in {text}");
    }
}

#[test]
fn examples_write_the_answer_of_the_repeated_read() {
    let test = |events: Value, end: &str| {
        let mut files = project(&two_events());
        let example = json!({"apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
            "kind":"FlowExample","process":"case","input":{"record":"case-1"},"events":events,
            "expect":{"calls":[
                {"step":"filing","operation":"office.read","values":{"record":"case-1"}},
                {"step":"review","operation":"office.review","values":{"record":"case-1"}}],
                "end":end,"output":{}}});
        files.insert(EXAMPLE.into(), serde_json::to_vec(&example).unwrap());
        load_sources(files).unwrap().test()
    };
    let read = |step: &str, state: &str| json!({"step":step,"response":answer(state)});
    let result = test(
        json!([
            read("filing", "current"),
            read("review/filing", "current"),
            {"advanceSeconds":300},
            read("review/filing", "withdrawn")
        ]),
        "withdrawn_end",
    );
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    let trace = result.trace[EXAMPLE].join("\n");
    for part in [
        "While review waits, filing.state is read again.",
        "The answer at review/filing ends no wait.",
        "The work at review is closed without a result. Continue to withdrawn.",
    ] {
        assert!(trace.contains(part), "{part} in {trace}");
    }
    let result = test(
        json!([
            read("filing", "current"),
            {"step":"review","response":{"status":"approved"}}
        ]),
        "approved",
    );
    assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
    // After the decision nobody reads the record again.
    let result = test(
        json!([
            read("filing", "current"),
            {"step":"review","response":{"status":"approved"}},
            read("review/filing", "withdrawn")
        ]),
        "approved",
    );
    assert_eq!(result.diagnostics[0].code, "flow.example.order");
}

#[test]
fn a_code_without_an_event_is_named_and_not_refused() {
    let checked = load_sources(project(&event(
        "withdrawn",
        r#"filing.state = "withdrawn""#,
        None,
    )))
    .unwrap();
    let recheck = &checked.plan.processes["case"].rechecks["review"];
    assert_eq!(recheck.open, ["current", "replaced"]);
    assert_eq!(recheck.seconds, 300);
    assert!(checked.test().diagnostics.is_empty());
}

#[test]
fn an_event_that_cannot_run_is_refused_with_what_to_do() {
    let says = |files: Index<Vec<u8>>, code: &str, parts: &[&str]| {
        let errors = load_sources(files).expect_err(code);
        assert_eq!(errors[0].code, code, "{errors:?}");
        let text = errors[0].render_human();
        for part in parts {
            assert!(text.contains(part), "{part} in {text}");
        }
    };
    let one = |condition: &str, every| project(&event("withdrawn", condition, every));
    says(
        one(r#"filing.state = "gone""#, None),
        "flow.recheck.code",
        &[
            "filing.state never answers gone.",
            "current, withdrawn, replaced",
        ],
    );
    for condition in [
        r#"filing.record = "withdrawn""#,
        r#"start.record = "withdrawn""#,
        r#"review.status = "approved""#,
        r#"absent.state = "withdrawn""#,
    ] {
        says(
            one(condition, None),
            "flow.recheck.read",
            &["Compare a code of a step before this one"],
        );
    }
    let ready = r#"filing.state = "withdrawn""#;
    says(
        one(ready, Some("5 minutes")),
        "flow.recheck.interval",
        &["PT5M"],
    );
    let two = |second: &str, every| {
        project(&format!(
            "{}\n{}",
            event("withdrawn", ready, None),
            event("replaced", second, every)
        ))
    };
    says(
        two(ready, None),
        "flow.recheck.code",
        &["Two events on review have the same condition."],
    );
    let other = r#"filing.state = "replaced""#;
    says(
        two(other, Some("PT1M")),
        "flow.recheck.shared",
        &["PT300S", "filing.state"],
    );
    says(
        two(r#"filing.status = "found""#, None),
        "flow.recheck.shared",
        &["same field of one read"],
    );
    let mut files = project(&event("withdrawn", ready, None));
    let text = String::from_utf8(files[support::PROCESS].clone()).unwrap();
    files.insert(
        support::PROCESS.into(),
        text.replace(r#"attachedToRef="review""#, r#"attachedToRef="filing""#)
            .into_bytes(),
    );
    says(
        files,
        "flow.recheck.step",
        &["Attach the condition event to a step that asks an office"],
    );
}

#[test]
fn an_unclear_answer_of_another_system_never_ends_a_wait() {
    let compile = |code: &str, answer: &str| {
        let mut contract = provider();
        let read = &mut contract["operations"]["read"][0];
        let object = read.as_object_mut().unwrap();
        object.remove("correlates");
        object["activity"] = json!("call-external");
        object.insert("settings".into(), json!({"version":"1"}));
        object["outputs"] = json!({
            "status":{"type":"code","codes":["found","gone","not-checked"],"basis":"confirmed"},
            "record":{"type":"string","maximumLength":80,"basis":"confirmed","on":["found"]}});
        object.insert(
            "http".into(),
            json!({"type":"fixed-read","method":"GET","path":"/records/{record}",
                "headers":{"Accept":{"value":"application/json"}},
                "responses":{(answer):{"status":"gone"},"200":{"status":"found","fields":{
                    "record":{"pointer":"/record","type":"string"}}}},
                "afterBudget":"not-checked"}),
        );
        let record = contract["requests"]["submit"]["fields"]["record"].clone();
        let input = &mut contract["operations"]["review"][0];
        input["inputs"]["record"] = record;
        input["origins"]["record"] = json!({"start":true,"group":"filing","field":"record"});
        let mut files = project(&event(
            "withdrawn",
            &format!(r#"filing.status = "{code}""#),
            None,
        ));
        let text = String::from_utf8(files[support::PROCESS].clone()).unwrap();
        files.insert(
            support::PROCESS.into(),
            text.replace(
                r#"<flow:call ref="office.read">"#,
                r#"<flow:call ref="office.read" version="1">"#,
            )
            .replace(r#"from="filing.record""#, r#"from="start.record""#)
            // Each code of the first read needs a route of its own.
            .replace(
                r#"<sequenceFlow id="f2" sourceRef="filing" targetRef="review"/>"#,
                r#"<exclusiveGateway id="first" default="other"/>
    <endEvent id="unknown"/>
    <sequenceFlow id="f2" sourceRef="filing" targetRef="first"/>
    <sequenceFlow id="known" sourceRef="first" targetRef="review">
      <conditionExpression xsi:type="bpmn:tFormalExpression">filing.status = "found"</conditionExpression>
    </sequenceFlow>
    <sequenceFlow id="other" sourceRef="first" targetRef="unknown"/>"#,
            )
            .into_bytes(),
        );
        files.insert(PROVIDER.into(), serde_json::to_vec(&contract).unwrap());
        load_sources(files).map(|_| ())
    };
    compile("gone", "410").unwrap_or_else(|e| panic!("{e:?}"));
    for (code, answer) in [("gone", "404"), ("not-checked", "410")] {
        let errors = compile(code, answer).unwrap_err();
        assert_eq!(errors[0].code, "flow.recheck.unclear", "{errors:?}");
        assert!(errors[0].render_human().contains("200 to 299 or 410"));
    }
}

#[test]
fn a_changed_record_returns_to_a_fresh_question_after_the_owner_closes() {
    let events = event("replaced", r#"filing.state = "replaced""#, None)
        .replace(r#"<endEvent id="replaced_end"/>"#, "")
        .replace(r#"targetRef="replaced_end""#, r#"targetRef="again""#);
    let mut files = project(&events);
    let xml = files.get_mut(support::PROCESS).unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(
            r#"sourceRef="filing" targetRef="review"/>"#,
            r#"sourceRef="filing" targetRef="again"/>
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <sequenceFlow id="ask" sourceRef="again" targetRef="review"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="limit"/>
        <endEvent id="limit"/>"#,
        )
        .into_bytes();
    let plan = plan(files);
    let (asked, office, again) = waiting(&plan);
    let left = plan
        .decide(&asked, 2, verified(&again, answer("replaced")))
        .unwrap();
    assert!(left.intents.is_empty());
    assert_eq!(left.state.leaving(&office), Some("replaced"));
    let next = plan
        .decide(&stored(&left.state), 3, Stimulus::Closed { key: office })
        .unwrap();
    let [review, recheck] = next.intents.as_slice() else {
        panic!("fresh question and read")
    };
    assert_eq!(review.occurrence.example_path(), "again[2]/review");
    assert_ne!(key(&recheck.occurrence), again);
    let done = plan
        .decide(
            &stored(&next.state),
            4,
            verified(&key(&review.occurrence), json!({"status":"approved"})),
        )
        .unwrap();
    assert_eq!(done.state.progress.end.as_deref(), Some("approved"));
    assert_eq!(done.dropped, [key(&recheck.occurrence)]);
}
