// SPDX-License-Identifier: Apache-2.0
//! Static review of command authority in checked BPMN. No installed owner is assumed.
use registry_flow_core::{load_sources, Execution, Index, Plan, Stimulus};
use serde_json::{json, Value};

fn process(id: &str, body: &str) -> Vec<u8> {
    format!(
        r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
        xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:flow="urn:registry:flow:1"
        expressionLanguage="urn:registry:flow:condition:1" targetNamespace="urn:example:shelves">
        <process id="{id}" isExecutable="true">{body}</process></definitions>"#
    )
    .into_bytes()
}

fn command(id: &str, projection: &str) -> String {
    format!(
        r#"<serviceTask id="{id}"><extensionElements>
      <flow:call ref="book.action" action="open" projection="{projection}">
        <flow:input name="key" from="start.{projection}"/>
      </flow:call></extensionElements></serviceTask>"#
    )
}

fn project(body: &str, child: Option<(&str, &str)>, per_item: bool) -> Index<Vec<u8>> {
    let mut files = Index::new();
    let serial = json!({"type":"reference","basis":"confirmed"});
    let mut manifest = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"shelves","version":"1"},
        "processes":{"put":{"file":"processes/put.bpmn","callers":{"machine":{"roles":["keeper"]}},
            "asService":{"role":"record","products":["book"]}}},
        "connections":{"book":"breg.stock"}
    });
    if let Some((field, task)) = child {
        manifest["processes"]["write"] = json!({"file":"processes/write.bpmn",
            "callable":{"inputs":{(field):serial},"returns":{"stored":{}}}});
        files.insert(
            "processes/write.bpmn".into(),
            process(
                "write",
                &format!(
                    r#"
          <startEvent id="begin"/>{task}<endEvent id="stored"/>
          <sequenceFlow id="entry" sourceRef="begin" targetRef="open"/>
          <sequenceFlow id="finish" sourceRef="open" targetRef="stored"/>"#
                ),
            ),
        );
    }
    let action = |field: &str| {
        let origin = if matches!(field, "serial" | "other") {
            json!({"provider":"breg.stock","operation":"read","group":"rows","field":field})
        } else {
            json!({"start":true,"group":"order","field":field})
        };
        let mut op = json!({
            "activity":"run-registry-action","recipient":"store","purpose":"open","decision":"none",
            "settings":{"action":"open","projection":field},
            "exclusiveKey":"key","inputs":{"key":serial},"origins":{"key":origin},
            "outputs":{"status":{"type":"code","codes":["committed"],"basis":"confirmed"}},
            "native":{"project":"stock","revision":format!("sha256:{}","1".repeat(64)),
                "actionRevision":format!("sha256:{}","2".repeat(64)),
                "inputs":{"key":"serial"},"outputs":{},"effects":["entry"]},
            "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
                "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":3600}
        });
        if per_item && matches!(field, "serial" | "other") {
            op["perItem"] = json!(true);
        }
        op
    };
    let provider = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"breg.stock","version":"1","requests":{"order":{"version":"1","fields":{
            "first":serial,"second":serial,"which":{"type":"code","basis":"confirmed","codes":["a","b"]}}}},
        "operations":{"action":[action("first"),action("second"),action("serial"),action("other")],
            "read":[{"activity":"read-record","recipient":"store","purpose":"count",
                "inputs":{},"origins":{},"outputs":{
                    "status":{"type":"code","codes":["found"],"basis":"confirmed"},
                    "slots":{"type":"collection","identity":"serial","maximumItems":3,
                        "maximumBytes":8192,"basis":"confirmed","items":{"serial":serial,"other":serial}}},
                "recovery":{"method":"read","protection":"none","maximumAttempts":1,
                    "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":3600}}]}
    });
    files.insert(
        "contracts/providers/breg.stock.json".into(),
        serde_json::to_vec_pretty(&provider).unwrap(),
    );
    files.insert(
        "flow.yaml".into(),
        serde_json::to_vec_pretty(&manifest).unwrap(),
    );
    files.insert("processes/put.bpmn".into(),process("put", &format!(r#"
      <startEvent id="start"><extensionElements><flow:request ref="book.order"/></extensionElements></startEvent>
      {body}<endEvent id="done"/>"#)));
    files
}

fn fork(left: &str, right: &str) -> String {
    format!(
        r#"<parallelGateway id="fork"/>{left}{right}<parallelGateway id="join"/>
      <sequenceFlow id="entry" sourceRef="start" targetRef="fork"/>
      <sequenceFlow id="one" sourceRef="fork" targetRef="left"/>
      <sequenceFlow id="two" sourceRef="fork" targetRef="right"/>
      <sequenceFlow id="leave_one" sourceRef="left" targetRef="join"/>
      <sequenceFlow id="leave_two" sourceRef="right" targetRef="join"/>
      <sequenceFlow id="finish" sourceRef="join" targetRef="done"/>"#
    )
}

fn refused(files: Index<Vec<u8>>) {
    let errors = load_sources(files).expect_err("unsafe authorizations must fail at check time");
    assert!(
        errors.iter().any(|e| e.code == "flow.exclusive.conflict"),
        "{errors:?}"
    );
}

#[test]
fn a_register_action_without_recovery_repeats_soon_and_the_summary_says_so() {
    let body = format!(
        r#"{}<sequenceFlow id="entry" sourceRef="start" targetRef="left"/>
      <sequenceFlow id="finish" sourceRef="left" targetRef="done"/>"#,
        command("left", "first")
    );
    let mut files = project(&body, None, false);
    let contract = files
        .get_mut("contracts/providers/breg.stock.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(contract).unwrap();
    for op in provider["operations"]["action"].as_array_mut().unwrap() {
        op.as_object_mut().unwrap().remove("recovery").unwrap();
    }
    *contract = serde_json::to_vec(&provider).unwrap();
    let plan = load_sources(files).unwrap().plan;
    assert_eq!(
        json!(plan.contracts["book"].operations["action"][0].recovery),
        json!({"settlement":"by-key","method":"lookup","protection":"business-key",
            "maximumAttempts":3,"retryDelaySeconds":5,"windowSeconds":3600,
            "evidenceSeconds":86400})
    );
    let summary = json!(plan.owner_summary(None)).to_string();
    assert!(
        summary.contains("Flow tries up to 3 times, 5 seconds apart, for at most 1 hour."),
        "{summary}"
    );
}

#[test]
fn shared_source_conflicts_only_on_simultaneous_paths() {
    let left = command("left", "first");
    let both = fork(&left, &command("right", "first"));
    refused(project(&both, None, false));
    let either = both.replace("parallelGateway", "exclusiveGateway")
        .replace("id=\"fork\"/>", "id=\"fork\" default=\"two\"/>")
        .replace("targetRef=\"left\"/>",r#"targetRef="left">
          <conditionExpression xsi:type="tFormalExpression">start.which = "a"</conditionExpression></sequenceFlow>"#);
    load_sources(project(&either, None, false)).unwrap();
    load_sources(project(
        &fork(&left, &command("right", "second")),
        None,
        false,
    ))
    .unwrap();
}

#[test]
fn a_register_action_belongs_to_one_flow() {
    let call = r#"<callActivity id="left" calledElement="write"><extensionElements>
      <flow:input name="first" from="start.first"/></extensionElements></callActivity>"#;
    let task = command("open", "first");
    for (step, child, file, places) in [
        (
            command("left", "first"),
            None,
            "processes/put.bpmn",
            r#""right" and "left""#,
        ),
        (
            call.into(),
            Some(("first", task.as_str())),
            "processes/write.bpmn",
            r#""open" and "open""#,
        ),
    ] {
        let body = step
            + r#"<sequenceFlow id="entry" sourceRef="start" targetRef="left"/>
          <sequenceFlow id="finish" sourceRef="left" targetRef="done"/>"#;
        let mut files = project(&body, child, false);
        load_sources(files.clone()).unwrap();
        let mut manifest: Value = serde_json::from_slice(&files["flow.yaml"]).unwrap();
        let mut other = manifest["processes"]["put"].clone();
        other["file"] = json!("processes/other.bpmn");
        manifest["processes"]["other"] = other;
        files.insert("flow.yaml".into(), serde_json::to_vec(&manifest).unwrap());
        let second = std::str::from_utf8(&files["processes/put.bpmn"])
            .unwrap()
            .replace(r#"process id="put""#, r#"process id="other""#)
            .replace(r#""left""#, r#""right""#);
        files.insert("processes/other.bpmn".into(), second.into_bytes());
        let errors = load_sources(files).expect_err("the installation accepts one flow only");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert_eq!(errors[0].code, "flow.exclusive.owner");
        assert_eq!(errors[0].file, file);
        assert_eq!(
            errors[0].finding.message,
            format!(
                r#"The flows "other" and "put" use the same register action "open", in {places}. Only one flow can use it."#
            )
        );
    }
}

#[test]
fn a_register_action_has_one_operation_name_in_a_flow() {
    let body = command("left", "first")
        + &command("right", "second")
        + r#"<sequenceFlow id="entry" sourceRef="start" targetRef="left"/>
      <sequenceFlow id="next" sourceRef="left" targetRef="right"/>
      <sequenceFlow id="finish" sourceRef="right" targetRef="done"/>"#;
    let mut files = project(&body, None, false);
    load_sources(files.clone()).unwrap();
    let contract = files
        .get_mut("contracts/providers/breg.stock.json")
        .unwrap();
    let mut provider: Value = serde_json::from_slice(contract).unwrap();
    provider["operations"]["action_2"] = provider["operations"]["action"].clone();
    *contract = serde_json::to_vec(&provider).unwrap();
    let xml = files.get_mut("processes/put.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let (before, after) = text.split_once(r#"<serviceTask id="right">"#).unwrap();
    *xml = format!(
        r#"{before}<serviceTask id="right">{}"#,
        after.replacen("book.action", "book.action_2", 1)
    )
    .into_bytes();
    let errors = load_sources(files).expect_err("the installation accepts one name only");
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(errors[0].code, "flow.exclusive.owner");
    assert_eq!(
        errors[0].finding.message,
        r#"In the flow "put", "left" and "right" use the register action "open" under two operation names, book.action and book.action_2."#
    );
}

#[test]
fn an_exported_action_cannot_promise_a_result_it_never_reports() {
    const FILE: &str = "contracts/providers/breg.stock.json";
    let one = r#"<sequenceFlow id="entry" sourceRef="start" targetRef="left"/>
      <sequenceFlow id="finish" sourceRef="left" targetRef="done"/>"#;
    let files = project(&(command("left", "first") + one), None, false);
    load_sources(files.clone()).unwrap();
    let load = |edit: &dyn Fn(&mut Value)| {
        let mut files = files.clone();
        let mut provider: Value = serde_json::from_slice(&files[FILE]).unwrap();
        edit(&mut provider["operations"]["action"][0]);
        files.insert(FILE.into(), serde_json::to_vec(&provider).unwrap());
        load_sources(files)
    };
    let errors = load(&|op| {
        op["outputs"]["status"]["codes"] = json!(["committed", "withdrawn"]);
    })
    .expect_err("the host never reports the second code");
    assert_eq!(errors[0].code, "flow.operation.result");
    // A contract without a native pin belongs to another reviewed adapter. The
    // next check then asks for a route for its second result.
    let errors = load(&|op| {
        op["outputs"]["status"]["codes"] = json!(["committed", "withdrawn"]);
        op.as_object_mut().unwrap().remove("native");
    })
    .expect_err("the second result has no route");
    assert_eq!(errors[0].code, "flow.route.invalid");
    // A refusal is a result when settlement by key can confirm it, and the
    // process must then route it.
    let errors = load(&|op| {
        op["outputs"]["status"]["codes"] = json!(["committed", "refused"]);
    })
    .expect_err("the refusal has no route");
    assert_eq!(errors[0].code, "flow.route.invalid");
    // A refused action saved nothing, so it cannot also promise a record.
    let errors = load(&|op| {
        op["outputs"]["status"]["codes"] = json!(["committed", "refused"]);
        op["outputs"]["entry"] = json!({"type":"reference","basis":"confirmed"});
    })
    .expect_err("a refusal has no record");
    assert_eq!(errors[0].code, "flow.operation.result");
}

#[test]
fn a_child_cannot_hide_a_shared_key() {
    let right = r#"<callActivity id="right" calledElement="write"><extensionElements>
      <flow:input name="first" from="start.first"/></extensionElements></callActivity>"#;
    let task = command("open", "first");
    let shared = Some(("first", task.as_str()));
    refused(project(
        &fork(&command("left", "first"), right),
        shared,
        false,
    ));
    load_sources(project(
        &fork(&command("left", "second"), right),
        shared,
        false,
    ))
    .unwrap();
}

fn sibling_actions(left: &str, right: &str) -> Index<Vec<u8>> {
    let source = registry_flow_core::load("../../products/flow/examples/renewal-sites").unwrap();
    let mut files = source.sources().clone();
    files.retain(|name, _| !name.starts_with("examples/"));
    let provider = files
        .get_mut("contracts/providers/breg.licensing.json")
        .unwrap();
    let mut book: Value = serde_json::from_slice(provider).unwrap();
    let mut second = book["operations"]["action"][0].clone();
    second["settings"]["action"] = json!("extend_other");
    book["operations"]["action"]
        .as_array_mut()
        .unwrap()
        .push(second);
    for (index, field) in [left, right].into_iter().enumerate() {
        if field == "status" {
            let action = &mut book["operations"]["action"][index];
            action["inputs"]["approval"] =
                json!({"type":"code","codes":["approved"],"basis":"confirmed"});
            action["origins"]["approval"]["field"] = json!("status");
            action["origins"]["approval"]["code"] = json!("approved");
        }
    }
    *provider = serde_json::to_vec_pretty(&book).unwrap();
    let xml = files.get_mut("processes/service.bpmn").unwrap();
    let text = std::str::from_utf8(xml).unwrap();
    let start = text.find("<serviceTask id=\"renew\"").unwrap();
    let end = text[start..].find("</serviceTask>").unwrap() + start + "</serviceTask>".len();
    let task = &text[start..end];
    let both = fork(
        &task
            .replace("id=\"renew\"", "id=\"left\"")
            .replace("decide.receipt", &format!("decide.{left}")),
        &task
            .replace("id=\"renew\"", "id=\"right\"")
            .replace("decide.receipt", &format!("decide.{right}"))
            .replace("renew_licence", "extend_other"),
    );
    *xml = text
        .replace(
            task,
            &both.replace(
                r#"<sequenceFlow id="entry" sourceRef="start" targetRef="fork"/>"#,
                "",
            ),
        )
        .replace("targetRef=\"renew\"", "targetRef=\"fork\"")
        .replace(
            r#"<sequenceFlow id="path8" sourceRef="renew" targetRef="done"/>"#,
            "",
        )
        .into_bytes();
    files
}

#[test]
fn sibling_actions_can_both_record_the_decision_code() {
    load_sources(sibling_actions("status", "status")).unwrap();
}

#[test]
fn recording_the_decision_code_does_not_spend_a_siblings_receipt() {
    load_sources(sibling_actions("receipt", "status")).unwrap();
}

#[test]
fn one_approval_cannot_authorize_sibling_actions() {
    let mut files = sibling_actions("receipt", "receipt");
    refused(files.clone());

    // A non-disclosed approval prerequisite is also a one-time authority.
    let mut book: Value =
        serde_json::from_slice(&files["contracts/providers/breg.licensing.json"]).unwrap();
    for op in book["operations"]["action"].as_array_mut().unwrap() {
        op["inputs"].as_object_mut().unwrap().remove("approval");
        let proof = op["origins"]
            .as_object_mut()
            .unwrap()
            .remove("approval")
            .unwrap();
        op["requires"].as_array_mut().unwrap().push(proof);
    }
    files.insert(
        "contracts/providers/breg.licensing.json".into(),
        serde_json::to_vec_pretty(&book).unwrap(),
    );
    let xml = files.get_mut("processes/service.bpmn").unwrap();
    *xml = std::str::from_utf8(xml)
        .unwrap()
        .replace(r#"<flow:input name="approval" from="decide.receipt"/>"#, "")
        .into_bytes();
    refused(files);
}

fn items(field: &str, source: &str, granted: bool) -> Index<Vec<u8>> {
    let call = format!(
        r#"<serviceTask id="read"><extensionElements>
      <flow:call ref="book.read"/></extensionElements></serviceTask>
      <callActivity id="each" calledElement="write"><extensionElements>
        <flow:items from="read.slots" item="row" output="result" concurrency="2"/>
        <flow:input name="{field}" from="{source}"/>
      </extensionElements><multiInstanceLoopCharacteristics/></callActivity>
      <sequenceFlow id="entry" sourceRef="start" targetRef="read"/>
      <sequenceFlow id="list" sourceRef="read" targetRef="each"/>
      <sequenceFlow id="finish" sourceRef="each" targetRef="done"/>"#
    );
    project(&call, Some((field, &command("open", field))), granted)
}

#[test]
fn item_authority_requires_both_the_original_member_identity_and_the_reviewed_grant() {
    refused(items("first", "start.first", false));
    refused(items("serial", "row.serial", false));
    refused(items("other", "row.other", true));
    load_sources(items("serial", "row.serial", true)).unwrap();
}

fn admitted(plan: &Plan, first: &str, second: &str) -> Execution {
    plan.begin(
        "run",
        "put",
        &json!({"first":first,"second":second,"which":"a"}),
        0,
    )
    .unwrap()
}

fn restore(state: &Execution) -> Execution {
    let saved = json!(state);
    assert!(saved.get("claims").is_none());
    serde_json::from_value(saved).unwrap()
}

#[test]
fn different_inputs_with_the_same_key_refuse_before_either_command() {
    let mut files = project(
        &fork(&command("left", "first"), &command("right", "second")),
        None,
        false,
    );
    let secret = "private:duplicate-key";
    let example = json!({
        "apiVersion":"id.registrystack.org/formats/flow/example/v1alpha2",
        "kind":"FlowExample","process":"put","input":{"first":secret,"second":secret,"which":"a"},
        "events":[{"step":"one/left","response":{"status":"committed"}},
                  {"step":"two/right","response":{"status":"committed"}}],
        "expect":{"calls":[
          {"step":"one/left","operation":"book.action","values":{"key":secret}},
          {"step":"two/right","operation":"book.action","values":{"key":secret}}
        ],"end":"done","output":{}}
    });
    files.insert(
        "examples/duplicate.json".into(),
        serde_json::to_vec(&example).unwrap(),
    );
    let p = load_sources(files).unwrap();
    let state = admitted(&p.plan, secret, secret);
    for base in [&state, &restore(&state)] {
        let d = p.plan.decide(base, 0, Stimulus::Wake).unwrap_err();
        assert_eq!(d.code, "flow.exclusive.conflict");
        assert_eq!(d.object_id, "fork");
        assert!(!format!("{d:?}").contains(secret));
        assert!(base.pending.is_empty() && base.progress.calls.is_empty());
    }
    let report = p.test();
    assert_eq!(report.diagnostics.len(), 1);
    assert_eq!(report.diagnostics[0].code, "flow.exclusive.conflict");
    assert!(!format!("{:?}", report.diagnostics).contains(secret));
    assert!(report.examples.is_empty());
}

#[test]
fn clearing_one_unknown_does_not_release_new_work_while_the_other_is_unresolved() {
    let left = command("left", "first")
        + r#"
        <serviceTask id="read"><extensionElements><flow:call ref="book.read"/></extensionElements></serviceTask>
        <sequenceFlow id="after" sourceRef="left" targetRef="read"/>"#;
    let body = fork(&left, &command("right", "second")).replace(
        r#"sourceRef="left" targetRef="join""#,
        r#"sourceRef="read" targetRef="join""#,
    );
    let plan = load_sources(project(&body, None, false)).unwrap().plan;
    let started = plan
        .decide(&admitted(&plan, "a", "b"), 0, Stimulus::Wake)
        .unwrap();
    let keys: Vec<_> = started
        .intents
        .iter()
        .map(|i| i.occurrence.key().unwrap())
        .collect();
    assert_eq!(keys.len(), 2);
    assert_eq!(started.intents[0].occurrence.step, "left");
    let mut state = started.state;
    for key in &keys {
        state = plan
            .decide(
                &restore(&state),
                0,
                Stimulus::Hold {
                    key: key.clone(),
                    reason: "unknown".into(),
                },
            )
            .unwrap()
            .state;
    }
    assert_eq!(state.holds.len(), 2);
    let receipt = |i: usize| Stimulus::Verified {
        key: keys[i].clone(),
        receipt: format!("recorded-{i}"),
        output: json!({"status":"committed"}),
    };
    for observation in [receipt(0), Stimulus::Wake, receipt(0)] {
        let held = plan.decide(&restore(&state), 1, observation).unwrap();
        assert_eq!(held.state.holds.len(), 1);
        assert!(held.state.holds[&keys[1]].contains("unknown"));
        assert!(held.claims.is_empty() && held.intents.is_empty() && !held.more);
        state = held.state;
    }
    let released = plan.decide(&restore(&state), 2, receipt(1)).unwrap();
    assert!(released.state.holds.is_empty());
    assert_eq!(released.intents.len(), 1);
    assert_eq!(released.intents[0].occurrence.step, "read");
    let replay = plan
        .decide(&restore(&released.state), 2, receipt(1))
        .unwrap();
    assert!(replay.intents.is_empty() && replay.claims.is_empty());
}

#[test]
fn same_key_is_scoped_to_the_actual_owner_action() {
    let mut files = project(
        &fork(
            &command("left", "first"),
            &command("right", "second").replace("action=\"open\"", "action=\"lend\""),
        ),
        None,
        false,
    );
    let book = files
        .get_mut("contracts/providers/breg.stock.json")
        .unwrap();
    let mut d: Value = serde_json::from_slice(book).unwrap();
    d["operations"]["action"][1]["settings"]["action"] = json!("lend");
    *book = serde_json::to_vec(&d).unwrap();
    let plan = load_sources(files).unwrap().plan;
    let state = admitted(&plan, "same", "same");
    let change = plan.decide(&state, 0, Stimulus::Wake).unwrap();
    assert_eq!((change.claims.len(), change.intents.len()), (2, 2));
    assert!(change.claims.iter().all(|(_, _, key)| key == "same"));
}

#[test]
fn preflight_tracks_the_whole_fork_even_before_a_delayed_child() {
    let right = r#"<callActivity id="right" calledElement="write"><extensionElements>
      <flow:input name="first" from="start.first"/></extensionElements></callActivity>"#;
    let mut files = project(
        &fork(&command("left", "second"), right),
        Some(("first", &command("open", "first"))),
        false,
    );
    let child = files.get_mut("processes/write.bpmn").unwrap();
    *child = std::str::from_utf8(child)
        .unwrap()
        .replace(
            r#"targetRef="open"/>"#,
            r#"targetRef="pause"/>
      <intermediateCatchEvent id="pause"><timerEventDefinition>
        <timeDuration>PT2S</timeDuration></timerEventDefinition></intermediateCatchEvent>
      <sequenceFlow id="later" sourceRef="pause" targetRef="open"/>"#,
        )
        .into_bytes();
    let plan = load_sources(files).unwrap().plan;
    let start = admitted(&plan, "late", "early");
    let conflict = admitted(&plan, "late", "late");
    assert_eq!(
        plan.decide(&conflict, 0, Stimulus::Wake).unwrap_err().code,
        "flow.exclusive.conflict"
    );
    let group = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    assert_eq!((group.claims.len(), group.intents.len()), (2, 1));
    assert_eq!(
        group.claims,
        plan.decide(&restore(&start), 0, Stimulus::Wake)
            .unwrap()
            .claims
    );
    assert_eq!(group.intents[0].occurrence, group.claims[0].0);
    assert_eq!(group.claims[0].0.example_path(), "one/left");
    assert_eq!(group.claims[0].1, "put");
    assert_eq!(group.claims[0].2, "early");
    assert_eq!(group.claims[1].0.example_path(), "two/right/open");
    assert_eq!(group.claims[1].1, "write");
    assert_eq!(group.claims[1].2, "late");
    let delayed = plan
        .decide(&restore(&group.state), 2000, Stimulus::Wake)
        .unwrap();
    assert!(delayed.claims.is_empty());
    assert_eq!(delayed.intents.len(), 1);
    assert_eq!(delayed.intents[0].occurrence, group.claims[1].0);
    for base in [&start, &group.state] {
        let stopped = plan.decide(&restore(base), 0, Stimulus::Stop).unwrap();
        let wake = plan
            .decide(&restore(&stopped.state), 2000, Stimulus::Wake)
            .unwrap();
        let expired = plan
            .decide(&restore(base), base.deadline, Stimulus::Wake)
            .unwrap();
        for change in [stopped, wake, expired] {
            assert!(change.state.stopping && !change.more && change.due.is_none());
            assert!(change.claims.is_empty() && change.intents.is_empty());
        }
    }
}

#[test]
fn first_slot_preflights_every_confirmed_member_once_and_stop_blocks_the_next() {
    let plan = load_sources(items("serial", "row.serial", true))
        .unwrap()
        .plan;
    let state = admitted(&plan, "a", "b");
    let read = plan.decide(&state, 0, Stimulus::Wake).unwrap();
    assert!(read.claims.is_empty());
    let seen = |keys: &[&str]| Stimulus::Verified {
        key: read.intents[0].occurrence.key().unwrap(),
        receipt: "read-1".into(),
        output: json!({"status":"found","slots":keys.iter().map(|k|json!({"serial":k,"other":"x"})).collect::<Vec<_>>()}),
    };
    let empty = plan.decide(&read.state, 0, seen(&[])).unwrap();
    assert!(empty.claims.is_empty() && empty.intents.is_empty());
    assert!(plan.decide(&read.state, 0, seen(&["Z", "B", "Z"])).is_err());
    let keys = ["Z", "B", "M"];
    let group = plan.decide(&read.state, 0, seen(&keys)).unwrap();
    assert_eq!(group.claims.len(), 3);
    assert_eq!(group.intents.len(), 2);
    for ((at, procedure, value), key) in group.claims.iter().zip(keys) {
        assert_eq!(at.example_path(), format!("each[{key}]/open"));
        assert_eq!(procedure, "write");
        assert_eq!(value, key);
    }
    for intent in &group.intents {
        assert!(group.claims[..2]
            .iter()
            .any(|(at, _, key)| *at == intent.occurrence && *key == intent.call.values["key"]));
    }
    let replayed = plan.decide(&restore(&read.state), 0, seen(&keys)).unwrap();
    assert_eq!(group.claims, replayed.claims);
    for event in [Stimulus::Wake, seen(&keys)] {
        let duplicate = plan.decide(&restore(&group.state), 0, event).unwrap();
        assert!(duplicate.claims.is_empty() && duplicate.intents.is_empty());
    }
    let released = Stimulus::Verified {
        key: group.claims[1].0.key().unwrap(),
        receipt: "committed-B".into(),
        output: json!({"status":"committed"}),
    };
    let refill = plan
        .decide(&restore(&group.state), 0, released.clone())
        .unwrap();
    assert!(refill.claims.is_empty());
    assert_eq!(refill.intents.len(), 1);
    assert_eq!(refill.intents[0].occurrence, group.claims[2].0);
    for (from, answer) in [(&read.state, seen(&keys)), (&group.state, released)] {
        let stopped = plan.decide(&restore(from), 0, Stimulus::Stop).unwrap();
        let settled = plan.decide(&restore(&stopped.state), 0, answer).unwrap();
        assert!(settled.state.stopping && !settled.more);
        assert!(settled.claims.is_empty() && settled.intents.is_empty());
    }
}
