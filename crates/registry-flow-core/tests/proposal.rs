// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{
    load, load_sources, owner_review::proposal, verify_provider, Index, Stimulus,
};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};

const SOURCE: &str = "breg.records";

fn descriptor(verb: &str) -> Value {
    let observing = verb == "wait";
    let mut op = json!({
        "activity": "proposal-operation", "recipient": "registry", "purpose": "filing",
        "settings":{"action":"amend","version":"R2"},
        "inputs":{}, "origins":{}, "outputs":{},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"none",
            "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600}
    });
    let handle = json!({
        "proposalId":{"type":"reference","basis":"confirmed","resource":{
            "kind":"proposal","source":SOURCE,"name":"amend"}},
        "revision":{"type":"integer","minimum":1,"maximum":9007199254740991i64,"basis":"confirmed"},
        "submissionVersion":{"type":"integer","minimum":1,"maximum":4294967295u32,"basis":"confirmed"}
    });
    op["outputs"] = handle.clone();
    if verb != "start" {
        op["inputs"] = handle;
        for field in ["proposalId", "revision", "submissionVersion"] {
            op["origins"][field] = json!({"provider":SOURCE,"operation":"prior",
                "settings":{"action":"amend","version":"R2"},"group":"handle","field":field});
        }
    }
    if observing {
        op["activity"] = json!("await-proposal");
        op["wait"] = json!({"until":"ask-or-resolution","applicationMode":"manual",
            "reconciliationIntervalSeconds":5,"maximumProposalWaitSeconds":90});
        op["recovery"]["method"] = json!("read");
        op["recovery"].as_object_mut().unwrap().remove("settlement");
        op["outputs"]["status"] = json!({"type":"code","basis":"confirmed","codes":[
            "applied","rejected","cancelled","changes-requested","needs-resubmission",
            "superseded","ask-open","ready-to-apply"]});
        op["outputs"]["askId"] = json!({"type":"reference","basis":"confirmed","on":["ask-open"]});
        op["correlates"] =
            json!({"proposalId":"proposalId","submissionVersion":"submissionVersion"});
    } else {
        op["proposal"] = json!({"command":verb});
        for field in ["proposalId", "revision", "submissionVersion"] {
            op["outputs"][field]["on"] = json!(["committed"]);
        }
        op["outputs"]["status"] = json!({"type":"code","basis":"confirmed",
            "codes":["committed","refused","conflict"]});
        if matches!(verb, "start" | "edit" | "revise" | "rebase") {
            op["proposal"]["inputs"] = json!({"value":"newValue"});
            op["inputs"]["newValue"] =
                json!({"type":"string","basis":"proposed","maximumLength":40});
        }
        if matches!(verb, "message" | "answer") {
            op["inputs"]["text"] = json!({"type":"string","basis":"proposed",
                "maximumLength":2000,"maximumUtf8Bytes":2000});
        }
        if verb == "answer" {
            op["inputs"]["askId"] = json!({"type":"reference","basis":"confirmed"});
            op["origins"]["askId"] = op["origins"]["proposalId"].clone();
            op["origins"]["askId"]["field"] = json!("askId");
        }
        if verb == "add" {
            op["proposal"]["slot"] = json!("support");
            op["proposal"]["contentType"] = json!("text/plain");
            op["inputs"]["content"] =
                json!({"type":"string","basis":"proposed","maximumLength":480});
        }
    }
    json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":SOURCE,"version":"2","operations":{"step":[op]}})
}

fn accepts(provider: &Value) -> bool {
    let bytes = serde_json::to_vec(provider).unwrap();
    verify_provider(&bytes, SOURCE, &sha256_uri(&bytes)).is_ok()
}

#[test]
fn admits_the_eleven_commands_and_one_read_only_wait_on_v2_only() {
    for verb in [
        "start", "edit", "submit", "add", "answer", "message", "revise", "rebase", "retry",
        "cancel", "apply", "wait",
    ] {
        let mut provider = descriptor(verb);
        assert!(accepts(&provider), "missing {verb}");
        provider["apiVersion"] = json!("id.registrystack.org/formats/flow/provider/v1alpha1");
        assert!(!accepts(&provider));
    }
}

#[test]
fn rejects_broadened_authority_or_incomplete_projection() {
    for (verb, path, value) in [
        ("start", "/proposal/command", json!("Start")),
        ("edit", "/proposal/actor", json!("staff")),
        ("retry", "/recovery/settlement", json!("manual")),
        ("submit", "/settings/action", json!("Amend")),
        ("submit", "/settings/version", json!("r2")),
        ("submit", "/settings/Version", json!("R2")),
        (
            "submit",
            "/inputs/proposalId/resource/source",
            json!("breg.another"),
        ),
        ("cancel", "/inputs/revision/basis", json!("proposed")),
        ("cancel", "/inputs/revision/step", json!(2)),
        ("rebase", "/origins/revision/group", json!("other")),
        (
            "apply",
            "/inputs/approval",
            json!({"type":"boolean","basis":"confirmed"}),
        ),
        ("answer", "/origins/askId/operation", json!("unrelated")),
        ("message", "/inputs/text/maximumUtf8Bytes", json!(2001)),
        ("add", "/proposal/contentType", json!(null)),
        ("wait", "/wait/maximumProposalWaitSeconds", json!(0)),
        ("wait", "/wait/reconciliationIntervalSeconds", json!(91)),
        ("wait", "/wait/until", json!("settlement")),
        ("wait", "/wait/applicationMode", json!("automatic")),
        ("wait", "/wait/hookProof", json!(true)),
        ("wait", "/outputs/askId/on", json!([])),
        (
            "wait",
            "/outputs/approval",
            json!({"type":"boolean","basis":"confirmed"}),
        ),
    ] {
        let mut provider = descriptor(verb);
        let (base, key) = path.rsplit_once('/').unwrap();
        provider["operations"]["step"][0].pointer_mut(base).unwrap()[key] = value;
        assert!(!accepts(&provider), "{verb} {path}");
    }
}

#[test]
fn settlement_and_automatic_modes_do_not_export_ready_or_invent_approval() {
    for until in ["resolution", "settlement", "ask-or-resolution"] {
        for mode in ["manual", "automatic"] {
            let mut export = descriptor("wait");
            let op = &mut export["operations"]["step"][0];
            op["wait"]["until"] = json!(until);
            op["wait"]["applicationMode"] = json!(mode);
            if until != "ask-or-resolution" {
                op["outputs"].as_object_mut().unwrap().remove("askId");
            }
            op["outputs"]["status"]["codes"]
                .as_array_mut()
                .unwrap()
                .retain(|status| {
                    (status != "ask-open" || until == "ask-or-resolution")
                        && (status != "ready-to-apply" || until != "settlement" && mode == "manual")
                });
            assert!(accepts(&export), "{mode} {until}");
            export["operations"]["step"][0]["outputs"]["status"]["codes"]
                .as_array_mut()
                .unwrap()
                .push(json!("approved"));
            assert!(!accepts(&export));
        }
    }
}

#[cfg(feature = "schema")]
#[test]
fn both_provider_blocks_are_closed_with_bounded_waits() {
    use registry_flow_core::proposal::{Command, Wait};
    let wait = json!(schemars::schema_for!(Wait));
    assert_eq!(wait["additionalProperties"], false);
    assert_eq!(wait["required"].as_array().unwrap().len(), 4);
    assert_eq!(
        wait["properties"]["maximumProposalWaitSeconds"]["maximum"],
        31536000
    );
    let mut old = descriptor("wait");
    let wait = &mut old["operations"]["step"][0]["wait"];
    wait["maximumWaitSeconds"] = wait
        .as_object_mut()
        .unwrap()
        .remove("maximumProposalWaitSeconds")
        .unwrap();
    assert!(!accepts(&old));
    let command = json!(schemars::schema_for!(Command));
    assert_eq!(command["additionalProperties"], false);
    assert_eq!(command["required"], json!(["command"]));
}

#[test]
fn existing_current_read_can_supply_a_renamed_handle_only_as_one_group() {
    let mut p = descriptor("wait");
    for (name, field) in [
        ("proposalId", "proposal"),
        ("revision", "proposalRevision"),
        ("submissionVersion", "submissionVersion"),
    ] {
        let o = &mut p["operations"]["step"][0]["origins"][name];
        o["field"] = json!(field);
        o["settings"] = json!({"projection":"current"});
    }
    assert!(accepts(&p));
    p["operations"]["step"][0]["origins"]["revision"]["settings"] = json!({"projection":"other"});
    assert!(!accepts(&p));
}

/// The reviewer's public reason, as a wait may pass it on.
fn reason() -> Value {
    json!({"type":"string","maximumLength":2000,"maximumUtf8Bytes":2000,"optional":true,
        "on":["rejected","changes-requested"],"basis":"confirmed"})
}

#[test]
fn a_wait_can_pass_on_the_public_reason_that_the_register_may_leave_out() {
    let with = |verb, field: Value| {
        let mut provider = descriptor(verb);
        provider["operations"]["step"][0]["outputs"]["publicReason"] = field;
        accepts(&provider)
    };
    assert!(with("wait", reason()));
    for (member, value, valid) in [
        ("nonblankWithoutControls", json!(true), true),
        ("on", json!(["changes-requested", "rejected"]), true),
        ("publish", json!(true), true),
        ("optional", json!(false), false),
        ("basis", json!("proposed"), false),
        ("on", json!(["rejected"]), false),
        (
            "on",
            json!(["rejected", "changes-requested", "applied"]),
            false,
        ),
        ("maximumLength", json!(1999), false),
        ("maximumUtf8Bytes", json!(1999), false),
        ("minimumLength", json!(2), false),
    ] {
        let mut field = reason();
        field[member] = value.clone();
        assert_eq!(with("wait", field), valid, "{member} {value}");
    }
    // A command settles before anybody has reviewed the change.
    let mut committed = reason();
    committed["on"] = json!(["committed"]);
    assert!(!with("submit", reason()) && !with("submit", committed));
}

/// The end that a refused applicant reads gives the reason, if there is one.
#[test]
fn an_end_leaves_out_an_optional_reason_that_nobody_gave() {
    let files = |publish: bool| {
        let mut files = load("../registry-flowctl/tests/fixtures/proposal")
            .unwrap()
            .sources()
            .clone();
        let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
        let mut field = reason();
        field["publish"] = json!(publish);
        register["operations"]["eligible"][0]["outputs"]["publicReason"] = field;
        files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
        let bpmn = String::from_utf8(files[CHANGE].clone()).unwrap();
        let end = r#"<endEvent id="eligible_rejected" name="eligible_rejected">"#;
        assert!(bpmn.contains(end));
        let output = r#"<extensionElements><flow:output name="reason" from="eligible.publicReason"/></extensionElements>"#;
        files.insert(
            CHANGE.into(),
            bpmn.replace(end, &format!("{end}{output}")).into_bytes(),
        );
        files
    };
    assert!(load_sources(files(false)).is_err());
    let project = load_sources(files(true)).unwrap();
    let plan = &project.plan;
    for given in [Some("The house number is missing."), None] {
        let handle = json!({"proposalId":"change-7","revision":2,"submissionVersion":1});
        let start = plan
            .begin(
                "one",
                "address_change",
                &json!({"proposalId":"change-7","revision":2}),
                0,
            )
            .unwrap();
        let mut change = plan.decide(&start, 0, Stimulus::Wake).unwrap();
        let mut read = handle.clone();
        read["status"] = json!("loaded");
        read["state"] = json!("submitted");
        let mut refused = handle;
        refused["status"] = json!("rejected");
        if let Some(text) = given {
            refused["publicReason"] = json!(text);
        }
        for (now, output) in [(1, read), (2, refused)] {
            change = plan
                .decide(
                    &change.state,
                    now,
                    Stimulus::Verified {
                        key: change.intents[0].occurrence.key().unwrap(),
                        output,
                        receipt: format!("receipt-{now}"),
                    },
                )
                .unwrap();
        }
        assert_eq!(
            change.state.progress.end.as_deref(),
            Some("eligible_rejected")
        );
        let expected = given.map_or(json!({}), |text| json!({"reason":text}));
        assert_eq!(change.state.progress.output, expected);
    }
}

const REGISTER: &str = "contracts/providers/breg.registry.json";
const CHANGE: &str = "processes/change.bpmn";

/// The author limits the wait for a reviewed change and withdraws it afterwards.
fn waits_at_most(duration: &str, step: &str) -> Index<Vec<u8>> {
    let mut files = load("../registry-flowctl/tests/fixtures/proposal")
        .unwrap()
        .sources()
        .clone();
    let mut register: Value = serde_json::from_slice(&files[REGISTER]).unwrap();
    let mut cancel = register["operations"]["apply"][0].clone();
    cancel["proposal"] = json!({"command":"cancel"});
    cancel["origins"] = register["operations"]["eligible"][0]["origins"].clone();
    register["operations"]["cancel"] = json!([cancel]);
    files.insert(REGISTER.into(), serde_json::to_vec(&register).unwrap());
    let bpmn = String::from_utf8(files[CHANGE].clone()).unwrap().replace(
        "</process>",
        &format!(
            r#"<boundaryEvent id="late" attachedToRef="{step}" cancelActivity="true">
      <timerEventDefinition><timeDuration>{duration}</timeDuration></timerEventDefinition>
    </boundaryEvent>
    <serviceTask id="withdraw"><extensionElements><flow:call ref="register.cancel" action="change-address" version="R2">
      <flow:input name="proposalId" from="current.proposalId"/>
      <flow:input name="revision" from="current.revision"/>
      <flow:input name="submissionVersion" from="current.submissionVersion"/>
    </flow:call></extensionElements></serviceTask>
    <exclusiveGateway id="withdrawn"/>
    <endEvent id="no_answer"/>
    <endEvent id="still_open"/>
    <endEvent id="changed"/>
    <sequenceFlow id="t1" sourceRef="late" targetRef="withdraw"/>
    <sequenceFlow id="t2" sourceRef="withdraw" targetRef="withdrawn"/>
    <sequenceFlow id="t3" sourceRef="withdrawn" targetRef="no_answer"><conditionExpression xsi:type="bpmn:tFormalExpression">withdraw.status = "committed"</conditionExpression></sequenceFlow>
    <sequenceFlow id="t4" sourceRef="withdrawn" targetRef="still_open"><conditionExpression xsi:type="bpmn:tFormalExpression">withdraw.status = "refused"</conditionExpression></sequenceFlow>
    <sequenceFlow id="t5" sourceRef="withdrawn" targetRef="changed"><conditionExpression xsi:type="bpmn:tFormalExpression">withdraw.status = "conflict"</conditionExpression></sequenceFlow>
  </process>"#
        ),
    );
    files.insert(CHANGE.into(), bpmn.into_bytes());
    files
}

#[test]
fn an_author_can_draw_a_path_for_no_answer_in_time() {
    let project = load_sources(waits_at_most("PT12H", "eligible")).unwrap();
    let plan = &project.plan;
    let handle = json!({"proposalId":"change-7","revision":2,"submissionVersion":1});
    let start = plan
        .begin(
            "one",
            "address_change",
            &json!({"proposalId":"change-7","revision":2}),
            0,
        )
        .unwrap();
    let first = plan.decide(&start, 0, Stimulus::Wake).unwrap();
    let mut read = handle.clone();
    read["status"] = json!("loaded");
    read["state"] = json!("submitted");
    let answer = |change: &registry_flow_core::Change, now, output: Value| {
        plan.decide(
            &change.state,
            now,
            Stimulus::Verified {
                key: change.intents[0].occurrence.key().unwrap(),
                output,
                receipt: format!("receipt-{now}"),
            },
        )
        .unwrap()
    };
    let waiting = answer(&first, 1, read);
    assert_eq!(waiting.intents[0].call.step, "eligible");
    assert_eq!(waiting.intents[0].call.deadline_seconds, Some(43_200));
    let late = answer(&waiting, 2, json!({"status":"expired"}));
    assert_eq!(late.intents[0].call.step, "withdraw");
    assert_eq!(late.intents[0].call.values, handle);
    assert!(
        late.trace
            .iter()
            .any(|line| line.contains("The change was still open at the deadline")),
        "{:?}",
        late.trace
    );
    let text = proposal(&project, None).unwrap().text();
    assert!(
        text.contains("The change stays open in the register."),
        "{text}"
    );
}

#[test]
fn a_deadline_needs_a_step_that_can_keep_it() {
    let refused = |duration, step| {
        let errors = load_sources(waits_at_most(duration, step)).unwrap_err();
        assert_eq!(errors.len(), 1, "{errors:?}");
        errors[0].render_human()
    };
    let text = refused("P2D", "eligible");
    assert!(
        text.contains("Shorten the timer to at most 86400 seconds"),
        "{text}"
    );
    let text = refused("PT1H", "apply");
    assert!(
        text.contains(
            "Attach the timer to a step that asks an office or waits for a reviewed change."
        ),
        "{text}"
    );
}
