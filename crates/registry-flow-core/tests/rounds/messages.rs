// SPDX-License-Identifier: Apache-2.0
use super::{
    drawing, load_sources,
    replay::{reply, resume},
};
use registry_flow_core::{Plan, Stimulus};
use serde_json::json;
use std::collections::BTreeSet;

fn source() -> super::Index<Vec<u8>> {
    let mut files = drawing(
        r#"
        <startEvent id="start"><extensionElements><flow:request ref="register.submit"/></extensionElements></startEvent>
        <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
        <serviceTask id="notice"><extensionElements>
          <flow:call ref="mail.send" sender="registry" template="progress" version="1" locale="en">
            <flow:input name="to" value="desk"/>
            <flow:input name="reason" from="again.previousReason"/>
          </flow:call>
        </extensionElements></serviceTask>
        <serviceTask id="save"><extensionElements>
          <flow:call ref="register.save" action="record">
            <flow:input name="item" from="start.item"/>
          </flow:call>
        </extensionElements></serviceTask>
        <exclusiveGateway id="result" default="back"/>
        <serviceTask id="escalate"><extensionElements>
          <flow:call ref="mail.send" sender="registry" template="progress" version="1" locale="en">
            <flow:input name="to" value="supervisor"/>
            <flow:input name="reason" from="again.previousReason"/>
          </flow:call>
        </extensionElements></serviceTask>
        <endEvent id="done"/><endEvent id="referred"/>
        <sequenceFlow id="entry" sourceRef="start" targetRef="again"/>
        <sequenceFlow id="enter" sourceRef="again" targetRef="notice"/>
        <exclusiveGateway id="receipt" default="unsent"/>
        <sequenceFlow id="sent" sourceRef="notice" targetRef="receipt"/>
        <sequenceFlow id="write" sourceRef="receipt" targetRef="save">
          <conditionExpression xsi:type="tFormalExpression">notice.status = "accepted"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="unsent" sourceRef="receipt" targetRef="desk_missing"/>
        <endEvent id="desk_missing"/>
        <sequenceFlow id="check" sourceRef="save" targetRef="result"/>
        <sequenceFlow id="ok" sourceRef="result" targetRef="done">
          <conditionExpression xsi:type="tFormalExpression">save.status = "committed"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="back" sourceRef="result" targetRef="again"/>
        <sequenceFlow id="last" sourceRef="again" targetRef="escalate"/>
        <exclusiveGateway id="report" default="unreached"/>
        <sequenceFlow id="reported" sourceRef="escalate" targetRef="report"/>
        <sequenceFlow id="finish" sourceRef="report" targetRef="referred">
          <conditionExpression xsi:type="tFormalExpression">escalate.status = "accepted"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="unreached" sourceRef="report" targetRef="supervisor_missing"/>
        <endEvent id="supervisor_missing"/>"#,
    );
    let project = json!({
        "apiVersion":"id.registrystack.org/formats/flow/project/v1alpha2",
        "kind":"FlowProject","project":{"id":"notices","version":"1"},
        "connections":{"register":"breg.stock","mail":"notifications.offices"},
        "processes":{"desk":{"file":"processes/desk.bpmn","callers":{"machine":{"roles":["clerk"]}},
            "asService":{"role":"worker","products":["register","mail"]}}}
    });
    files.insert("flow.yaml".into(), serde_json::to_vec(&project).unwrap());
    let item = json!({"type":"reference","basis":"confirmed"});
    let register = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"breg.stock","version":"1","requests":{"submit":{"version":"1","fields":{"item":item}}},
        "operations":{"save":[{
            "activity":"run-registry-action","recipient":"stock","purpose":"record","decision":"none",
            "settings":{"action":"record"},"exclusiveKey":"item","inputs":{"item":item},
            "origins":{"item":{"start":true,"group":"request","field":"item"}},
            "outputs":{"status":{"type":"code","codes":["committed","refused"],"basis":"confirmed"}},
            "native":{"project":"stock","revision":format!("sha256:{}","a".repeat(64)),
                "actionRevision":format!("sha256:{}","b".repeat(64)),
                "inputs":{"item":"item"},"outputs":{},"effects":["item"]}
        }]}
    });
    let mail = json!({
        "apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2","kind":"FlowProvider",
        "provider":"notifications.offices","version":"1","operations":{"send":[{
            "activity":"send-message","recipient":"mail-service","purpose":"inform-office","decision":"none",
            "settings":{"sender":"registry","template":"progress","version":"1","locale":"en"},
            "inputs":{"to":{"type":"string","maximumLength":254,"constant":true},
                "reason":{"type":"string","basis":"derived","optional":true,"maximumLength":8}},
            "origins":{}
        }]}
    });
    for contract in [register, mail] {
        let provider = contract["provider"].as_str().unwrap();
        files.insert(
            format!("contracts/providers/{provider}.json"),
            serde_json::to_vec(&contract).unwrap(),
        );
    }
    files
}

pub(super) fn notices() -> Plan {
    load_sources(source()).unwrap().plan
}

#[test]
fn each_round_notifies_the_desk_and_only_exhaustion_notifies_the_supervisor() {
    let plan = notices();
    for exhausted in [true, false] {
        let mut state = plan
            .begin("run", "desk", &json!({"item":"box"}), 0)
            .unwrap();
        let mut keys = BTreeSet::new();
        let mut event = Stimulus::Wake;
        for at in 1..=if exhausted { 5 } else { 4 } {
            let turn = resume(&plan, &state, at, event.clone());
            assert_eq!(turn.intents.len(), 1);
            let intent = &turn.intents[0];
            let key = intent.occurrence.key().unwrap();
            assert!(keys.insert(key.clone()));
            let replayed = resume(&plan, &state, at, event);
            assert_eq!(replayed.intents[0].occurrence.key().unwrap(), key);
            let path = intent.occurrence.example_path();
            let output = match at {
                1 | 3 | 5 => {
                    assert_eq!(intent.call.operation, "mail.send");
                    let (step, values) = match at {
                        1 => ("again[1]/notice", json!({"to":"desk"})),
                        3 => ("again[2]/notice", json!({"to":"desk","reason":"refused"})),
                        _ => ("escalate", json!({"to":"supervisor","reason":"refused"})),
                    };
                    assert_eq!(path, step);
                    assert_eq!(intent.call.values, values);
                    json!({"status":"accepted","message":format!("notice-{at}")})
                }
                _ => {
                    assert_eq!(path, format!("again[{}]/save", at / 2));
                    json!({"status":if at == 4 && !exhausted {"committed"} else {"refused"}})
                }
            };
            event = reply(&key, output);
            state = turn.state;
        }
        let end = resume(&plan, &state, 6, event);
        assert!(end.intents.is_empty() && end.state.pending.is_empty());
        assert_eq!(
            end.state.progress.end.as_deref(),
            Some(if exhausted { "referred" } else { "done" })
        );
    }
}

#[test]
fn a_refusal_in_a_finished_branch_is_available_to_the_next_round() {
    let mut files = source();
    let xml = files.get_mut("processes/desk.bpmn").unwrap();
    *xml = std::str::from_utf8(xml).unwrap()
        .replace(r#"sourceRef="receipt" targetRef="save""#,r#"sourceRef="receipt" targetRef="fork""#)
        .replace(r#"<sequenceFlow id="check" sourceRef="save" targetRef="result"/>"#, r#"
          <parallelGateway id="fork"/><parallelGateway id="join"/>
          <intermediateCatchEvent id="delay"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
          <sequenceFlow id="clock" sourceRef="fork" targetRef="delay"/>
          <sequenceFlow id="elapsed" sourceRef="delay" targetRef="join"/>
          <sequenceFlow id="record" sourceRef="fork" targetRef="save"/>
          <exclusiveGateway id="written" default="no"/>
          <sequenceFlow id="check" sourceRef="save" targetRef="written"/>
          <sequenceFlow id="yes" sourceRef="written" targetRef="settled">
          <conditionExpression xsi:type="tFormalExpression">save.status = "committed"</conditionExpression>
          </sequenceFlow>
          <sequenceFlow id="no" sourceRef="written" targetRef="settled"/>
          <exclusiveGateway id="settled"/>
          <sequenceFlow id="closed" sourceRef="settled" targetRef="join"/>
          <sequenceFlow id="both" sourceRef="join" targetRef="result"/>"#)
        .into_bytes();
    let plan = load_sources(files).unwrap().plan;
    let start = plan
        .begin("run", "desk", &json!({"item":"box"}), 0)
        .unwrap();
    let first = resume(&plan, &start, 1, Stimulus::Wake);
    let send = resume(
        &plan,
        &first.state,
        2,
        reply(
            &first.intents[0].occurrence.key().unwrap(),
            json!({"status":"accepted","message":"sent"}),
        ),
    );
    let next = resume(
        &plan,
        &send.state,
        1002,
        reply(
            &send.intents[0].occurrence.key().unwrap(),
            json!({"status":"refused"}),
        ),
    );
    assert_eq!(next.intents[0].occurrence.example_path(), "again[2]/notice");
    assert_eq!(next.intents[0].call.values["reason"], "refused");
}
