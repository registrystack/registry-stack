// SPDX-License-Identifier: Apache-2.0
//! Check original Evidence receipts at the point of use.
use super::*;

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use registry_flow_core::{load_sources, Plan, Stimulus};
    use uuid::Uuid;

    // Both the action and the verifier refer to the submitted record. Only
    // the answer goes into the action. Its signed proof remains protected.
    fn service(status: Option<&str>) -> Plan {
        let manifest = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: checking, version: "1"}
connections: {book: breg.source, verifier: evidence.authority}
processes:
  service:
    file: processes/service.bpmn
    callers: {machine: {roles: [clerk]}}
    asService: {role: worker, products: [book, verifier]}
"#;
        let mut model = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
          xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:guard"
          xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" expressionLanguage="urn:registry:flow:condition:1">
          <process id="service" isExecutable="true">
            <startEvent id="begin"><extensionElements><flow:request ref="book.apply"/></extensionElements></startEvent>
            <serviceTask id="load"><extensionElements><flow:call ref="book.read">
              <flow:input name="id" from="begin.id"/>
            </flow:call></extensionElements></serviceTask>
            <serviceTask id="check"><extensionElements><flow:call ref="verifier.verify" evidence="reviewed">
              <flow:source role="record" step="load"/>
            </flow:call></extensionElements></serviceTask>
            <exclusiveGateway id="choice" default="other"/>
            <intermediateCatchEvent id="wait"><timerEventDefinition><timeDuration>PT2S</timeDuration></timerEventDefinition></intermediateCatchEvent>
            <serviceTask id="use"><extensionElements><flow:call ref="book.act" action="record">
              <flow:input name="key" from="load.filing"/>
              <flow:input name="finding" from="check.answer"/>
              <flow:source role="verified" step="check"/>
            </flow:call></extensionElements></serviceTask>
            <endEvent id="done"/><endEvent id="absent"/>
            <sequenceFlow id="a" sourceRef="begin" targetRef="load"/>
            <sequenceFlow id="b" sourceRef="load" targetRef="check"/>
            <sequenceFlow id="c" sourceRef="check" targetRef="choice"/>
            <sequenceFlow id="yes" sourceRef="choice" targetRef="wait">
              <conditionExpression xsi:type="tFormalExpression">check.status = "verified"</conditionExpression>
            </sequenceFlow>
            <sequenceFlow id="other" sourceRef="choice" targetRef="absent"/>
            <sequenceFlow id="d" sourceRef="wait" targetRef="use"/>
            <sequenceFlow id="e" sourceRef="use" targetRef="done"/>
          </process></definitions>"#.to_string();
        let reference = json!({"type":"reference","basis":"confirmed"});
        let recovery = json!({"method":"read","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":600});
        let mut book = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
            "kind":"FlowProvider","provider":"breg.source","version":"1",
            "requests":{"apply":{"version":"1","fields":{"id":reference}}},
            "operations":{"read":[{"activity":"read-record","recipient":"source","purpose":"read",
                "inputs":{"id":reference},"origins":{"id":{"start":true,"group":"entry","field":"id"}},
                "outputs":{"status":{"type":"code","basis":"confirmed","codes":["found"]},
                    "applicant":reference,"filing":reference,"asset":reference},"recovery":recovery}],
            "act":[{"activity":"run-registry-action","recipient":"source","purpose":"record",
                "settings":{"action":"record"},"exclusiveKey":"key",
                "inputs":{"key":reference,"finding":{"type":"boolean","basis":"confirmed"}},
                "origins":{"key":{"group":"record","provider":"breg.source","operation":"read","field":"filing"},
                    "finding":{"group":"verified","provider":"evidence.authority","operation":"verify",
                        "settings":{"evidence":"reviewed"},"field":"answer"}},
                "requires":[{"group":"verified","provider":"evidence.authority","operation":"verify",
                    "settings":{"evidence":"reviewed"},"field":"status","code":"verified"}],
                "outputs":{"status":{"type":"code","codes":["committed"],"basis":"confirmed"}},
                "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
                    "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":600}}]}});
        let mut verifier = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
            "kind":"FlowProvider","provider":"evidence.authority","version":"1",
            "operations":{"verify":[{"activity":"check-evidence","purpose":"eligibility","recipient":"authority",
                "settings":{"evidence":"reviewed"},"inputs":{},"origins":{},"recovery":recovery,
                "requires":[{"group":"record","provider":"breg.source","operation":"read","field":"filing"},
                    {"group":"record","provider":"breg.source","operation":"read","field":"applicant"}],
                "evidence":{"profile":"reviewed","audience":"urn:example:recipient","issuer":"urn:example:issuer",
                    "purpose":"eligibility","maximumAgeSeconds":120,"statusPolicy":"not-checked","source":"record",
                    "applicant":"applicant","filing":"filing","answerType":"boolean","verifier":"approved"},
                "outputs":{"status":{"type":"code","basis":"confirmed","codes":["verified","not-established"]},
                    "answer":{"type":"boolean","basis":"confirmed","on":["verified"]},
                    "verifiedAt":{"type":"instant","basis":"confirmed","on":["verified"]},
                    "usableUntil":{"type":"instant","basis":"confirmed","on":["verified"]}}}]}});
        if let Some(code) = status {
            let check = &mut verifier["operations"]["verify"][0];
            check["activity"] = json!("check-credential-status");
            check["evidence"]["credential"] = json!("record");
            check["evidence"]["statusPolicy"] = json!("required");
            check["requires"].as_array_mut().unwrap().push(json!({
                "group":"record","provider":"breg.source","operation":"read","field":"asset"}));
            check["outputs"] = json!({"status":{"type":"code","basis":"confirmed",
                "codes":["current","revoked","suspended"]}});
            let action = &mut book["operations"]["act"][0];
            for name in ["inputs", "origins"] {
                action[name].as_object_mut().unwrap().remove("finding");
            }
            action["requires"][0]["code"] = json!(code);
            model = model
                .replace(r#"<flow:input name="finding" from="check.answer"/>"#, "")
                .replace(
                    "check.status = \"verified\"",
                    &format!("check.status = \"{code}\""),
                );
        }
        load_sources(BTreeMap::from([
            ("flow.yaml".into(), manifest.as_bytes().to_vec()),
            ("processes/service.bpmn".into(), model.into_bytes()),
            (
                "contracts/providers/breg.source.json".into(),
                serde_json::to_vec(&book).unwrap(),
            ),
            (
                "contracts/providers/evidence.authority.json".into(),
                serde_json::to_vec(&verifier).unwrap(),
            ),
        ]))
        .unwrap()
        .plan
    }

    fn after_wait(status: Option<&str>) -> (Plan, Invocation, DateTime<Utc>) {
        let plan = service(status);
        let run = Uuid::new_v4();
        let revision = digest(&"approved").unwrap();
        let now = DateTime::from_timestamp(1_750_000_000, 0).unwrap();
        let until = now + TimeDelta::seconds(3);
        let submitted = json!({"initiator":{"subject":"invented"},"subject":{"version":"1"}});
        let filing = digest(&submitted).unwrap();
        let mut history = json!({});
        let mut read_key = String::new();
        let start = plan
            .begin(
                &run.to_string(),
                "service",
                &json!({"id":"fixture:case"}),
                0,
            )
            .unwrap();
        let mut change = plan.decide(&start, 0, Stimulus::Wake).unwrap();
        for (name, destination) in [("load", "breg.source"), ("check", "evidence.authority")] {
            let [intent] = change.intents.as_slice() else {
                panic!("missing {name}")
            };
            let occ = &intent.occurrence;
            let key = occ.key().unwrap();
            let operation = &intent.call.operation;
            let effect = occ
                .effect("site", "checking", operation, destination, "business")
                .unwrap();
            let (output, proof) = if name == "load" {
                read_key = effect.clone();
                (
                    json!({"status":"found","filing":filing,"applicant":digest(&submitted["initiator"]).unwrap(),
                    "asset":"fixture:asset"}),
                    json!({"submission":submitted,"historical":false}),
                )
            } else {
                let profile = digest(&"profile").unwrap();
                let call = plan.invocation("service", &intent.call).unwrap();
                let mut proof = json!({"key":effect,"filingDigest":filing,"profileDigest":profile,
                    "requestDigest":digest(&json!(["evidence/1",profile,revision,effect,occ,call,read_key,filing])).unwrap(),
                    "questionDigest":digest(&"question").unwrap(),"assertionDigest":digest(&"receipt").unwrap()});
                let out = if let Some(code) = status {
                    proof["verifiedAt"] = json!(now);
                    proof["usableUntil"] = json!(until);
                    json!({"status":code})
                } else {
                    json!({"status":"verified","answer":false,"verifiedAt":now,"usableUntil":until})
                };
                proof["resultDigest"] = json!(result_digest(&out, &proof).unwrap());
                (out, proof)
            };
            history[&key] = json!({"occurrence":occ,"procedure":"service","operation":operation,
                "operationKey":effect,"bindingRevision":revision,"output":output,"evidence":proof});
            change = plan
                .decide(
                    &change.state,
                    0,
                    Stimulus::Verified {
                        key,
                        output,
                        receipt: digest(&proof).unwrap(),
                    },
                )
                .unwrap();
        }
        assert_eq!(change.due, Some(2_000));
        assert!(change.intents.is_empty());
        let wake = plan.decide(&change.state, 2_000, Stimulus::Wake).unwrap();
        let [intent] = wake.intents.as_slice() else {
            panic!("missing action")
        };
        assert!(history
            .as_object()
            .unwrap()
            .keys()
            .all(|k| intent.producers.contains(k)));
        let raw = Invocation {
            run,
            step: intent.occurrence.key().unwrap(),
            operation: intent.call.operation.clone(),
            operation_key: intent
                .occurrence
                .effect("site", "checking", "book.act", "breg.source", "business")
                .unwrap(),
            destination: "breg.source".into(),
            audience: "urn:example:recipient".into(),
            service_role: "worker".into(),
            binding_revision: revision,
            deadline_seconds: None,
            call: plan.invocation("service", &intent.call).unwrap(),
            protected: json!({"process":"service","procedure":"service","step":"use",
                "occurrence":intent.occurrence,"roles":intent.roles,"steps":history}),
        };
        let selected = crate::selection::select(&plan, &raw).unwrap();
        (plan, selected, now + TimeDelta::seconds(2))
    }

    #[test]
    fn checked_answer_is_bound_to_the_exact_role_and_submitted_filing_after_a_wait() {
        let (plan, selected, now) = after_wait(None);
        assert!(require_dependencies(&plan, &selected, now).is_ok());
        assert!(require_dependencies(&plan, &selected, now + TimeDelta::seconds(1)).is_err());
        for (path, value) in [
            (
                "/steps/load/evidence/submission/subject/version",
                json!("2"),
            ),
            (
                "/steps/load/output/filing",
                json!(digest(&"other").unwrap()),
            ),
            (
                "/steps/load/operationKey",
                json!(digest(&"another-read").unwrap()),
            ),
            (
                "/steps/check/bindingRevision",
                json!(digest(&"new").unwrap()),
            ),
            ("/steps/check/output/answer", json!(true)),
            ("/steps/check/evidence", Value::Null),
            (
                "/occurrenceRoles/verified/0",
                json!(digest(&"another-role").unwrap()),
            ),
            ("/roles/verified", json!("another.status")),
        ] {
            let mut changed = selected.clone();
            *changed.protected.pointer_mut(path).unwrap() = value;
            assert!(
                require_dependencies(&plan, &changed, now).is_err(),
                "{path}"
            );
        }
        let mut swapped = selected.clone();
        swapped.call["values"]["finding"] = json!(true);
        assert!(require_dependencies(&plan, &swapped, now).is_err());
    }

    #[test]
    fn only_a_current_requirement_demands_the_current_receipts_unexpired_status() {
        let (plan, selected, now) = after_wait(Some("current"));
        assert!(require_dependencies(&plan, &selected, now).is_ok());
        assert!(require_dependencies(&plan, &selected, now + TimeDelta::seconds(1)).is_err());
        let mut swapped = selected.clone();
        swapped.protected["steps"]["check"]["output"]["status"] = json!("revoked");
        assert!(require_dependencies(&plan, &swapped, now).is_err());
        let (plan, revoked, now) = after_wait(Some("revoked"));
        assert!(require_dependencies(&plan, &revoked, now + TimeDelta::seconds(1)).is_ok());
    }
}
