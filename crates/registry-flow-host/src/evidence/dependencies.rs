// SPDX-License-Identifier: Apache-2.0
//! Check original Evidence receipts at the point of use.
use super::*;
use registry_flow_core::{Mapping, Occurrence, Plan, Process, Step};

pub(super) fn request_digest(
    pin: &str,
    revision: &str,
    key: &str,
    occurrence: &Value,
    call: &Value,
    origin_key: &str,
    filing: &str,
) -> Result<String> {
    digest(&json!([
        "evidence/1",
        pin,
        revision,
        key,
        occurrence,
        call,
        origin_key,
        filing
    ]))
}

/// Called on selection::select's projection immediately before dispatch.
/// Never gate a lookup or closure on the continued validity of a finding.
/// Returns what to record when the request may not be sent now.
pub(crate) fn unsent(
    plan: &Plan,
    selected: &Invocation,
    now: DateTime<Utc>,
) -> Option<Observation> {
    match require_dependencies(plan, selected, now) {
        Ok(()) => None,
        // The clock of this host is behind the finding. Nothing was sent, so
        // the next try may follow.
        Err(Error::Unavailable) => Some(Observation::NotDispatched),
        Err(_unusable_finding) => Some(Observation::Invalid),
    }
}

fn require_dependencies(plan: &Plan, selected: &Invocation, now: DateTime<Utc>) -> Result<()> {
    if plan.composition.is_none()
        || !plan.contracts.values().any(|p| {
            p.operations
                .values()
                .flatten()
                .any(|op| op.evidence.is_some())
        })
    {
        return Ok(());
    }
    let protected = &selected.protected;
    let process = protected["procedure"]
        .as_str()
        .and_then(|id| plan.processes.get(id))
        .ok_or(Error::Invalid)?;
    let consumer = process.steps.get(&selected.step).ok_or(Error::Invalid)?;
    let op = plan.operation(consumer).ok_or(Error::Invalid)?;
    let mut verified = BTreeSet::new();
    for (role, address) in &consumer.roles {
        let (id, _) = address.split_once('.').ok_or(Error::Invalid)?;
        if id == "start" && plan.callable(&process.id).is_some() {
            // The ancestor projection carries a single proof, without
            // the original register read needed to establish its filing.
            let ancestor = &protected["ancestorProofs"][role];
            if ancestor["procedure"]
                .as_str()
                .and_then(|p| plan.processes.get(p))
                .and_then(|p| p.steps.get(ancestor["occurrence"]["step"].as_str()?))
                .and_then(|s| plan.operation(s))
                .is_some_and(|o| o.evidence.is_some())
            {
                return Err(Error::Invalid);
            }
            continue;
        }
        let Some(producer) = process.steps.get(id) else {
            continue;
        };
        let Some(source) = plan.operation(producer) else {
            continue;
        };
        let Some(profile) = &source.evidence else {
            continue;
        };
        let prior = &protected["steps"][id];
        let depends = op.requires.iter().chain(op.origins.values()).any(|origin| {
            if origin.group.as_str() != role {
                return false;
            }
            let code = origin.code.as_ref().map(LocalId::as_str);
            match source.activity {
                Activity::CheckCredentialStatus => code == Some("current"),
                Activity::CheckEvidence | Activity::RequestPresentation => {
                    origin.field != "status"
                        || code == Some("verified")
                        || code.is_none() && prior["output"]["status"] == "verified"
                }
                _ => false,
            }
        });
        if !depends {
            continue;
        }
        let occurrence = crate::selection::role_occurrence(selected, role, &producer.id)?;
        if protected["roles"][role] != *address
            || prior["procedure"] != process.id
            || prior["operation"] != producer.reference
            || prior["bindingRevision"] != selected.binding_revision
        {
            return Err(Error::Invalid);
        }
        let filing = original_filing(process, producer, profile, selected, prior, &occurrence)?;
        if source.activity == Activity::CheckCredentialStatus {
            require_current(prior, &filing, now)?;
        } else {
            require_fresh(prior, &filing, now)?;
        }
        verified.extend(source.outputs.keys().map(|name| format!("{id}.{name}")));
        verified.extend(producer.evidence_sources().iter().take(2).cloned());
    }

    // A one-to-one projection cannot substitute an equally typed value, or
    // establish a new Evidence role just by mapping a verified answer.
    for (input, mapping) in &consumer.inputs {
        let Mapping::From(path) = mapping else {
            continue;
        };
        let Some(address) = process.direct_source(path) else {
            continue;
        };
        let Some((site, field)) = address.split_once('.') else {
            continue;
        };
        if verified.contains(address) {
            if selected.call["values"].get(input) != protected["steps"][site]["output"].get(field) {
                return Err(Error::Invalid);
            }
        } else if field != "status"
            && process
                .steps
                .get(site)
                .and_then(|s| plan.operation(s))
                .is_some_and(|o| {
                    matches!(
                        o.activity,
                        Activity::CheckEvidence | Activity::RequestPresentation
                    )
                })
        {
            return Err(Error::Invalid);
        }
    }
    Ok(())
}

fn original_filing(
    process: &Process,
    producer: &Step,
    profile: &Evidence,
    selected: &Invocation,
    prior: &Value,
    occurrence: &Occurrence,
) -> Result<String> {
    let [filing, applicant, ..] = producer.evidence_sources() else {
        return Err(Error::Invalid);
    };
    let (site, field) = filing.split_once('.').ok_or(Error::Invalid)?;
    let read = process.steps.get(site).ok_or(Error::Invalid)?;
    let source = &selected.protected["steps"][site];
    crate::selection::check_dependency(process, read, occurrence, selected)?;
    let read_key = source["operationKey"].as_str().ok_or(Error::Invalid)?;
    // The register's filingDigest pins its descriptor. The identity of this
    // filing is the digest of its actual authenticated submission instead.
    let submitted = &source["evidence"]["submission"];
    let original = digest(submitted)?;
    if producer.roles.get(profile.source.as_str()) != Some(filing)
        || field != profile.filing.as_str()
        || applicant != &format!("{site}.{}", profile.applicant)
        || source["operation"] != read.reference
        || source["bindingRevision"] != selected.binding_revision
        || source["procedure"] != process.id
        || Digest::new(read_key).is_err()
        || source["evidence"]["historical"] != false
        || !submitted["initiator"].is_object()
        || !submitted["subject"].is_object()
        || source["output"][field] != original
        || source["output"][profile.applicant.as_str()] != digest(&submitted["initiator"])?
    {
        return Err(Error::Invalid);
    }
    let proof = &prior["evidence"];
    let request = request_digest(
        proof["profileDigest"].as_str().ok_or(Error::Invalid)?,
        &selected.binding_revision,
        prior["operationKey"].as_str().ok_or(Error::Invalid)?,
        &prior["occurrence"],
        &json!({"step":producer.id,"operation":producer.reference,"evidence":profile.profile,"values":{}}),
        read_key,
        &original,
    )?;
    if proof["requestDigest"] != request {
        return Err(Error::Invalid);
    }
    Ok(original)
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeDelta;
    use registry_flow_core::{load_sources, Stimulus};
    use uuid::Uuid;

    // Both the action and the verifier refer to the submitted record. Only
    // the answer goes into the action. Its signed proof remains protected.
    fn service(status: Option<&str>, checked_role: bool, return_from: Option<&str>) -> Plan {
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
            "act":[{"activity":"run-registry-action","decision":"none","recipient":"source","purpose":"record",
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
        if !checked_role {
            let action = &mut book["operations"]["act"][0];
            action.as_object_mut().unwrap().remove("requires");
            action["origins"].as_object_mut().unwrap().remove("finding");
            model = model.replace(r#"<flow:source role="verified" step="check"/>"#, "");
        }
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
        if return_from == Some("load") {
            book["operations"]["read"][0]["outputs"]["status"]["codes"] =
                json!(["found", "missing"]);
            model = model
                .replace(
                    r#"sourceRef="begin" targetRef="load"/>"#,
                    r#"sourceRef="begin" targetRef="again"/>
                    <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
                    <sequenceFlow id="last" sourceRef="again" targetRef="exhausted"/>
                    <endEvent id="exhausted"/>
                    <sequenceFlow id="body" sourceRef="again" targetRef="load"/>"#,
                )
                .replace(
                    r#"sourceRef="load" targetRef="check"/>"#,
                    r#"sourceRef="load" targetRef="found"/>
                    <exclusiveGateway id="found" default="back"/>
                    <sequenceFlow id="back" sourceRef="found" targetRef="again"/>
                    <sequenceFlow id="yes_read" sourceRef="found" targetRef="check">
                      <conditionExpression xsi:type="tFormalExpression">load.status = "found"</conditionExpression>
                    </sequenceFlow>"#,
                );
        } else if let Some(from) = return_from {
            model = model.replace(
                r#"sourceRef="load" targetRef="check"/>"#,
                r#"sourceRef="load" targetRef="again"/>
                <exclusiveGateway id="again" flow:maximumRounds="2" flow:exhausted="last"/>
                <sequenceFlow id="last" sourceRef="again" targetRef="absent"/>
                <sequenceFlow id="body" sourceRef="again" targetRef="check"/>"#,
            );
            if from == "choice" {
                model = model.replace(
                    r#"sourceRef="choice" targetRef="absent""#,
                    r#"sourceRef="choice" targetRef="again""#,
                );
            } else {
                book["operations"]["act"][0]["outputs"]["status"]["codes"] =
                    json!(["committed", "refused"]);
                model = model.replace(
                    r#"sourceRef="again" targetRef="absent"/>"#,
                    r#"sourceRef="again" targetRef="exhausted"/>
                    <endEvent id="exhausted"/>"#,
                );
                model = model.replace(
                    r#"sourceRef="use" targetRef="done"/>"#,
                    r#"sourceRef="use" targetRef="saved"/>
                    <exclusiveGateway id="saved" default="back"/>
                    <sequenceFlow id="back" sourceRef="saved" targetRef="again"/>
                    <sequenceFlow id="ok" sourceRef="saved" targetRef="done">
                      <conditionExpression xsi:type="tFormalExpression">use.status = "committed"</conditionExpression>
                    </sequenceFlow>"#,
                );
            }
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

    fn after_wait(status: Option<&str>, checked_role: bool) -> (Plan, Invocation, DateTime<Utc>) {
        after_check(service(status, checked_role, None), status)
    }

    fn after_check(plan: Plan, status: Option<&str>) -> (Plan, Invocation, DateTime<Utc>) {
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
    fn round_source_checks_the_original_filing_when_using_the_answer() {
        use registry_flow_core::Frame;
        let (plan, selected, now) = after_check(service(None, true, Some("use")), None);
        assert_eq!(require_dependencies(&plan, &selected, now), Ok(()));
        for wrong in [
            Frame::Pass {
                site: "again".into(),
                pass: 2,
            },
            Frame::Branch {
                site: "fork".into(),
                edge: "other".into(),
            },
        ] {
            let mut swapped = selected.clone();
            swapped.protected["steps"]["load"]["occurrence"]["scope"] = json!([wrong]);
            assert_eq!(
                require_dependencies(&plan, &swapped, now),
                Err(Error::Invalid)
            );
        }
    }

    #[test]
    fn round_source_selects_the_read_on_ordinary_exit() {
        let (plan, mut selected, now) = after_check(service(None, true, Some("load")), None);
        assert_eq!(
            selected.protected["steps"]["check"]["occurrence"]["scope"],
            json!([])
        );
        assert_eq!(require_dependencies(&plan, &selected, now), Ok(()));
        selected.protected["steps"]["load"]["occurrence"]["scope"][0]["pass"] = json!(2);
        assert_eq!(
            require_dependencies(&plan, &selected, now),
            Err(Error::Invalid)
        );
    }

    #[test]
    fn round_source_selects_the_answer_on_ordinary_exit() {
        let (plan, selected, now) = after_check(service(None, true, Some("choice")), None);
        assert_eq!(selected.protected["occurrence"]["scope"], json!([]));
        assert_eq!(
            selected.protected["steps"]["check"]["occurrence"]["scope"],
            json!([registry_flow_core::Frame::Pass {
                site: "again".into(),
                pass: 1
            }])
        );
        assert_eq!(require_dependencies(&plan, &selected, now), Ok(()));
    }

    #[test]
    fn checked_answer_is_bound_to_the_exact_role_and_submitted_filing_after_a_wait() {
        let (plan, selected, now) = after_wait(None, true);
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
        let mut other = selected.clone();
        other.call["values"]["key"] = json!(digest(&"other-filing").unwrap());
        assert!(require_dependencies(&plan, &other, now).is_err());
    }

    /// A second worker or a corrected clock may read a finding slightly before
    /// the recorded moment. The end of the finding does not move.
    #[test]
    fn a_finding_recorded_slightly_ahead_keeps_its_exact_end() {
        let (plan, selected, now) = after_wait(None, true);
        for seconds in [2, 3, 60] {
            let earlier = now - TimeDelta::seconds(seconds);
            assert_eq!(require_dependencies(&plan, &selected, earlier), Ok(()));
        }
        let ((), log) = crate::clock::tests::logged(|| {
            let earlier = now - TimeDelta::seconds(90);
            let refused = require_dependencies(&plan, &selected, earlier);
            assert_eq!(refused, Err(Error::Unavailable));
        });
        assert!(
            log.contains(crate::clock::tests::NAMES_THE_CLOCK) && log.contains("verifier.verify"),
            "{log}"
        );
        assert_eq!(
            require_dependencies(&plan, &selected, now + TimeDelta::seconds(1)),
            Err(Error::Invalid)
        );
    }

    /// Only a clock can put this right, so the attempt must not count.
    #[test]
    fn a_request_whose_finding_is_dated_too_far_ahead_was_not_sent() {
        let (plan, selected, now) = after_wait(None, true);
        let at = |seconds| unsent(&plan, &selected, now + TimeDelta::seconds(seconds));
        assert!(matches!(at(-90), Some(Observation::NotDispatched)));
        assert!(at(0).is_none());
        assert!(matches!(at(1), Some(Observation::Invalid)));
    }

    #[test]
    fn a_mapped_answer_alone_cannot_replace_the_checked_role() {
        let (plan, selected, now) = after_wait(None, false);
        assert_eq!(selected.call["values"]["finding"], false);
        assert!(require_dependencies(&plan, &selected, now).is_err());
    }

    #[test]
    fn only_a_current_requirement_demands_the_current_receipts_unexpired_status() {
        let (plan, selected, now) = after_wait(Some("current"), true);
        assert!(require_dependencies(&plan, &selected, now).is_ok());
        assert!(require_dependencies(&plan, &selected, now + TimeDelta::seconds(1)).is_err());
        let mut swapped = selected.clone();
        swapped.protected["steps"]["check"]["output"]["status"] = json!("revoked");
        assert!(require_dependencies(&plan, &swapped, now).is_err());
        let (plan, revoked, now) = after_wait(Some("revoked"), true);
        assert!(require_dependencies(&plan, &revoked, now + TimeDelta::seconds(1)).is_ok());
    }
}
