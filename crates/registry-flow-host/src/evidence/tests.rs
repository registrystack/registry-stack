// SPDX-License-Identifier: Apache-2.0
use super::assertion::{failure, usable_until};
use super::*;
use chrono::TimeDelta;
use registry_evidence_client::{EvidenceClientError, TransportKind};

#[test]
fn no_auth_or_transport_failure_can_become_a_finding() {
    for error in [
        EvidenceClientError::Transport {
            kind: TransportKind::Connect,
        },
        EvidenceClientError::Unavailable {
            status: 503,
            code: "private-marker".into(),
            trace_id: None,
        },
        EvidenceClientError::Denied {
            status: 403,
            code: "private-marker".into(),
            trace_id: None,
            retry_after_seconds: None,
        },
        EvidenceClientError::NotAvailableStatus {
            code: "private-marker".into(),
            trace_id: None,
        },
        EvidenceClientError::Protocol {
            status: 422,
            code: None,
            trace_id: None,
            retry_after_seconds: None,
        },
    ] {
        let result = failure(error);
        assert!(matches!(
            result,
            Error::Denied | Error::Invalid | Error::Unavailable
        ));
        assert!(!format!("{result:?}").contains("private-marker"));
    }
}

#[test]
fn freshness_uses_observation_and_validity_not_the_time_of_receipt() {
    let now = Utc::now();
    let seconds = TimeDelta::seconds;
    let observed = now - seconds(59);
    let valid = now + seconds(100);
    assert_eq!(
        usable_until("verifier.check", now, observed, valid, 60, 90).unwrap(),
        now + seconds(1)
    );
    assert_eq!(
        usable_until("verifier.check", now, observed, valid, 90, 60).unwrap(),
        now + seconds(1)
    );
    assert_eq!(
        usable_until("verifier.check", now, now, valid, 120, 180).unwrap(),
        valid
    );
    for (from, until) in [
        (now - seconds(60), valid),
        (now + seconds(61), valid),
        (now, now),
    ] {
        assert!(usable_until("verifier.check", now, from, until, 60, 60).is_err());
    }
}

#[test]
fn authorization_to_act_or_continue_a_wait_ends_at_the_exclusive_bound() {
    let now = Utc::now();
    let receipt = json!({"status":"verified","answer":false,"verifiedAt":now,
        "usableUntil":now+TimeDelta::seconds(1)});
    let key = digest(&json!("operation")).unwrap();
    let proof = json!({"operationKey": key, "output":receipt, "evidence":{
        "key":key, "requestDigest":digest(&json!("request")).unwrap(),
        "resultDigest":digest(&receipt).unwrap(), "assertionDigest":digest(&json!("verified")).unwrap(),
        "profileDigest":digest(&json!("profile")).unwrap(), "questionDigest":digest(&json!("question")).unwrap(),
        "filingDigest":digest(&json!("filing")).unwrap()}});
    let filing = proof["evidence"]["filingDigest"].as_str().unwrap();
    assert!(require_fresh(&proof, filing, now).is_ok());
    assert!(require_fresh(&proof, filing, now + TimeDelta::seconds(1)).is_err());
    assert!(require_fresh(&proof, "another", now).is_err());
    for path in [
        "/operationKey",
        "/evidence/assertionDigest",
        "/evidence/requestDigest",
        "/evidence/questionDigest",
        "/evidence/profileDigest",
    ] {
        let mut missing = proof.clone();
        *missing.pointer_mut(path).unwrap() = Value::Null;
        assert!(require_fresh(&missing, filing, now).is_err(), "{path}");
    }
    let mut changed = proof.clone();
    changed["output"]["answer"] = json!(true);
    assert!(require_fresh(&changed, filing, now).is_err());
}

use crate::binding::Connection;
use registry_evidence_client::{PeerPolicy, StaticToken};
use registry_flow_core::{load_sources, Execution, Plan, Project, Stimulus};
use registry_platform_config::{SecretProvider, SecretResolver};
use uuid::Uuid;

fn fixture() -> Value {
    let digest = digest(&json!("synthetic")).unwrap();
    json!({"audience":"urn:example:recipient","issuer":"urn:example:issuer",
        "owner":"urn:example:provider","question":"urn:example:question","questionDigest":digest,
        "evidenceType":"urn:example:type","concept":"urn:example:concept","subject":"approved-binding",
        "jwksDigest":digest})
}

fn filing_descriptor() -> String {
    digest(&json!({"version":1,"fields":["filedByIssuer","claim","person","filedAt"]})).unwrap()
}

fn config(f: &Value) -> Value {
    json!({"provider":"evidence.authority","accessProfile":"granted",
        "selection":{"profile":"reviewed","issuer":f["issuer"],"audience":f["audience"],
            "purpose":"fixture-eligibility","maximumAgeSeconds":120,"statusPolicy":"not-checked",
            "source":"record","applicant":"applicant","filing":"filing","answerType":"boolean",
            "verifier":"approved"},
        "read":{"registry":"source","recordType":"request","applicantIssuer":"https://identity.invalid",
            "principalClaim":"sub","filingDigest":filing_descriptor(),
            "bindingField":{"output":"binding","field":"subjectBinding"},"selectors":{
                "given_name":{"output":"given","field":"given"},
                "family_name":{"output":"family","field":"family"},
                "birth_date":{"output":"birth","field":"birth"}}},
        "question":f["question"],"questionDigest":f["questionDigest"],"owner":f["owner"],
        "concept":f["concept"],"evidenceType":f["evidenceType"],"subjectRole":"subject",
        "subjectSelectorProfile":"person-demographics-v1","assuranceProfile":"local",
        "maximumLifetimeSeconds":300,"freshnessSeconds":60,
        "jwksRef":"secret:file/jwks","jwksDigest":f["jwksDigest"],"revokedKeyIds":[]})
}

pub(crate) fn installation_fixture() -> Value {
    config(&fixture())
}

fn plan(site: &Value) -> Plan {
    checked_plan(site, None)
}

fn checked_plan(site: &Value, credential_from: Option<&str>) -> Plan {
    project(site, credential_from).plan
}

/// A clerk submits a record, the register reads it and Evidence checks it.
pub(crate) fn project(site: &Value, credential_from: Option<&str>) -> Project {
    let project = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: test, version: "1"}
connections: {book: breg.source, verifier: evidence.authority}
processes:
  service:
    file: processes/service.bpmn
    callers: {machine: {roles: [counter-intake]}}
    asService: {role: worker, products: [book, verifier]}
"#;
    let process = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:case"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" expressionLanguage="urn:registry:flow:condition:1">
      <process id="service" isExecutable="true">
        <startEvent id="start"><extensionElements><flow:request ref="book.begin"/></extensionElements></startEvent>
        <serviceTask id="load" name="Load"><extensionElements><flow:call ref="book.read">
          <flow:input name="id" from="start.id"/>
          <flow:input name="version" from="start.version"/>
        </flow:call></extensionElements></serviceTask>
        <serviceTask id="check" name="Check"><extensionElements><flow:call ref="verifier.check" evidence="reviewed">
          <flow:source role="record" step="load"/>
        </flow:call></extensionElements></serviceTask>
        <exclusiveGateway id="decision" default="absent"/>
        <endEvent id="finish"/><endEvent id="unsettled"/>
        <sequenceFlow id="entry" sourceRef="start" targetRef="load"/>
        <sequenceFlow id="read" sourceRef="load" targetRef="check"/>
        <sequenceFlow id="exit" sourceRef="check" targetRef="decision"/>
        <sequenceFlow id="answer" sourceRef="decision" targetRef="finish">
          <conditionExpression xsi:type="tFormalExpression">check.status = "verified"</conditionExpression>
        </sequenceFlow>
        <sequenceFlow id="absent" sourceRef="decision" targetRef="unsettled"/>
      </process></definitions>"#;
    let recovery = json!({"method":"read","protection":"none","maximumAttempts":2,
        "retryDelaySeconds":2,"windowSeconds":600,"evidenceSeconds":900});
    let revision = json!({"type":"integer","basis":"confirmed","minimum":1,"maximum":10000});
    let reference = json!({"type":"reference","basis":"confirmed"});
    let text = json!({"type":"string","basis":"confirmed","maximumLength":200});
    let book = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"breg.source","version":"1",
        "requests":{"begin":{"version":"1","fields":{"id":reference,"version":revision}}},
        "operations":{"read":[{"activity":"read-record","recipient":"source","purpose":"read",
            "inputs":{"id":reference,"version":revision},"origins":{"id":{"start":true,"group":"start","field":"id"},
                "version":{"start":true,"group":"start","field":"version"}},
            "outputs":{"status":{"type":"code","basis":"confirmed","codes":["found"]},
                "applicant":reference,"filing":reference,"binding":text,
                "given":text,"family":text,"birth":{"type":"date","basis":"confirmed"}},
            "recovery":recovery}]}});
    let mut verifier = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"evidence.authority","version":"1",
        "operations":{"check":[{"activity":"check-evidence","recipient":"authority",
            "purpose":"fixture-eligibility","settings":{"evidence":"reviewed"},"inputs":{},"origins":{},
            "evidence":site["selection"],"recovery":recovery,
            "requires":[{"group":"record","provider":"breg.source","operation":"read","field":"filing"},
                {"group":"record","provider":"breg.source","operation":"read","field":"applicant"}],
            "outputs":{"status":{"type":"code","basis":"confirmed","codes":["verified","not-established"]},
                "answer":{"type":"boolean","basis":"confirmed","on":["verified"]},
                "verifiedAt":{"type":"instant","basis":"confirmed","on":["verified"]},
                "usableUntil":{"type":"instant","basis":"confirmed","on":["verified"]}}}]}});
    let mut process = process.to_owned();
    if site.get("operations").is_some() {
        let op = &mut verifier["operations"]["check"][0];
        let selection = &site["selection"];
        if selection.get("channel").is_some() {
            op["decision"] = json!("none");
            op["recovery"] = json!({"method":"lookup","settlement":"by-key","protection":"business-key",
                "maximumAttempts":2,"retryDelaySeconds":2,"windowSeconds":360,"evidenceSeconds":480,
                "reconciliationIntervalSeconds":5});
            if let Some(until) = selection.get("until") {
                op["activity"] = json!("offer-credential");
                op["outputs"] = json!({"status":{"type":"code","basis":"confirmed","codes":
                   if until=="offered"{json!(["offered"])}else{json!(["issued","offer-expired"])}}});
            } else {
                op["activity"] = json!("request-presentation");
                op["outputs"]["status"]["codes"] = json!([
                    "verified",
                    "declined",
                    "not-verified",
                    "presentation-expired"
                ]);
            }
        } else {
            op["activity"] = json!("check-credential-status");
            op["recovery"]["windowSeconds"] = json!(360);
            op["recovery"]["evidenceSeconds"] = json!(480);
            op["requires"].as_array_mut().unwrap().push(json!({
                "group":"record","provider":"breg.source","operation":"read","field":"family"}));
            op["outputs"] = json!({"status":{"type":"code","basis":"confirmed","codes":
                   if selection["statusPolicy"]=="required"{json!(["current","suspended","revoked"])}else{json!(["not-checked"])}}});
        }
        let codes = op["outputs"]["status"]["codes"].as_array().unwrap();
        if codes.len() == 1 {
            process = process
                .replace(r#"<exclusiveGateway id="decision" default="absent"/>"#, "")
                .replace(r#"<endEvent id="unsettled"/>"#, "");
            let from = process.find(r#"<sequenceFlow id="exit""#).unwrap();
            let to = process.find("</process>").unwrap();
            process.replace_range(
                from..to,
                r#"<sequenceFlow id="exit" sourceRef="check" targetRef="finish"/>"#,
            );
        } else {
            process = process.replace(
                "check.status = \"verified\"",
                &format!("check.status = {}", codes[0]),
            );
        }
    }
    if let Some(code) = credential_from {
        let prior = &mut verifier["operations"]["check"][0];
        let mut status = prior.clone();
        status["activity"] = json!("check-credential-status");
        status["evidence"]["credential"] = json!("proof");
        status["outputs"] =
            json!({"status":{"type":"code","basis":"confirmed","codes":["not-checked"]}});
        status["requires"].as_array_mut().unwrap().push(json!({
            "group":"proof","provider":"evidence.authority","operation":"check",
            "field":"status","code":code,"settings":{"evidence":"reviewed"}}));
        if code == "issued" {
            prior["activity"] = json!("offer-credential");
            prior["decision"] = json!("none");
            prior["evidence"]["channel"] = json!("inbox");
            prior["evidence"]["walletExpirySeconds"] = json!(300);
            prior["evidence"]["until"] = json!("issued");
            prior["recovery"]["method"] = json!("lookup");
            prior["recovery"]["protection"] = json!("business-key");
            prior["recovery"]["settlement"] = json!("by-key");
            prior["recovery"]["reconciliationIntervalSeconds"] = json!(5);
            prior["outputs"] = json!({"status":{"type":"code","basis":"confirmed","codes":["issued","offer-expired"]}});
        }
        verifier["operations"]["status"] = json!([status]);
        process = process
            .replace(
                "check.status = \"verified\"",
                &format!("check.status = \"{code}\""),
            )
            .replace("targetRef=\"finish\"", "targetRef=\"inspect\"")
            .replace(
                "<endEvent id=\"finish\"/>",
                r#"<serviceTask id="inspect" name="Inspect">
            <extensionElements><flow:call ref="verifier.status" evidence="reviewed">
              <flow:source role="record" step="load"/><flow:source role="proof" step="check"/>
            </flow:call></extensionElements></serviceTask>
            <sequenceFlow id="done" sourceRef="inspect" targetRef="finish"/>
            <endEvent id="finish"/>"#,
            );
    }
    load_sources(BTreeMap::from([
        ("flow.yaml".into(), project.as_bytes().to_vec()),
        ("processes/service.bpmn".into(), process.as_bytes().to_vec()),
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
}

pub(crate) fn round_project(site: &Value, before_merge: bool) -> Project {
    let mut files = project(site, None).sources().clone();
    let drawing = files.get_mut("processes/service.bpmn").unwrap();
    let (from, to) = if before_merge {
        ("load", "check")
    } else {
        ("start", "load")
    };
    *drawing = std::str::from_utf8(drawing).unwrap()
        .replace(
            &format!(r#"sourceRef="{from}" targetRef="{to}"/>"#),
            &format!(r#"sourceRef="{from}" targetRef="again"/>
            <exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="last"/>
            <sequenceFlow id="last" sourceRef="again" targetRef="unsettled"/>
            <sequenceFlow id="body" sourceRef="again" targetRef="{to}"/>
            <intermediateCatchEvent id="later"><timerEventDefinition><timeDuration>PT1S</timeDuration></timerEventDefinition></intermediateCatchEvent>
            <sequenceFlow id="back" sourceRef="later" targetRef="again"/>"#),
        )
        .replace(
            r#"sourceRef="decision" targetRef="unsettled""#,
            r#"sourceRef="decision" targetRef="later""#,
        )
        .into_bytes();
    load_sources(files).unwrap()
}

#[test]
fn round_source_keeps_the_selected_read_before_or_inside_the_merge() {
    use registry_flow_core::Frame;
    let f = fixture();
    let site = config(&f);
    let cfg: Config = serde_json::from_value(site.clone()).unwrap();
    for before_merge in [false, true] {
        let p = round_project(&site, before_merge).plan;
        let process = &p.processes["service"];
        let source = Source::resolve(&cfg, &p, process, &process.steps["check"]).unwrap();
        let (request, _) = make_request(&p, &f);
        let identity = source.identity(&cfg, &request).unwrap();
        assert_eq!(
            identity.origin_key,
            request.protected["steps"]["load"]["operationKey"]
        );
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
            let mut swapped = request.clone();
            swapped.protected["steps"]["load"]["occurrence"]["scope"] = json!([wrong]);
            assert!(matches!(
                source.identity(&cfg, &swapped),
                Err(Error::Invalid)
            ));
        }
    }
}

fn make_request(p: &Plan, f: &Value) -> (Invocation, Execution) {
    let id = f["record"]
        .as_str()
        .map(|s| Uuid::parse_str(s).unwrap())
        .unwrap_or_else(Uuid::new_v4);
    let run = f["run"]
        .as_str()
        .map(|s| Uuid::parse_str(s).unwrap())
        .unwrap_or_else(Uuid::new_v4);
    let given = f["filing"].as_str().unwrap_or("synthetic-enrolled");
    let family = f["asset"].as_str().unwrap_or("synthetic-enrolled");
    let facts =
        json!({"subjectBinding":f["subject"],"given":given,"family":family,"birth":"2000-01-01"});
    let mut document = facts.clone();
    document["recordId"] = json!(id);
    document["revision"] = json!(4);
    let applicant = json!({"issuer":"https://identity.invalid","principalClaim":"sub","subject":"private-applicant"});
    let submission = json!({"initiator":applicant,"firstSubmittedAt":"2025-01-01T00:00:00Z",
        "subject":{"source":"source","type":"request","id":id,"version":"4","digest":digest(&document).unwrap()}});
    let filing = digest(&submission).unwrap();
    let state = p
        .begin(
            &run.to_string(),
            "service",
            &json!({"id":id,"version":4}),
            0,
        )
        .unwrap();
    let load = p.decide(&state, 0, Stimulus::Wake).unwrap();
    let source = &load.intents[0].occurrence;
    let key = source.key().unwrap();
    let prior = json!({"operation":"book.read","operationKey":source.effect("site","test","book.read","breg.source","business").unwrap(),
        "procedure":"service","occurrence":source,
        "output":{"filing":filing,"applicant":digest(&applicant).unwrap(),"binding":f["subject"],
           "given":given,"family":family,"birth":"2000-01-01","status":"found"},
        "evidence":{"recordId":id,"recordType":"request","source":"source","revision":4,
            "historical":false,"facts":facts,"submission":submission,
            "filingDigest":filing_descriptor(),
            "selection":{"binding":"subjectBinding","given":"given","family":"family","birth":"birth"}}});
    let check = p
        .decide(
            &load.state,
            1,
            Stimulus::Verified {
                key: key.clone(),
                output: prior["output"].clone(),
                receipt: digest(&prior).unwrap(),
            },
        )
        .unwrap();
    let [intent] = check.intents.as_slice() else {
        panic!("expected exactly one Evidence check")
    };
    let consumer = &intent.occurrence;
    assert!(intent.producers.contains(&key));
    let raw = Invocation {
        run,
        step: consumer.key().unwrap(),
        operation: "verifier.check".into(),
        operation_key: consumer
            .effect(
                "site",
                "test",
                "verifier.check",
                "evidence.authority",
                "business",
            )
            .unwrap(),
        destination: "evidence.authority".into(),
        audience: "urn:example:token".into(),
        service_role: "worker".into(),
        binding_revision: digest(&json!("approved")).unwrap(),
        call: p.invocation("service", &intent.call).unwrap(),
        protected: json!({"process":"service","procedure":"service","step":"check",
          "occurrence":consumer,"roles":intent.roles,"steps":{(key):prior}}),
        deadline_seconds: None,
    };
    (crate::selection::select(p, &raw).unwrap(), check.state)
}

fn binding() -> Binding {
    Binding {
        destination: "evidence.authority".into(),
        audience: "urn:example:token".into(),
        role: "worker".into(),
        kind: registry_flow::Kind::Read,
        owner_expiry: false,
        maximum_attempts: 2,
        retry_delay_seconds: 2,
        attempt_timeout_milliseconds: 5000,
        recovery_seconds: 600,
        receipt_seconds: 900,
        business_uniqueness: false,
    }
}

#[test]
fn the_operator_pins_the_selected_question_and_trust_without_credentials() {
    let site = config(&fixture());
    let p = plan(&site);
    let op = p.operation(&p.processes["service"].steps["check"]).unwrap();
    let approved: Config = serde_json::from_value(site.clone()).unwrap();
    assert_eq!(scopes(op), &["evidence:invoke"]);
    check_contract(&approved, op, "evidence.authority").unwrap();
    assert!(check_contract(&approved, op, "evidence.other").is_err());
    let original = pin(&approved).unwrap();
    for (path, value) in [
        ("/read/selectors/given_name/output", "applicant"),
        ("/read/bindingField/output", "filing"),
        ("/read/selectors/given_name/field", "family"),
        ("/read/bindingField/field", "given"),
    ] {
        let mut bad = site.clone();
        *bad.pointer_mut(path).unwrap() = json!(value);
        let invalid: Config = serde_json::from_value(bad).unwrap();
        assert!(
            check_contract(&invalid, op, "evidence.authority").is_err(),
            "{path}"
        );
    }
    for (path, value) in [
        ("/selection/issuer", json!("urn:other")),
        ("/selection/verifier", json!("other")),
        ("/selection/audience", json!("urn:other")),
        ("/selection/statusPolicy", json!("required")),
    ] {
        let mut changed = site.clone();
        *changed.pointer_mut(path).unwrap() = value;
        let changed: Config = serde_json::from_value(changed).unwrap();
        assert_ne!(original, pin(&changed).unwrap());
        assert!(check_contract(&changed, op, "evidence.authority").is_err());
    }
    for key in [
        "token",
        "walletPayload",
        "qrCode",
        "presentation",
        "proof",
        "url",
    ] {
        let mut changed = site.clone();
        changed[key] = json!("private-marker");
        assert!(serde_json::from_value::<Config>(changed).is_err());
    }
}

#[test]
fn only_the_exact_confirmed_read_supplies_the_filing_and_applicant() {
    let f = fixture();
    let site = config(&f);
    let p = plan(&site);
    let cfg: Config = serde_json::from_value(site).unwrap();
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let register: crate::register::Config = serde_json::from_value(json!({
    "source":"source","registryRevision":digest(&json!("schema")).unwrap(),
    "read":{"recordType":"request","route":"requests","dataset":"records","recordId":"id",
        "revision":"version","status":"found",
        "fields":{"binding":"subjectBinding","given":"given","family":"family","birth":"birth"},
        "filing":{"subject":"filing","initiator":"applicant","issuer":"https://identity.invalid",
            "principalClaim":"sub","issuerField":"filedByIssuer","claimField":"claim",
            "subjectField":"person","firstSubmittedAt":"filedAt",
            "subjectFields":["subjectBinding","given","family","birth"]}}
    }))
    .unwrap();
    crate::register::check_contract(
        &register,
        p.operation(&process.steps["load"]).unwrap(),
        "breg.source",
    )
    .unwrap();
    let source = Source::resolve(&cfg, &p, process, step).unwrap();
    let (request, _) = make_request(&p, &f);
    assert!(source.identity(&cfg, &request).is_ok());
    for (path, value) in [
        ("/roles/record", json!("elsewhere.filing")),
        ("/steps/load/operation", json!("other.read")),
        ("/steps/load/occurrence/run", json!(Uuid::new_v4())),
        ("/steps/load/evidence/revision", json!(5)),
        (
            "/steps/load/evidence/submission/initiator/subject",
            json!("other"),
        ),
        (
            "/steps/load/evidence/submission/subject/id",
            json!(Uuid::new_v4()),
        ),
        ("/steps/load/evidence/facts/subjectBinding", json!("other")),
        ("/steps/load/evidence/selection/given", json!("family")),
        ("/steps/load/evidence/historical", json!(true)),
        ("/steps/load/output/applicant", json!("proposed")),
        ("/steps/load/output/filing", json!("replacement")),
        ("/steps/load/output/given", json!("replacement")),
    ] {
        let mut bad = request.clone();
        *bad.protected.pointer_mut(path).unwrap() = value;
        assert!(source.identity(&cfg, &bad).is_err(), "{path}");
    }
    let mut mismatched = config(&f);
    mismatched["read"]["registry"] = json!("another");
    let other: Config = serde_json::from_value(mismatched).unwrap();
    assert!(Source::resolve(&other, &p, process, step).is_err());
    let mut changed = p.clone();
    changed
        .contracts
        .get_mut("book")
        .unwrap()
        .operations
        .get_mut("read")
        .unwrap()[0]
        .outputs
        .get_mut("binding")
        .unwrap()
        .basis = registry_flow_core::Basis::Proposed;
    assert!(Source::resolve(&cfg, &changed, process, step).is_err());
}

#[test]
fn a_signed_boolean_cannot_be_substituted_for_a_credential_receipt() {
    let site = config(&fixture());
    for code in ["issued", "verified"] {
        let p = checked_plan(&site, Some(code));
        let process = &p.processes["service"];
        let step = &process.steps["inspect"];
        let mut cfg: Config = serde_json::from_value(site.clone()).unwrap();
        cfg.selection = p.operation(step).unwrap().evidence.clone().unwrap();
        assert_eq!(
            Source::resolve(&cfg, &p, process, step).is_ok(),
            code == "issued",
            "{code}"
        );
        if code == "issued" {
            let mut other = cfg.clone();
            other.selection.issuer = ExternalId::new("urn:other").unwrap();
            assert!(Source::resolve(&other, &p, process, step).is_err());
            other.selection.issuer = cfg.selection.issuer.clone();
            other.selection.audience = ExternalId::new("urn:other").unwrap();
            assert!(Source::resolve(&other, &p, process, step).is_err());
        }
    }
}

/// The disposable test driver supplies one short-lived loopback deployment.
/// The driver checks the source call count independently of this process.
#[tokio::test]
#[ignore = "requires a disposable Registry Evidence acceptance deployment"]
async fn native_evidence() {
    let path = std::path::PathBuf::from(std::env::var_os("FLOW_EVIDENCE_FIXTURE").unwrap());
    let f: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    let endpoint = url::Url::parse(f["endpoint"].as_str().unwrap()).unwrap();
    assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
    let site = config(&f);
    let p = plan(&site);
    let binding = binding();
    let connections = BTreeMap::<String, Connection>::new();
    let build = |site: &Value, credential: &str| {
        let p = plan(site);
        let process = &p.processes["service"];
        let step = &process.steps["check"];
        let operation = p.operation(step).unwrap();
        let token = Arc::new(StaticToken::new(f[credential].as_str().unwrap()).unwrap());
        let cfg: Config = serde_json::from_value(site.clone()).unwrap();
        install(
            &cfg,
            Context {
                plan: &p,
                process,
                step,
                operation,
                binding: &binding,
                profile: "granted".into(),
                endpoint: endpoint.clone(),
                token: token.clone(),
                peer: PeerPolicy::AcceptDevelopmentPeer,
                database: None,
                proposed: true,
                resolver: Arc::new(
                    SecretResolver::new([SecretProvider::File], path.parent().unwrap()).unwrap(),
                ),
                connections: &connections,
            },
            false,
        )
    };
    let owner = build(&site, "token").unwrap();
    let (mut request, state) = make_request(&p, &f);
    owner.preflight().await.unwrap();
    owner.access(&request).await.unwrap();
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    // An interrupted read leaves the worker in lookup mode with its original
    // prepared digest. Only the worker may schedule another bounded send.
    assert!(matches!(
        owner.observe(&request, Mode::Lookup, None).await,
        Observation::Unknown
    ));
    for mode in [Mode::Close, Mode::ResumeUpload] {
        assert!(matches!(
            owner.observe(&request, mode, None).await,
            Observation::Invalid
        ));
    }
    let mut changed = request.clone();
    changed.operation_key = digest(&json!("other")).unwrap();
    assert!(!owner.permits(&changed).await);
    assert!(matches!(
        owner.observe(&changed, Mode::Lookup, None).await,
        Observation::Denied
    ));
    changed = request.clone();
    changed.call["values"]["subject"] = json!("proposed");
    assert!(!owner.permits(&changed).await);
    let mut stale = site.clone();
    stale["questionDigest"] = json!(digest(&json!("changed")).unwrap());
    assert!(build(&stale, "token").unwrap().preflight().await.is_err());
    for name in ["issuer", "audience"] {
        let mut mismatch = site.clone();
        mismatch["selection"][name] = json!("urn:other");
        assert_eq!(
            build(&mismatch, "token").unwrap().preflight().await,
            Err(Error::Denied)
        );
    }
    let mut mismatch = site.clone();
    mismatch["jwksDigest"] = json!(digest(&json!("wrong key")).unwrap());
    assert!(build(&mismatch, "token").is_err());
    let unentitled = build(&site, "refused").unwrap();
    assert!(unentitled.access(&request).await.is_err());
    assert!(matches!(
        unentitled.observe(&request, Mode::Dispatch, None).await,
        Observation::Denied
    ));
    let mut stronger = site.clone();
    stronger["selection"]["statusPolicy"] = json!("required");
    assert!(build(&stronger, "token").is_err());
    let case = std::env::var("FLOW_EVIDENCE_CASE").unwrap();
    let mut unprepared = request.clone();
    unprepared
        .protected
        .as_object_mut()
        .unwrap()
        .remove("prepared");
    assert!(matches!(
        owner.observe(&unprepared, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
    assert_eq!(
        owner.prepare(&request).await.unwrap().as_ref(),
        Some(&request.protected["prepared"])
    );
    let result = owner.observe(&request, Mode::Dispatch, None).await;
    if case == "outage" {
        assert!(matches!(result, Observation::Unknown));
        return;
    }
    let Observation::Confirmed {
        output, evidence, ..
    } = result
    else {
        panic!("expected a confirmed owner response")
    };
    for marker in [
        "synthetic-enrolled",
        "private-applicant",
        f["subject"].as_str().unwrap(),
        f["token"].as_str().unwrap(),
        f["refused"].as_str().unwrap(),
        f["issuer"].as_str().unwrap(),
        "walletPayload",
        "proofBytes",
    ] {
        assert!(!output.to_string().contains(marker) && !evidence.to_string().contains(marker));
    }
    let routed = p
        .decide(
            &state,
            2,
            Stimulus::Verified {
                key: state.pending.keys().next().unwrap().clone(),
                output: output.clone(),
                receipt: digest(&evidence).unwrap(),
            },
        )
        .unwrap();
    assert_eq!(
        routed.state.progress.end.as_deref(),
        Some(if case == "absent" {
            "unsettled"
        } else {
            "finish"
        })
    );
    assert_eq!(routed.state.progress.output, json!({}));
    if case == "absent" {
        assert_eq!(output, json!({"status":"not-established"}));
        return;
    }
    assert_eq!(output.as_object().unwrap().len(), 4);
    assert_eq!(output["status"], "verified");
    assert_eq!(output["answer"], case == "true");
    let filing = request.protected["steps"]["load"]["output"]["filing"]
        .as_str()
        .unwrap();
    require_fresh(
        &json!({"operationKey":request.operation_key,"output":output,"evidence":evidence}),
        filing,
        Utc::now(),
    )
    .unwrap();
    if case == "true" {
        let mut distrusted = site.clone();
        distrusted["revokedKeyIds"] = json!([f["kid"]]);
        let revoked = build(&distrusted, "token").unwrap();
        let (mut original, _) = make_request(&p, &f);
        original.protected["prepared"] = revoked.prepare(&original).await.unwrap().unwrap();
        assert!(matches!(
            revoked.observe(&original, Mode::Dispatch, None).await,
            Observation::Invalid
        ));
    }
    let mut wrong = f.clone();
    wrong["subject"] = json!(format!("urn:evidence:subject:v1_{}", "A".repeat(43)));
    let (mut wrong, _) = make_request(&p, &wrong);
    wrong.protected["prepared"] = owner.prepare(&wrong).await.unwrap().unwrap();
    assert!(matches!(
        owner.observe(&wrong, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}

fn private_config(kind: &str, until: &str, status: &str) -> Value {
    let mut site = config(&fixture());
    site["selection"]["issuer"] = json!("https://provider.example.org");
    site["selection"]["audience"] = json!("urn:example:relying-party");
    site["selection"]["maximumAgeSeconds"] = json!(180);
    site["owner"] = site["selection"]["issuer"].clone();
    site["question"] = json!("urn:example:requirement:holder-bound");
    site["questionDigest"] = json!(format!("sha256:{}", "0".repeat(64)));
    site["read"]["bindingField"] = json!({"output":"binding","field":"subjectBinding"});
    site["read"]["selectors"] = json!({"filingRef":{"output":"given","field":"given"}});
    site["operations"] = json!({"purpose":"urn:example:purpose:demonstration",
        "generation":digest(&json!("test-v1")).unwrap(),
        "availableUntil":Utc::now().timestamp()+1800});
    if kind == "status" {
        site["selection"]["credential"] = json!("record");
        site["selection"]["statusPolicy"] = json!(status);
        site["read"]["selectors"]["credentialRef"] = json!({"output":"family","field":"family"});
    } else {
        for key in ["selection", "operations"] {
            site[key]["channel"] = json!("portal");
            site[key]["walletExpirySeconds"] = json!(300);
        }
        if kind == "offer" {
            site["selection"]["until"] = json!(until);
        }
    }
    site
}

#[test]
fn explicit_null_must_not_select_a_different_owner_protocol() {
    let mut signed = config(&fixture());
    signed["operations"] = Value::Null;
    assert!(serde_json::from_value::<Config>(signed).is_err());
    for name in ["walletExpirySeconds", "channel"] {
        let mut status = private_config("status", "", "required");
        status["operations"][name] = Value::Null;
        assert!(serde_json::from_value::<Config>(status).is_err());
    }
}

#[test]
fn evidence_horizon_accepts_only_positive_representable_unix_seconds() {
    let mut site = private_config("offer", "issued", "required");
    let max = DateTime::<Utc>::MAX_UTC.timestamp();
    for (value, accepted) in [(0, false), (1, true), (max, true), (max + 1, false)] {
        site["operations"]["availableUntil"] = json!(value);
        assert_eq!(
            serde_json::from_value::<Config>(site.clone()).is_ok(),
            accepted,
            "{value}"
        );
    }
}

#[test]
fn operations_require_exact_grants_and_a_separate_authenticated_participant() {
    for (kind, until, status) in [
        ("offer", "issued", "required"),
        ("offer", "offered", "required"),
        ("presentation", "", "required"),
        ("status", "", "required"),
        ("status", "", "not-checked"),
    ] {
        let site = private_config(kind, until, status);
        let p = plan(&site);
        let owner: Config = serde_json::from_value(site).unwrap();
        let process = &p.processes["service"];
        let step = &process.steps["check"];
        check_contract(&owner, p.operation(step).unwrap(), "evidence.authority").unwrap();
        Source::resolve(&owner, &p, process, step).unwrap();
    }
    let approved = private_config("offer", "issued", "required");
    let site: Config = serde_json::from_value(approved.clone()).unwrap();
    let mut op = plan(&config(&fixture())).contracts["verifier"].operations["check"][0].clone();
    let mut raw = serde_json::to_value(&op).unwrap();
    raw["activity"] = json!("offer-credential");
    raw["evidence"] = approved["selection"].clone();
    raw["recovery"] = json!({"method":"lookup","settlement":"by-key","protection":"business-key",
        "maximumAttempts":2,"retryDelaySeconds":2,"windowSeconds":600,"evidenceSeconds":900,
        "reconciliationIntervalSeconds":5});
    raw["outputs"] =
        json!({"status":{"type":"code","basis":"confirmed","codes":["issued","offer-expired"]}});
    op = serde_json::from_value(raw.clone()).unwrap();
    check_contract(&site, &op, "evidence.authority").unwrap();
    assert_eq!(scopes(&op), &["evidence:operate"]);
    // A restart late in the original window must still allow lookup.
    let mut existing = approved.clone();
    existing["operations"]["availableUntil"] = json!(Utc::now().timestamp() + 40);
    let draining: Config = serde_json::from_value(existing).unwrap();
    check_contract(&draining, &op, "evidence.authority").unwrap();
    for (key, value) in [
        ("channel", json!("other")),
        ("walletExpirySeconds", json!(301)),
        ("availableUntil", json!(1)),
    ] {
        let mut wrong = approved.clone();
        wrong["operations"][key] = value;
        let config: Config = serde_json::from_value(wrong).unwrap();
        assert!(check_contract(&config, &op, "evidence.authority").is_err());
    }
    raw["recovery"]["settlement"] = json!("after-cutoff");
    raw["recovery"]["protection"] = json!("acceptance-deadline");
    let unsupported: Operation = serde_json::from_value(raw).unwrap();
    assert!(check_contract(&site, &unsupported, "evidence.authority").is_err());
}

#[tokio::test]
async fn expired_prior_offer_can_be_retained_but_never_used() {
    let mut site = private_config("offer", "issued", "required");
    let p = plan(&site);
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let operation = p.operation(step).unwrap();
    let mut binding = binding();
    binding.kind = registry_flow::Kind::Other;
    binding.business_uniqueness = true;
    let connections = BTreeMap::new();
    // The retired issuer's public keys need not be reinstalled.
    let directory = tempfile::tempdir().unwrap();
    let resolver = Arc::new(
        SecretResolver::new(
            [SecretProvider::File],
            directory.path().canonicalize().unwrap(),
        )
        .unwrap(),
    );
    let bind = |config: &Value, prior: bool| {
        let variant: crate::components::Variant =
            serde_json::from_value(json!({"settings":operation.settings,"evidence":config}))
                .unwrap();
        variant.install(
            Context {
                plan: &p,
                process,
                step,
                operation,
                binding: &binding,
                profile: "granted".into(),
                endpoint: "http://127.0.0.1:8809".parse().unwrap(),
                token: Arc::new(StaticToken::new("unused").unwrap()),
                peer: PeerPolicy::AcceptDevelopmentPeer,
                database: None,
                proposed: !prior,
                resolver: resolver.clone(),
                connections: &connections,
            },
            prior,
        )
    };
    site["operations"]["availableUntil"] = json!(1);
    assert!(matches!(bind(&site, false), Err(Error::Incompatible)));
    let old = bind(&site, true).expect("retain the expired binding for the original operation");
    old.preflight().await.unwrap();
    let (mut req, _) = make_request(&p, &fixture());
    req.protected["prepared"] = json!({"requestDigest":digest(&json!("original")).unwrap()});
    assert_eq!(old.access(&req).await, Err(Error::Denied));
    for mode in [Mode::Lookup, Mode::Close, Mode::Dispatch] {
        assert!(matches!(
            old.observe(&req, mode, None).await,
            Observation::Denied
        ));
    }
    site["operations"]["channel"] = json!("another");
    assert!(matches!(bind(&site, true), Err(Error::Incompatible)));
}

/// Invoked by the separate PostgreSQL delivery driver. Each round is a
/// fresh process. Only the original key, prepared digest and acceptance
/// are restored, never a wallet instruction or a presented credential.
#[tokio::test]
#[ignore = "requires the private Evidence delivery fixture and its disposable store"]
async fn native_operation() {
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(std::env::var_os("FLOW_U_FIXTURE").unwrap());
    let f: Value = serde_json::from_slice(&fs::read(root.join("fixture")).unwrap()).unwrap();
    let value = |name: &str| f[name].as_str().unwrap();
    let endpoint = url::Url::parse(value("endpoint")).unwrap();
    assert_eq!(endpoint.host_str(), Some("127.0.0.1"));
    let action = value("action");
    let kind = value("kind");
    let mut site = private_config(kind, value("until"), value("policy"));
    site["operations"]["availableUntil"] = f["end"].clone();
    site["jwksDigest"] = json!(sha256_uri(&fs::read(root.join("jwks")).unwrap()));
    let p = plan(&site);
    let config: Config = serde_json::from_value(site).unwrap();
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let mut binding = binding();
    binding.recovery_seconds = 360;
    binding.receipt_seconds = 480;
    binding.audience = value("resource").into();
    if kind != "status" {
        binding.kind = registry_flow::Kind::Other;
        binding.business_uniqueness = true;
    }
    let owner = install(
        &config,
        Context {
            plan: &p,
            process,
            step,
            operation: p.operation(step).unwrap(),
            binding: &binding,
            profile: "granted".into(),
            endpoint,
            token: Arc::new(StaticToken::new(value("token")).unwrap()),
            peer: PeerPolicy::AcceptDevelopmentPeer,
            database: None,
            proposed: true,
            resolver: Arc::new(SecretResolver::new([SecretProvider::File], &root).unwrap()),
            connections: &BTreeMap::new(),
        },
        false,
    )
    .unwrap();
    let (mut req, state) = make_request(&p, &f);
    req.audience = binding.audience.clone();
    req.binding_revision = pin(&config).unwrap();
    owner.preflight().await.unwrap();
    if matches!(action, "denied" | "refuse") {
        assert!(owner.access(&req).await.is_err());
        return;
    }
    owner.access(&req).await.unwrap();
    req.protected["prepared"] = owner.prepare(&req).await.unwrap().unwrap();
    let path = root.join(value("run"));
    let mut saved = None;
    if path.exists() {
        let previous: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(previous["key"], req.operation_key);
        assert_eq!(previous["prepared"], req.protected["prepared"]);
        saved =
            serde_json::from_value::<Option<Acceptance>>(previous["acceptance"].clone()).unwrap();
    }
    if let Some(prior) = &saved {
        assert!(matches!(
            owner.observe(&req, Mode::Dispatch, Some(prior)).await,
            Observation::Invalid
        ));
        let mut wrong = prior.clone();
        wrong.binding["key"] = json!(digest(&json!("different")).unwrap());
        assert!(matches!(
            owner.observe(&req, Mode::Lookup, Some(&wrong)).await,
            Observation::Invalid
        ));
    }
    let mode = match action {
        "dispatch" | "lost" | "draining" => Mode::Dispatch,
        "prevent" | "settle" => Mode::Close,
        _ => Mode::Lookup,
    };
    let observed = owner.observe(&req, mode, saved.as_ref()).await;
    let expected = value("expected");
    match observed {
        Observation::Denied => assert_eq!(expected, "denied"),
        Observation::NoReceipt => assert_eq!(expected, "absent"),
        Observation::Accepted(a) => {
            assert_eq!(expected, "accepted");
            if action != "lost" {
                saved = Some(a);
            }
        }
        Observation::Pending => assert_eq!(expected, "pending"),
        Observation::Closed { evidence } => {
            assert_eq!(expected, "prevented");
            assert_eq!(evidence["prevented"], true);
            assert_eq!(evidence["key"], req.operation_key);
        }
        Observation::Unknown => assert_eq!(expected, "unknown"),
        Observation::Invalid => assert_eq!(expected, "invalid"),
        Observation::Confirmed {
            output, evidence, ..
        } => {
            assert_eq!(output["status"], expected);
            let prior =
                json!({"operationKey":req.operation_key,"output":output,"evidence":evidence});
            let filing = req.protected["steps"]["load"]["output"]["filing"]
                .as_str()
                .unwrap();
            if expected == "verified" {
                assert_eq!(output["answer"], true);
                require_fresh(&prior, filing, Utc::now()).unwrap();
                let until = serde_json::from_value(output["usableUntil"].clone()).unwrap();
                assert!(require_fresh(&prior, filing, until).is_err());
            } else {
                assert_eq!(output, json!({"status":expected}));
                assert_eq!(
                    require_current(&prior, filing, Utc::now()).is_ok(),
                    expected == "current"
                );
                if expected == "current" {
                    let until = serde_json::from_value(evidence["usableUntil"].clone()).unwrap();
                    assert!(require_current(&prior, filing, until).is_err());
                    let mut extended = prior.clone();
                    extended["evidence"]["usableUntil"] = json!(until + TimeDelta::seconds(60));
                    assert!(require_current(&extended, filing, until).is_err());
                }
            }
            for private in [
                value("subject"),
                value("filing"),
                value("asset"),
                value("token"),
                "credentialOffer",
                "presentationBytes",
                "nonce",
                "portal",
                "walletPayload",
                "qrCode",
            ] {
                assert!(!prior.to_string().contains(private));
            }
            let routed = p
                .decide(
                    &state,
                    2,
                    Stimulus::Verified {
                        key: state.pending.keys().next().unwrap().clone(),
                        output,
                        receipt: digest(&evidence).unwrap(),
                    },
                )
                .unwrap();
            assert!(routed.state.progress.end.is_some());
            assert_eq!(routed.state.progress.output, json!({}));
        }
        _ => panic!("unexpected observation"),
    }
    fs::write(
        path,
        serde_json::to_vec(
            &json!({"key":req.operation_key,"prepared":req.protected["prepared"],
            "acceptance":saved}),
        )
        .unwrap(),
    )
    .unwrap();
}

pub(crate) mod clocks;
