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
        usable_until(now, observed, valid, 60, 90).unwrap(),
        now + seconds(1)
    );
    assert_eq!(
        usable_until(now, observed, valid, 90, 60).unwrap(),
        now + seconds(1)
    );
    assert_eq!(usable_until(now, now, valid, 120, 180).unwrap(), valid);
    for (from, until) in [
        (now - seconds(60), valid),
        (now + seconds(1), valid),
        (now, now),
    ] {
        assert!(usable_until(now, from, until, 60, 60).is_err());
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
use registry_flow_core::{load_sources, Occurrence, Plan};
use registry_platform_config::{SecretProvider, SecretResolver};
use uuid::Uuid;

fn fixture() -> Value {
    let digest = digest(&json!("synthetic")).unwrap();
    json!({"audience":"urn:example:recipient","issuer":"urn:example:issuer",
        "owner":"urn:example:provider","question":"urn:example:question","questionDigest":digest,
        "evidenceType":"urn:example:type","concept":"urn:example:concept","subject":"approved-binding",
        "jwksDigest":digest})
}

fn config(f: &Value) -> Value {
    json!({"provider":"evidence.authority","accessProfile":"granted",
        "selection":{"profile":"reviewed","issuer":f["issuer"],"audience":f["audience"],
            "purpose":"fixture-eligibility","maximumAgeSeconds":120,"statusPolicy":"not-checked",
            "source":"record","applicant":"applicant","filing":"filing","answerType":"boolean",
            "verifier":"approved"},
        "read":{"registry":"source","recordType":"request","applicantIssuer":"https://identity.invalid",
            "principalClaim":"sub","filingDigest":digest(&json!("approved-filing")).unwrap(),
            "bindingField":{"output":"binding","field":"subjectBinding"},"selectors":{
                "given_name":{"output":"given","field":"given"},
                "family_name":{"output":"family","field":"family"},
                "birth_date":{"output":"birth","field":"birth"}}},
        "question":f["question"],"questionDigest":f["questionDigest"],"owner":f["owner"],
        "concept":f["concept"],"evidenceType":f["evidenceType"],"subjectRole":"subject",
        "selectorProfile":"person-demographics-v1","assuranceProfile":"local",
        "maximumLifetimeSeconds":300,"freshnessSeconds":60,
        "jwksRef":"secret:file/jwks","jwksDigest":f["jwksDigest"],"revokedKeyIds":[]})
}

fn plan(site: &Value) -> Plan {
    let project = r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {id: test, version: "1"}
connections: {book: breg.source, verifier: evidence.authority}
processes:
  service:
    file: processes/service.bpmn
    callers: {machine: {roles: [clerk]}}
    asService: {role: worker, products: [book, verifier]}
"#;
    let process = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:case"
      xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" expressionLanguage="urn:registry:flow:condition:1">
      <process id="service" isExecutable="true">
        <startEvent id="start"><extensionElements><flow:request ref="book.begin"/></extensionElements></startEvent>
        <serviceTask id="load" name="Load"><extensionElements><flow:call ref="book.read">
          <flow:input name="id" from="start.id"/>
        </flow:call></extensionElements></serviceTask>
        <serviceTask id="check" name="Check"><extensionElements><flow:call ref="verifier.check" profile="reviewed">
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
    let reference = json!({"type":"reference","basis":"confirmed"});
    let text = json!({"type":"string","basis":"confirmed","maximumLength":200});
    let book = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"breg.source","version":"1",
        "requests":{"begin":{"version":"1","fields":{"id":reference}}},
        "operations":{"read":[{"activity":"read-record","recipient":"source","purpose":"read",
            "inputs":{"id":reference},"origins":{"id":{"start":true,"group":"start","field":"id"}},
            "outputs":{"status":{"type":"code","basis":"confirmed","codes":["found"]},
                "applicant":reference,"filing":reference,"binding":text,
                "given":text,"family":text,"birth":{"type":"date","basis":"confirmed"}},
            "recovery":recovery}]}});
    let verifier = json!({"apiVersion":"id.registrystack.org/formats/flow/provider/v1alpha2",
        "kind":"FlowProvider","provider":"evidence.authority","version":"1",
        "operations":{"check":[{"activity":"check-evidence","recipient":"authority",
            "purpose":"fixture-eligibility","settings":{"profile":"reviewed"},"inputs":{},"origins":{},
            "evidence":site["selection"],"recovery":recovery,
            "requires":[{"group":"record","provider":"breg.source","operation":"read","field":"filing"},
                {"group":"record","provider":"breg.source","operation":"read","field":"applicant"}],
            "outputs":{"status":{"type":"code","basis":"confirmed","codes":["verified","not-established"]},
                "answer":{"type":"boolean","basis":"confirmed","on":["verified"]},
                "verifiedAt":{"type":"instant","basis":"confirmed","on":["verified"]},
                "usableUntil":{"type":"instant","basis":"confirmed","on":["verified"]}}}]}});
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
    .plan
}

fn make_request(f: &Value) -> Invocation {
    let id = Uuid::new_v4();
    let run = Uuid::new_v4();
    let selector = "synthetic-enrolled";
    let facts = json!({"subjectBinding":f["subject"],"given":selector,"family":selector,"birth":"2000-01-01"});
    let mut document = facts.clone();
    document["recordId"] = json!(id);
    document["revision"] = json!(4);
    let applicant = json!({"issuer":"https://identity.invalid","principalClaim":"sub","subject":"private-applicant"});
    let submission = json!({"initiator":applicant,"firstSubmittedAt":"2025-01-01T00:00:00Z",
        "subject":{"source":"source","type":"request","id":id,"version":"4","digest":digest(&document).unwrap()}});
    let filing = digest(&submission).unwrap();
    let source = Occurrence {
        run: run.to_string(),
        scope: vec![],
        step: "load".into(),
    };
    let consumer = Occurrence {
        step: "check".into(),
        ..source.clone()
    };
    let prior = json!({"operation":"book.read","operationKey":source.effect("site","test","book.read","breg.source","business").unwrap(),
        "procedure":"service","occurrence":source,
        "output":{"filing":filing,"applicant":digest(&applicant).unwrap(),"binding":f["subject"],
           "given":selector,"family":selector,"birth":"2000-01-01","status":"found"},
        "evidence":{"recordId":id,"recordType":"request","source":"source","revision":4,
            "historical":false,"facts":facts,"submission":submission,
            "filingDigest":digest(&json!("approved-filing")).unwrap(),
            "selection":{"binding":"subjectBinding","given":"given","family":"family","birth":"birth"}}});
    Invocation {
        run,
        step: "check".into(),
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
        call: json!({"step":"check","operation":"verifier.check","profile":"reviewed","values":{}}),
        protected: json!({"process":"service","procedure":"service","step":"check",
          "occurrence":consumer,"roles":{"record":"load.filing"},"steps":{"load":prior}}),
        deadline_seconds: None,
    }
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
    let source = Source::resolve(&cfg, &p, process, step).unwrap();
    let request = make_request(&f);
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
    let process = &p.processes["service"];
    let step = &process.steps["check"];
    let operation = p.operation(step).unwrap();
    let token = Arc::new(StaticToken::new(f["token"].as_str().unwrap()).unwrap());
    let binding = binding();
    let connections = BTreeMap::<String, Connection>::new();
    let build = |site: &Value| {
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
                resolver: Arc::new(
                    SecretResolver::new([SecretProvider::File], path.parent().unwrap()).unwrap(),
                ),
                connections: &connections,
            },
        )
    };
    let owner = build(&site).unwrap();
    let mut request = make_request(&f);
    owner.preflight().await.unwrap();
    owner.access(&request).await.unwrap();
    request.protected["prepared"] = owner.prepare(&request).await.unwrap().unwrap();
    for mode in [Mode::Lookup, Mode::Close, Mode::ResumeUpload] {
        assert!(matches!(
            owner.observe(&request, mode, None).await,
            Observation::Invalid
        ));
    }
    let mut changed = request.clone();
    changed.operation_key = digest(&json!("other")).unwrap();
    assert!(!owner.permits(&changed).await);
    changed = request.clone();
    changed.call["values"]["subject"] = json!("proposed");
    assert!(!owner.permits(&changed).await);
    let mut stale = site.clone();
    stale["questionDigest"] = json!(digest(&json!("changed")).unwrap());
    assert!(build(&stale).unwrap().preflight().await.is_err());
    let case = std::env::var("FLOW_EVIDENCE_CASE").unwrap();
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
        "walletPayload",
        "proofBytes",
    ] {
        assert!(!output.to_string().contains(marker) && !evidence.to_string().contains(marker));
    }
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
    let mut wrong = f.clone();
    wrong["subject"] = json!(format!("urn:evidence:subject:v1_{}", "A".repeat(43)));
    let mut wrong = make_request(&wrong);
    wrong.protected["prepared"] = owner.prepare(&wrong).await.unwrap().unwrap();
    assert!(matches!(
        owner.observe(&wrong, Mode::Dispatch, None).await,
        Observation::Invalid
    ));
}
