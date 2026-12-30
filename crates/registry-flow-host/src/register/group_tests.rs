// SPDX-License-Identifier: Apache-2.0
//! Exercise approval attachment with the same committed evidence the installed
//! adapters consume. The register client is never contacted.

use super::*;
use registry_review_protocol::{work_submission_digest, ReviewWorkSubmission};

fn policy() -> Value {
    json!({"id":"extend","version":"2","digest":ContentDigest::for_bytes(b"decision")})
}

fn decision() -> Operation {
    let answer =
        |name| json!({"id":name,"version":"1","digest":ContentDigest::for_bytes(b"policy")});
    serde_json::from_value(json!({
        "activity":"request-decision","recipient":"office","purpose":"renew",
        "settings":{"policy":"extend","version":"2"},"inputs":{},"origins":{},
        "outputs":{"receipt":{"type":"reference","basis":"confirmed"}},
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
          "reconciliationIntervalSeconds":5,"maximumAttempts":1,"retryDelaySeconds":1,
          "windowSeconds":3600,"evidenceSeconds":3600},
        "native":{"project":"office","revision":policy()["digest"],"inputs":{},"outputs":{},"effects":[],
          "answerRoles":{
            "desk":{"policy":answer("inspect"),"procedure":"inspect","step":"ask",
                    "cardinality":"one","outcomes":["pass"]},
            "checks":{"policy":answer("visit"),"procedure":"visit","step":"ask",
                      "cardinality":"each","relationship":"branches","maximumItems":2,
                      "outcomes":["pass"],"revisit":{"outcome":"again","maximumPasses":3}}
          }}
    })).unwrap()
}

fn host() -> Register {
    let revision = ContentDigest::for_bytes(b"register");
    let config: Config = serde_json::from_value(json!({
        "source":"ledger","registryRevision":revision,"action":{
            "name":"alter_term","definitionRevision":ContentDigest::for_bytes(b"action"),
            "inputs":{"itemId":"item","term":"proposed"},
            "targets":{"itemId":{"route":"accounts","recordType":"account","dataset":"data","field":"term"}},
            "effects":{"changed":{"recordType":"account","target":"itemId"}},
            "approval":{
                "authority":"office","producer":"sender","policy":policy(),
                "subject":"filing","receipt":"choice","target":"itemId",
                "request":"decisionId","result":"resultId","submission":"submission",
                "subjectFields":["number","offered"],"contextFields":["number"],"contextInputs":["term"]
            }
        }
    })).unwrap();
    let export = serde_json::from_value(json!({
        "activity":"run-registry-action","recipient":"ledger","purpose":"renew",
        "settings":{"action":"alter_term"},"exclusiveKey":"filing",
        "inputs":{"item":{"type":"reference"},"filing":{"type":"reference"},
                  "choice":{"type":"reference"},"proposed":{"type":"date"}},
        "outputs":{"status":{"type":"code","basis":"confirmed","codes":["committed"]}},
        "origins":{"filing":{"group":"source","field":"filing"},"choice":{"group":"approval","field":"receipt"}},
        "requires":[{"group":"source","field":"filing"}],
        "recovery":{"method":"lookup","protection":"business-key","settlement":"by-key",
        "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":3600,"evidenceSeconds":3600}
    })).unwrap();
    let proof = |step: &str, operation: &str, group: &str, field: &str| Proof {
        step: step.to_owned(),
        operation: operation.to_owned(),
        group: group.to_owned(),
        field: field.to_owned(),
    };
    Register {
        group: config
            .action
            .as_ref()
            .unwrap()
            .approval
            .as_ref()
            .unwrap()
            .group(&decision(), &export)
            .unwrap(),
        config,
        process: "extend".into(),
        step: "apply".into(),
        operation: "books.apply".into(),
        export,
        binding: Binding {
            destination: "ledger".into(),
            audience: "ledger".into(),
            role: "writer".into(),
            kind: registry_flow::Kind::Exclusive,
            owner_expiry: false,
            maximum_attempts: 1,
            retry_delay_seconds: 1,
            attempt_timeout_milliseconds: 1000,
            recovery_seconds: 3600,
            receipt_seconds: 3600,
            business_uniqueness: true,
        },
        profile: "writer".into(),
        client: BaseRegistryClient::new(BaseRegistryClientConfig::new(
            "https://ledger.example.test".parse().unwrap(),
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        ))
        .unwrap(),
        proofs: BTreeMap::from([
            (
                "item".into(),
                proof("load", "books.read", "source", "account"),
            ),
            (
                "filing".into(),
                proof("load", "books.read", "source", "filing"),
            ),
            (
                "choice".into(),
                proof("decide", "desk.review", "approval", "receipt"),
            ),
        ]),
        readers: BTreeMap::new(),
        token: Arc::new(
            registry_platform_httputil::client::StaticToken::new(crate::caller::tokens::FLOW)
                .unwrap(),
        ),
    }
}

#[test]
fn guarded_action_descriptor_uses_only_the_approved_decision_export() {
    let host = host();
    let pin = host
        .config
        .action
        .as_ref()
        .unwrap()
        .approval
        .as_ref()
        .unwrap();
    let plain = json!({"version":1,"authority":"office","policy":policy(),
        "target":"itemId","request":"decisionId","result":"resultId","submission":"submission",
        "subjectFields":["number","offered"],"contextFields":["number"],"contextInputs":["term"],"answers":[]});
    assert_eq!(pin.descriptor(None).unwrap(), digest(&plain).unwrap());
    let mut grouped = plain;
    grouped["answers"] = json!(["checks", "desk"]);
    grouped["answerGroups"] = json!({"checks":{"relationship":"branches","maximumItems":2}});
    assert_eq!(
        pin.descriptor(host.group.as_ref()).unwrap(),
        digest(&grouped).unwrap()
    );
    let mut changed = decision();
    changed.native.as_mut().unwrap().answer_roles = None;
    assert!(pin.group(&changed, &host.export).unwrap().is_none());
    for (field, wrong) in [
        ("/activity", json!("ask-an-office")),
        ("/settings/policy", json!("other")),
        ("/settings/version", json!("3")),
        (
            "/native/revision",
            json!(ContentDigest::for_bytes(b"alternate")),
        ),
        ("/native/answerRoles/checks/cardinality", json!("one")),
    ] {
        let mut wrong_decision = json!(decision());
        *wrong_decision.pointer_mut(field).unwrap() = wrong;
        let op = serde_json::from_value(wrong_decision).unwrap();
        assert!(pin.group(&op, &host.export).is_err(), "{field}");
    }
    let mut action = host.export.clone();
    action.recovery.settlement = None;
    assert!(pin.group(&decision(), &action).is_err());
    let mut extra = host.export.clone();
    extra
        .requires
        .push(serde_json::from_value(json!({"group":"answer","field":"receipt"})).unwrap());
    assert!(pin.group(&decision(), &extra).is_err());
    let mut duplicate = pin.clone();
    duplicate.answers = serde_json::from_value(json!({"desk":"extra"})).unwrap();
    assert!(duplicate.group(&decision(), &host.export).is_err());
}

fn proof() -> Value {
    json!({"workId":Uuid::new_v4(),"round":1,"requestId":Uuid::new_v4(),"resultId":Uuid::new_v4(),
        "submissionDigest":ContentDigest::for_bytes(Uuid::new_v4().as_bytes())})
}

fn snapshot() -> Value {
    json!({"decisionPolicy":policy(),"display":{"number":"R-2","term":"2030-01-02"},
        "work":{"type":"decision","answers":{
            "desk":{"entries":[{"proof":proof()}]},
            "checks":{"relationship":"branches","entries":[
                {"item":{"key":Uuid::from_u128(1),"version":3},"proof":proof()},
                {"item":{"key":Uuid::from_u128(2),"version":1},"proof":proof()}
            ]}
        }}
    })
}

fn invocation(snapshot: Value) -> Invocation {
    let run = Uuid::new_v4();
    let id = Uuid::new_v4().to_string();
    let facts = json!({"number":"R-2","offered":"2030-01-02"});
    let subject = json!({"source":"ledger","type":"account","id":id,"version":"4",
        "digest":read::subject_digest(&id,4,&facts).unwrap()});
    let actor =
        json!({"issuer":"https://issuer.example.test","principalClaim":"sub","subject":"staff-24"});
    let first = "2026-03-14T08:30:00Z";
    let filing = json!({"subject":subject,"initiator":actor,"firstSubmittedAt":first});
    let handle = digest(&filing).unwrap();
    let work: ReviewWorkSubmission = serde_json::from_value(json!({
        "workId":Uuid::new_v4(), "request":{
            "policy":policy(),"requesterReference":"owner-key","subject":subject,"initiator":actor,
            "firstSubmittedAt":first,"work":{"procedure":"extend","step":"decide","round":1},
            "context":{"mode":"submitted","snapshot":snapshot}
        }
    }))
    .unwrap();
    let hash = work_submission_digest("sender", "ledger", &work).unwrap();
    let request_id = Uuid::new_v4();
    let result_id = Uuid::new_v4();
    let created = "2026-03-15T10:00:00Z";
    let until = "2026-03-18T10:00:00Z";
    let receipt = json!({"accepted":{"requestId":request_id,"subject":subject,
        "policy":policy(),"submissionDigest":hash},"createdAt":created,"recoveryDeadline":until});
    let result = json!({"requestId":request_id,"resultId":result_id,"status":"approved",
        "subject":subject,"policy":policy(),"submissionDigest":hash,"outcome":"extend",
        "completedAt":"2026-03-15T10:01:00Z","availableUntil":until});
    let protected = json!({"process":"extend","roles":{"source":"load.account","approval":"decide.receipt"},
        "steps":{
            "load":{"operation":"books.read","output":{"account":id,"filing":handle},
                "evidence":{"recordId":id,"recordType":"account","revision":4,"facts":facts,"submission":filing}},
            "decide":{"operation":"desk.review","output":{"receipt":result_id},
                "workId":work.work_id,"round":1,"procedure":"extend","operationKey":"owner-key",
                "occurrence":{"run":run,"step":"decide","scope":[]},
                "acceptance":{"binding":{"receipt":receipt},"createdAt":created,"availableUntil":until},
                "evidence":{"request":work,"result":result}}
        }
    });
    Invocation {
        run,
        step: "apply".into(),
        operation: "books.apply".into(),
        operation_key: "apply-key".into(),
        destination: "ledger".into(),
        audience: "ledger".into(),
        service_role: "writer".into(),
        binding_revision: "checked".into(),
        call: json!({"step":"apply","operation":"books.apply","action":"alter_term",
            "values":{"choice":result_id,"item":id,"filing":handle,"proposed":"2030-01-02"}}),
        protected,
        deadline_seconds: None,
    }
}

fn attach(host: &Register, request: &Invocation) -> Result<Value> {
    let approval = host
        .config
        .action
        .as_ref()
        .unwrap()
        .approval
        .as_ref()
        .unwrap();
    let mut inputs =
        json!({"itemId":request.call["values"]["item"],"term":request.call["values"]["proposed"]});
    approval.attach(host, request, inputs.as_object_mut().unwrap())?;
    Ok(inputs)
}

#[test]
fn guarded_action_forwards_the_exact_approved_work_including_every_bound_finding() {
    let host = host();
    let request = invocation(snapshot());
    let inputs = attach(&host, &request).unwrap();
    let evidence = &request.protected["steps"]["decide"]["evidence"];
    assert_eq!(inputs["decisionId"], evidence["result"]["requestId"]);
    assert_eq!(inputs["resultId"], evidence["result"]["resultId"]);
    let forwarded: Value = serde_json::from_str(inputs["submission"].as_str().unwrap()).unwrap();
    assert_eq!(forwarded, evidence["request"]);
    assert_eq!(inputs.as_object().unwrap().len(), 5);
}

#[test]
fn ordinary_and_timed_approvals_remain_valid_only_outside_the_group_contract() {
    use registry_review_protocol::{
        submission_digest, timed_submission_digest, TimedReviewCreateRequest,
    };

    let grouped = host();
    let mut plain = host();
    plain.group = None;
    for timed in [false, true] {
        for is_group in [false, true] {
            let mut invocation = invocation(if is_group {
                snapshot()
            } else {
                snapshot()["display"].clone()
            });
            let prior = &mut invocation.protected["steps"]["decide"];
            for key in ["occurrence", "workId", "round", "operationKey", "procedure"] {
                prior.as_object_mut().unwrap().remove(key);
            }
            let work: ReviewWorkSubmission =
                serde_json::from_value(prior["evidence"]["request"].clone()).unwrap();
            let (envelope, hash) = if timed {
                let timed = TimedReviewCreateRequest {
                    request: work.request,
                    expires_after_seconds: 3600,
                };
                let due = json!("2026-03-15T11:00:00Z");
                prior["acceptance"]["binding"]["receipt"]["dueAt"] = due.clone();
                prior["acceptance"]["dueAt"] = due;
                (
                    json!(timed),
                    timed_submission_digest("sender", "ledger", &timed).unwrap(),
                )
            } else {
                (
                    json!(work.request),
                    submission_digest("sender", "ledger", &work.request).unwrap(),
                )
            };
            prior["evidence"]["request"] = envelope;
            prior["evidence"]["result"]["submissionDigest"] = json!(hash);
            prior["acceptance"]["binding"]["receipt"]["accepted"]["submissionDigest"] = json!(hash);
            assert_eq!(attach(&plain, &invocation).is_ok(), !is_group);
            assert!(attach(&grouped, &invocation).is_err());
        }
    }
}

#[test]
fn receipt_and_work_must_belong_to_the_selected_decision_and_original_filing() {
    let host = host();
    let request = invocation(snapshot());
    for (field, wrong) in [
        ("/steps/decide/workId", json!(Uuid::new_v4())),
        ("/steps/decide/round", json!(2)),
        ("/steps/decide/operationKey", json!("sibling")),
        ("/steps/decide/occurrence/step", json!("sibling")),
        ("/steps/decide/output/receipt", json!(Uuid::new_v4())),
        ("/roles/approval", json!("sibling.receipt")),
        ("/steps/load/evidence/revision", json!(5)),
        ("/steps/load/evidence/facts/number", json!("R-3")),
        ("/steps/decide/acceptance/binding/receipt/accepted/requestId", json!(Uuid::new_v4())),
        ("/steps/decide/evidence/result/status", json!("rejected")),
        ("/steps/decide/evidence/request/request/context/snapshot/work/answers/checks/entries/0/item/version", json!(4)),
    ] {
        let mut changed = request.clone();
        *changed.protected.pointer_mut(field).unwrap() = wrong;
        assert!(attach(&host, &changed).is_err(), "{field}");
    }
}

#[test]
fn even_a_correlated_receipt_cannot_replace_the_group_policy_display_roles_or_bounds() {
    let host = host();
    let original = snapshot();
    let checks = &original["work"]["answers"]["checks"];
    let single = &original["work"]["answers"]["desk"];
    let mut extra = checks["entries"].clone();
    extra.as_array_mut().unwrap().push(json!({
        "item":{"key":Uuid::from_u128(3),"version":1},"proof":proof()
    }));
    for (field, wrong) in [
        ("/decisionPolicy/id", json!("other")),
        ("/decisionPolicy/version", json!("3")),
        (
            "/decisionPolicy/digest",
            json!(ContentDigest::for_bytes(b"other")),
        ),
        ("/display/term", json!("2032-01-02")),
        ("/work", json!({"type":"answer","role":"desk"})),
        ("/work/answers", json!({"checks":checks})),
        (
            "/work/answers",
            json!({"checks":checks,"desk":single,"extra":{"entries":[{"proof":proof()}]}}),
        ),
        ("/work/answers/checks/relationship", json!("other")),
        (
            "/work/answers/checks",
            json!({"entries":[{"proof":proof()}]}),
        ),
        (
            "/work/answers/desk",
            json!({"relationship":"other","entries":[checks["entries"][0]]}),
        ),
        ("/work/answers/checks/entries", extra),
        ("/work/answers/checks/entries", json!([])),
        (
            "/work/answers/checks/entries",
            json!([checks["entries"][1], checks["entries"][0]]),
        ),
        (
            "/work/answers/checks/entries/1/proof",
            single["entries"][0]["proof"].clone(),
        ),
    ] {
        let mut changed = original.clone();
        *changed.pointer_mut(field).unwrap() = wrong;
        assert!(attach(&host, &invocation(changed)).is_err(), "{field}");
    }
    assert!(attach(&host, &invocation(original["display"].clone())).is_err());
}
