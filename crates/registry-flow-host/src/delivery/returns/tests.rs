// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_review_protocol::{work_submission_digest, ReviewWorkSubmission};
use uuid::Uuid;

fn config() -> (Value, Value) {
    let conf = json!({"type":"message","transport":"sms-reports","directory":{
        "entriesRef":"secret:file/readers","entriesDigest":digest(&"readers").unwrap()},
        "data":{"instructions":"reason"}});
    let op = json!({
        "activity":"send-message","recipient":"initiator","purpose":"correction",
        "settings":{"sender":"counter","template":"corrections","version":"1",
            "locale":"en","selector":"initiator","evidence":"delivered"},
        "inputs":{"application":{"type":"reference","basis":"confirmed"},
            "reason":{"type":"string","basis":"confirmed","optional":false,"maximumLength":128}},
        "origins":{"application":{"provider":"breg.stock","operation":"read","group":"filing","field":"order"},
            "reason":{"provider":"casework.stock","operation":"review","group":"returned","field":"publicReason"}},
        "outputs":{"message":{"type":"reference","basis":"confirmed"},
            "status":{"type":"code","basis":"confirmed","codes":["delivered","failed","cancelled","delivery-expired"]}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":600,"evidenceSeconds":86400}
    });
    (conf, op)
}

#[test]
fn delivery_capability_requires_the_independent_official_recipient_and_public_projection() {
    let (conf, op) = config();
    let check = |conf: Value, op: Value| {
        check_message(
            &serde_json::from_value(conf).unwrap(),
            &serde_json::from_value(op).unwrap(),
        )
    };
    check(conf.clone(), op.clone()).unwrap();
    let mut kept = op.clone();
    kept["recovery"]["protection"] = json!("business-key");
    for attempts in [1, 10] {
        kept["recovery"]["maximumAttempts"] = json!(attempts);
        check(conf.clone(), kept.clone()).unwrap();
    }
    for (path, value) in [
        ("/purpose", json!("internal")),
        ("/recipient", json!("delegate")),
        ("/settings/evidence", json!("accepted")),
        ("/settings/selector", json!("agent")),
        ("/inputs/reason/optional", json!(true)),
        ("/origins/reason/field", json!("reviewerNote")),
        ("/origins/reason/group", json!("filing")),
        ("/recovery/maximumAttempts", json!(2)),
    ] {
        let mut bad = op.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(check(conf.clone(), bad).is_err(), "{path}");
    }
    for (path, value) in [
        ("/transport", json!("sms")),
        ("/data", json!({"instructions":"application"})),
        ("/data", json!({"instructions":"reason","copy":"reason"})),
    ] {
        let mut bad = conf.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(check(bad, op.clone()).is_err(), "{path}");
    }
}

fn proof() -> (Correction, Invocation, Value) {
    let run = Uuid::new_v4();
    let record = Uuid::new_v4();
    let work = Uuid::new_v4();
    let policy = json!({"id":"review","version":"1","digest":digest(&"review").unwrap()});
    let initiator =
        json!({"issuer":"https://id.example.test","principalClaim":"sub","subject":"worker"});
    let first = "2026-03-14T08:30:00Z";
    let facts = json!({"area":"east"});
    let subject = json!({"source":"stock","type":"order","id":record,"version":"2",
        "digest":crate::register::subject_digest(&record.to_string(),2,&facts).unwrap()});
    let submitted = json!({"subject":subject,"initiator":initiator,"firstSubmittedAt":first});
    let key = digest(&"original").unwrap();
    let body:ReviewWorkSubmission=serde_json::from_value(json!({
        "workId":work, "request":{"policy":policy,"subject":subject,"requesterReference":key,
          "firstSubmittedAt":first,"initiator":initiator,"work":{"procedure":"stock","step":"review","round":1},
          "context":{"mode":"submitted","snapshot":{"display":facts,"returnReview":{"version":1}}}}
    })).unwrap();
    let reviewed = work_submission_digest("flow", "stock", &body).unwrap();
    let request_id = Uuid::new_v4();
    let public = "Correct the order.";
    let result = json!({"resultId":Uuid::new_v4(),"requestId":request_id,
        "policy":policy,"subject":subject,"submissionDigest":reviewed,
        "completedAt":"2026-03-15T10:01:00Z","availableUntil":"2026-03-18T10:00:00Z",
        "status":"changes-requested","outcome":"revise","publicReason":public,
        "result":{"version":1,"corrections":[{"code":"area","instruction":"Confirm the area.","example":"East"},
            {"code":"day","instruction":"Choose another day."}]}});
    let prior = json!({"operation":"offices.check","operationKey":key,"procedure":"stock",
        "workId":work,"round":1,"requesterReference":key,"returnReview":{"version":1},
        "occurrence":{"run":run,"step":"review","scope":[]},
        "output":{"status":"changes-requested","publicReason":public,"outcome":"revise","completedAt":result["completedAt"]},
        "acceptance":{"binding":{"receipt":{"accepted":{"requestId":request_id,"policy":policy,
            "subject":subject,"submissionDigest":reviewed},"createdAt":"2026-03-15T10:00:00Z",
            "recoveryDeadline":"2026-03-18T10:00:00Z"}}},
        "evidence":{"request":body,"result":result}});
    let load = json!({"operation":"inventory.read","operationKey":digest(&"read").unwrap(),"procedure":"stock",
        "occurrence":{"run":run,"step":"load","scope":[]},
        "output":{"order":record,"actor":digest(&initiator).unwrap()},
        "evidence":{"submission":submitted,"identity":"order","source":"stock",
          "recordId":record,"recordType":"order","revision":2,"facts":facts,
          "filingDigest":digest(&"system-fields").unwrap()}});
    let producer = json!({"eventId":"first","source":"urn:stock","objectType":"order","revision":2,
        "reference":"opaque","schema":"v1","eventType":"submitted","predecessor":"firstSubmission",
        "digest":digest(&"signed").unwrap()});
    let r = Invocation {
        run,
        step: "notify".into(),
        operation: "notices.deliver".into(),
        operation_key: digest(&"notify").unwrap(),
        destination: "messages".into(),
        audience: "urn:messages".into(),
        service_role: "stock".into(),
        binding_revision: digest(&"installation").unwrap(),
        deadline_seconds: None,
        call: json!({"values":{"application":record,"reason":public}}),
        protected: json!({"process":"stock","procedure":"stock","root":"stock","producer":producer,
            "occurrence":{"run":run,"step":"notify","scope":[]},
            "roles":{"filing":"load.order","returned":"review.publicReason"},
            "steps":{"load":load,"review":prior}}),
    };
    let source = |role: &str, step: &str, operation: &str, port: &str, field: &str| Source {
        role: role.into(),
        step: step.into(),
        operation: operation.into(),
        required_fields: BTreeSet::new(),
        fields: BTreeMap::from([(port.to_owned(), field.to_owned())]),
    };
    let notice = Correction {
        filing: source("filing", "load", "inventory.read", "application", "order"),
        decision: source(
            "returned",
            "review",
            "offices.check",
            "reason",
            "publicReason",
        ),
        initiator: "actor".into(),
        policy: serde_json::from_value(policy).unwrap(),
    };
    let entry = json!({"process":"stock","source":"urn:stock","objectType":"order",
        "application":record,"selector":"initiator","recipient":"worker","address":{"phone":"+12025550129"}});
    (notice, r, entry)
}

fn send(notice: &Correction, r: &Invocation, rows: Value) -> Result<Value> {
    let recipient = directory::select(
        rows,
        "stock",
        &r.protected["producer"],
        text(&r.call["values"], "application")?,
        "initiator",
    )?;
    notice.project(r, &recipient)
}

#[test]
fn only_public_corrections_in_owner_order_reach_one_verified_initiator() {
    let (notice, r, entry) = proof();
    assert_eq!(
        send(&notice, &r, json!([entry])).unwrap(),
        json!({"instructions":"Correct the order. Confirm the area. East Choose another day."})
    );
    assert!(send(&notice, &r, json!([entry, entry])).is_err());
    for name in [
        "recipient",
        "selector",
        "application",
        "source",
        "objectType",
    ] {
        let mut other = entry.clone();
        other[name] = json!("other");
        assert!(send(&notice, &r, json!([other])).is_err(), "{name}");
    }
}

#[test]
fn stale_or_ambiguous_evidence_is_never_an_instruction() {
    let (notice, r, entry) = proof();
    for path in [
        "/roles/filing",
        "/roles/returned",
        "/steps/review/operation",
        "/steps/review/returnReview",
        "/steps/review/requesterReference",
        "/steps/review/workId",
        "/steps/review/output/publicReason",
        "/steps/review/output/status",
        "/steps/review/evidence/result/status",
        "/steps/review/evidence/result/publicReason",
        "/steps/review/evidence/result/requestId",
        "/steps/review/evidence/result/submissionDigest",
        "/steps/review/acceptance/binding/receipt/accepted/policy/id",
        "/steps/load/output/actor",
        "/steps/load/evidence/submission/initiator/subject",
        "/steps/load/evidence/submission/initiator/issuer",
        "/steps/load/evidence/submission/firstSubmittedAt",
        "/steps/load/evidence/submission/subject/version",
        "/steps/load/evidence/recordId",
        "/steps/load/evidence/facts/area",
        "/producer/revision",
        "/producer/predecessor",
    ] {
        let mut bad = r.clone();
        *bad.protected.pointer_mut(path).unwrap() = json!("foreign");
        assert!(send(&notice, &bad, json!([entry])).is_err(), "{path}");
    }
    for (field, value) in [
        ("privateReason", json!("staff only")),
        ("code", json!("day")),
        ("example", Value::Null),
    ] {
        let mut bad = r.clone();
        bad.protected["steps"]["review"]["evidence"]["result"]["result"]["corrections"][0][field] =
            value;
        assert!(send(&notice, &bad, json!([entry])).is_err(), "{field}");
    }
}

#[test]
fn settlement_notice_requires_two_confirmed_fields_from_one_handle() {
    let (mut config, mut op) = config();
    config["data"] = json!({"revision":"revision"});
    op["purpose"] = json!("review");
    op["recipient"] = json!("resident");
    op["settings"]["selector"] = json!("resident");
    op["inputs"] = json!({"application":{"type":"reference","basis":"confirmed"},
        "revision":{"type":"integer","basis":"confirmed","minimum":1,"maximum":9007199254740991_i64}});
    op["origins"] = json!({"application":{"provider":"breg.stock","operation":"wait","group":"same","field":"proposalId"},
        "revision":{"provider":"breg.stock","operation":"wait","group":"same","field":"revision"}});
    let cfg = serde_json::from_value(config).unwrap();
    let check = |op: Value| check_message(&cfg, &serde_json::from_value(op).unwrap());
    check(op.clone()).unwrap();
    let mut kept = op.clone();
    kept["recovery"]["protection"] = json!("business-key");
    kept["recovery"]["maximumAttempts"] = json!(3);
    check(kept).unwrap();
    for (path, value) in [
        ("/origins/revision/group", json!("other")),
        ("/origins/application/field", json!("id")),
        ("/origins/revision/operation", json!("another")),
        ("/settings/selector", json!("applicant")),
        ("/recovery/maximumAttempts", json!(2)),
    ] {
        let mut other = op.clone();
        *other.pointer_mut(path).unwrap() = value;
        assert!(check(other).is_err());
    }
}
