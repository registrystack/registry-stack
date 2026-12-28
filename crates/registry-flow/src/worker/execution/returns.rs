// SPDX-License-Identifier: Apache-2.0
//! The office owns correction eligibility. The worker remembers a single
//! original result and reserves its successor without disclosing either.
use super::*;
use crate::admission::{Predecessor, VerifiedEvent};
use registry_flow_core::{Activity, Operation};

pub(super) fn selected(operation: &Operation) -> bool {
    operation.activity == Activity::RequestDecision
        && operation.outputs.get("status").is_some_and(|field| {
            field
                .codes
                .iter()
                .any(|c| c.as_str() == "changes-requested")
        })
}

// Match the legal subject and procedure across step renames. The office
// verifies policy version, submitting principal and the corrected record.
fn case(event: &VerifiedEvent, procedure: &str, policy: &str) -> Result<String> {
    if event.action_id.is_some() || event.revision <= 0 {
        return Err(Error::Conflict);
    }
    digest(&json!([
        "flow.review.return/1",
        event.source,
        event.object_type,
        event.reference,
        procedure,
        policy
    ]))
}

pub(super) async fn admit(
    tx: &Transaction<'_>,
    run: Uuid,
    plan: &registry_flow_core::Plan,
    trigger: &str,
    producer: Option<&Value>,
) -> Result<()> {
    let Some(event) = producer.and_then(|p| p.get("event")) else {
        return Ok(());
    };
    let event: VerifiedEvent = serde_json::from_value(event.clone())?;
    let Predecessor::Revision(revision) = event.predecessor else {
        return Ok(());
    };
    let reachable = plan
        .composition
        .as_ref()
        .map(|c| &c.requirements[trigger].processes);
    let mut cases = BTreeSet::new();
    for p in plan
        .processes
        .values()
        .filter(|p| reachable.map_or(p.id == trigger, |r| r.contains(&p.id)))
    {
        for op in p
            .steps
            .values()
            .filter_map(|s| plan.operation(s))
            .filter(|op| selected(op))
        {
            cases.insert(case(
                &event,
                &p.id,
                op.settings.get("policy").ok_or(Error::Incompatible)?,
            )?);
        }
    }
    if cases.is_empty() {
        return Ok(());
    }
    if revision <= 0 || revision >= event.revision {
        return Err(Error::Conflict);
    }
    let keys = cases.into_iter().collect::<Vec<_>>();
    let rows = tx
        .query(
            "SELECT o.case_key,o.run_id,o.step,o.proof_digest,e.evidence,e.request_digest
        FROM flow_review_returns o
        JOIN flow_effects e USING(run_id,step)
        JOIN flow_runs prior USING(run_id)
        JOIN flow_packages old ON old.activation_id=prior.activation_id
        JOIN flow_runs next ON next.run_id=$3
        JOIN flow_packages current_package ON current_package.activation_id=next.activation_id
        WHERE (old.institution,old.project)=(current_package.institution,current_package.project)
          AND o.case_key=ANY($1) AND o.revision=$2 AND o.successor IS NULL
          AND prior.payload_erased_at IS NULL AND e.phase='confirmed'
        ORDER BY o.case_key FOR UPDATE OF o",
            &[&keys, &revision, &run],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err(Error::Conflict);
    };
    let old: Uuid = row.get("run_id");
    let step: &str = row.get("step");
    let proof = return_digest(row.get("request_digest"), &row.get("evidence"))?;
    if proof != row.get::<_, String>("proof_digest") {
        return Err(Error::Incompatible);
    }
    tx.execute(
        "UPDATE flow_review_returns SET successor=$3 WHERE run_id=$1 AND step=$2",
        &[&old, &step, &run],
    )
    .await?;
    audit(
        tx,
        run,
        "corrected-filing",
        "worker",
        json!({"priorRun":old,"step":step}),
    )
    .await
}

fn return_digest(request_digest: &str, evidence: &Value) -> Result<String> {
    digest(&json!([request_digest, evidence]))
}

// The event reference is an opaque registry correlation, never the Record ID.
// Only the exact filing selected by the installed subject's group supplies that ID.
fn filing_matches(protected: &Value, group: &str, subject: &Value, event: &VerifiedEvent) -> bool {
    let Some([key]) = protected["roles"][group].as_array().map(Vec::as_slice) else {
        return false;
    };
    let Some(key) = key.as_str() else {
        return false;
    };
    let prior = &protected["steps"][key];
    let read = &prior["evidence"];
    event.action_id.is_none()
        && subject["id"].is_string()
        && subject["type"] == event.object_type
        && subject["version"].as_str() == Some(event.revision.to_string().as_str())
        && read["submission"]["subject"] == *subject
        && read["recordId"] == subject["id"]
        && read["source"] == subject["source"]
        && read["recordType"] == subject["type"]
        && read["revision"] == event.revision
        && prior["occurrence"]["run"] == protected["occurrence"]["run"]
}

pub(super) async fn record(
    tx: &Transaction<'_>,
    req: &Invocation,
    op: &Operation,
    evidence: &Value,
) -> Result<()> {
    let event: VerifiedEvent = serde_json::from_value(req.protected["producer"].clone())?;
    let result = &evidence["result"];
    let policy = req.call["policy"].as_str().ok_or(Error::Invalid)?;
    if result["status"] != "changes-requested"
        || result["policy"]["id"] != policy
        || !filing_matches(
            &req.protected,
            op.initiator.as_ref().ok_or(Error::Invalid)?.group.as_str(),
            &result["subject"],
            &event,
        )
    {
        return Err(Error::Invalid);
    }
    let key = case(
        &event,
        req.protected["procedure"].as_str().ok_or(Error::Invalid)?,
        policy,
    )?;
    let proof = return_digest(&digest(&serde_json::to_value(req)?)?, evidence)?;
    tx.execute(
        "INSERT INTO flow_review_returns(case_key,revision,run_id,step,proof_digest)
        VALUES($1,$2,$3,$4,$5)",
        &[&key, &event.revision, &req.run, &req.step, &proof],
    )
    .await?;
    Ok(())
}

pub(super) async fn prepare(
    tx: &Transaction<'_>,
    run: Uuid,
    step: &str,
    op: &Operation,
    operation_key: &str,
    protected: &mut Value,
) -> Result<()> {
    let event: VerifiedEvent = serde_json::from_value(protected["producer"].clone())?;
    let key = case(
        &event,
        protected["procedure"].as_str().ok_or(Error::Invalid)?,
        op.settings.get("policy").ok_or(Error::Invalid)?,
    )?;
    let revision = match event.predecessor {
        Predecessor::FirstSubmission => {
            protected["requesterReference"] = json!(operation_key);
            protected["returnReview"] = json!({"version":1});
            return Ok(());
        }
        Predecessor::Revision(n) => n,
        Predecessor::Absent => return Err(Error::Incompatible),
    };
    let row = tx
        .query_opt(
            "UPDATE flow_review_returns SET successor_step=$4
        WHERE successor=$1 AND case_key=$2 AND revision=$3
        AND (successor_step IS NULL OR successor_step=$4)
        RETURNING run_id,step,proof_digest",
            &[&run, &key, &revision, &step],
        )
        .await?
        .ok_or(Error::Incompatible)?;
    let predecessor: Uuid = row.get("run_id");
    let effect = tx
        .query_one(
            "SELECT * FROM flow_effects WHERE run_id=$1 AND step=$2 AND phase='confirmed'",
            &[&predecessor, &row.get::<_, &str>("step")],
        )
        .await?;
    let original = checked_request(&effect, predecessor)?;
    let evidence: Value = effect.get("evidence");
    if return_digest(effect.get("request_digest"), &evidence)?
        != row.get::<_, String>("proof_digest")
    {
        return Err(Error::Incompatible);
    }
    let p = &original.protected;
    let prior = json!({"operationKey":original.operation_key,"procedure":p["procedure"],"occurrence":p["occurrence"],
        "workId":p["workId"],"round":p["round"],"requesterReference":p["requesterReference"],
        "returnReview":p["returnReview"],"acceptance":effect.get::<_,Option<Value>>("acceptance"),"evidence":evidence});
    carry(protected, prior, revision)
}

fn carry(next: &mut Value, prior: Value, revision: i64) -> Result<()> {
    let result = &prior["evidence"]["result"];
    let round: u32 = serde_json::from_value(prior["round"].clone())?;
    if round == 0
        || !prior["requesterReference"].is_string()
        || !prior["acceptance"].is_object()
        || prior["procedure"] != next["procedure"]
        || result["status"] != "changes-requested"
        || result["subject"]["version"].as_str() != Some(revision.to_string().as_str())
    {
        return Err(Error::Invalid);
    }
    next["round"] = json!(round.checked_add(1).ok_or(Error::Invalid)?);
    next["workId"] = prior["workId"].clone();
    next["requesterReference"] = prior["requesterReference"].clone();
    next["returnReview"] = json!({"version":1,"previous":{"requestId":result["requestId"],
        "resultId":result["resultId"],"submissionDigest":result["submissionDigest"],"subject":result["subject"]}});
    next["returnPredecessor"] = prior;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn proof() -> Value {
        json!({"operationKey":"first","procedure":"change",
            "occurrence":{"step":"before"},"workId":Uuid::from_u128(1),
            "round":1,"returnReview":{"version":1},"requesterReference":"first",
            "acceptance":{"binding":{}},"evidence":{"result":{
                "requestId":Uuid::from_u128(2),"resultId":Uuid::from_u128(3),
                "submissionDigest":"digest","status":"changes-requested",
                "subject":{"version":"7","id":"one","type":"item","source":"register"}}}})
    }

    #[test]
    fn opaque_reference_never_replaces_the_protected_filing_identity() {
        let event: VerifiedEvent = serde_json::from_value(json!({"eventType":"record.updated",
          "source":"origin","eventId":"event","schema":"v1","objectType":"item",
          "reference":"opaque","revision":7,"digest":"digest"}))
        .unwrap();
        let subject = proof()["evidence"]["result"]["subject"].clone();
        let run = Uuid::from_u128(42);
        let protected = json!({"roles":{"filing":["read"]},"occurrence":{"run":run},"steps":{
            "read":{"occurrence":{"run":run},"evidence":{"recordId":"one","recordType":"item",
               "source":"register","revision":7,"submission":{"subject":subject}}}}});
        assert!(filing_matches(&protected, "filing", &subject, &event));
        for (field, value) in [
            ("recordId", json!("opaque")),
            ("revision", json!(8)),
            ("source", json!("foreign")),
            ("submission", Value::Null),
        ] {
            let mut bad = protected.clone();
            bad["steps"]["read"]["evidence"][field] = value;
            assert!(!filing_matches(&bad, "filing", &subject, &event));
        }
    }

    #[test]
    fn successor_keeps_one_exact_result_and_original_identity() {
        let prior = proof();
        let mut next = json!({"procedure":"change","occurrence":{"step":"renamed"}});
        carry(&mut next, prior.clone(), 7).unwrap();
        assert_eq!(next["round"], 2);
        assert_eq!(next["workId"], prior["workId"]);
        assert_eq!(next["requesterReference"], "first");
        assert_eq!(
            next["returnReview"]["previous"]["resultId"],
            prior["evidence"]["result"]["resultId"]
        );
        assert_eq!(next["returnPredecessor"]["occurrence"]["step"], "before");
        assert!(next["returnReview"]["previous"].get("evidence").is_none());
    }

    #[test]
    fn never_turn_a_missing_or_wrong_predecessor_into_a_new_review() {
        for (path, bad) in [
            ("/procedure", json!("different")),
            ("/round", json!(u32::MAX)),
            ("/evidence/result/status", json!("rejected")),
            ("/evidence/result/subject/version", json!("5")),
            ("/evidence/result/subject/version", json!(7)),
            ("/evidence/result/subject/version", json!("07")),
            ("/acceptance", Value::Null),
            ("/requesterReference", Value::Null),
        ] {
            let mut prior = proof();
            *prior.pointer_mut(path).unwrap() = bad;
            let mut next = json!({"procedure":"change"});
            assert!(carry(&mut next, prior, 7).is_err(), "{path}");
        }
    }
}
