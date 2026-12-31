// SPDX-License-Identifier: Apache-2.0
//! The office owns correction eligibility. The worker remembers a single
//! original result and reserves its successor without disclosing either.
use super::*;
use crate::admission::{Predecessor, VerifiedEvent};
use registry_flow_core::{Activity, Operation};

pub(crate) fn selected(operation: &Operation) -> bool {
    // Only a filed record can come back corrected. In a case of the run itself
    // the author draws where a returned request goes.
    operation.activity == Activity::RequestDecision
        && operation.initiator.is_some()
        && operation.outputs.get("status").is_some_and(|field| {
            field
                .codes
                .iter()
                .any(|c| c.as_str() == "changes-requested")
        })
}

// Legacy frozen requests retained the release inline. Check either
// representation only for fresh dispatch, never for a lookup or closure.
pub(super) fn expired(req: &Invocation, now: DateTime<Utc>) -> bool {
    let Some(prior) = req.protected.get("returnPredecessor") else {
        return false;
    };
    let until = prior
        .get("availableUntil")
        .unwrap_or(&prior["evidence"]["result"]["availableUntil"]);
    over(until, now)
}

/// Whether the time for the correction is over. A time that cannot be read is.
pub(crate) fn over(until: &Value, now: DateTime<Utc>) -> bool {
    !serde_json::from_value::<DateTime<Utc>>(until.clone()).is_ok_and(|at| at > now)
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
    claim(tx, run, &cases.into_iter().collect::<Vec<_>>(), revision).await
}

async fn claim(tx: &Transaction<'_>, run: Uuid, keys: &[String], revision: i64) -> Result<()> {
    let rows = tx
        .query(
            "SELECT o.*
        FROM flow_review_returns o
        JOIN flow_effects e USING(run_id,step)
        JOIN flow_runs prior USING(run_id)
        JOIN flow_packages old ON old.activation_id=prior.activation_id
        JOIN flow_retention p ON p.activation_id=old.activation_id
        JOIN flow_runs next ON next.run_id=$3
        JOIN flow_packages current_package ON current_package.activation_id=next.activation_id
        WHERE (old.institution,old.project)=(current_package.institution,current_package.project)
          AND o.case_key=ANY($1) AND o.revision=$2 AND o.successor IS NULL
          AND e.phase='confirmed'
          AND o.proof IS NOT NULL AND o.available_until>clock_timestamp()
          AND (prior.ended_at IS NULL OR greatest(prior.ended_at,prior.checked_at)
               +p.history_seconds*interval '1 second'>clock_timestamp())
        ORDER BY o.case_key FOR UPDATE OF o",
            &[&keys, &revision, &run],
        )
        .await?;
    let [row] = rows.as_slice() else {
        return Err(Error::Conflict);
    };
    let old: Uuid = row.get("run_id");
    let step: &str = row.get("step");
    checked_proof(row)?;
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

fn proof_digest(case: &str, revision: i64, run: Uuid, step: &str, proof: &Value) -> Result<String> {
    digest(&json!([case, revision, run, step, proof]))
}

fn checked_proof(row: &Row) -> Result<Value> {
    let proof: Value = row
        .get::<_, Option<Value>>("proof")
        .ok_or(Error::Conflict)?;
    let until: DateTime<Utc> = serde_json::from_value(proof["availableUntil"].clone())?;
    if Some(until.timestamp_micros())
        != row
            .get::<_, Option<DateTime<Utc>>>("available_until")
            .map(|t| t.timestamp_micros())
        || proof_digest(
            row.get("case_key"),
            row.get("revision"),
            row.get("run_id"),
            row.get("step"),
            &proof,
        )? != row.get::<_, String>("proof_digest")
    {
        return Err(Error::Conflict);
    }
    Ok(proof)
}

// The original host checked the submission digest against the complete
// body at settlement. Retain the accepted binding and a fingerprint of
// the exact release for an authorized owner lookup, never its contents.
fn projection(
    req: &Invocation,
    receipt: &Value,
    evidence: &Value,
) -> Result<(Value, DateTime<Utc>)> {
    let protected = &req.protected;
    let work = &evidence["request"];
    let body = &work["request"];
    let result = &evidence["result"];
    let accepted = &receipt["accepted"];
    if result["status"] != "changes-requested"
        || !result["resultId"].is_string()
        || !protected["initiator"].is_string()
        || !body["firstSubmittedAt"].is_string()
        || body["work"]["procedure"] != protected["procedure"]
        || body["work"]["step"] != protected["occurrence"]["step"]
        || body["work"]["round"] != protected["round"]
        || body["requesterReference"] != protected["requesterReference"]
        || body["context"]["snapshot"]["returnReview"] != protected["returnReview"]
        || work["workId"] != protected["workId"]
        || body["subject"] != accepted["subject"]
        || body["policy"] != accepted["policy"]
        || ["requestId", "subject", "policy", "submissionDigest"]
            .iter()
            .any(|k| accepted[*k].is_null() || accepted[*k] != result[*k])
    {
        return Err(Error::Invalid);
    }
    let until: DateTime<Utc> = serde_json::from_value(result["availableUntil"].clone())?;
    let bytes = registry_platform_canonical_json::canonicalize_json(result)
        .map_err(Error::invalid_canonical_input)?;
    Ok((
        json!({
            "operationKey":req.operation_key, "workId":work["workId"],
            "requesterReference":body["requesterReference"], "work":body["work"],
            "firstSubmittedAt":body["firstSubmittedAt"], "initiatorDigest":protected["initiator"],
            "receipt":receipt, "resultId":result["resultId"],
            "resultDigest":registry_platform_config::sha256_uri(&bytes), "availableUntil":until
        }),
        until,
    ))
}

// Upgrade only intact, confirmed evidence while all writers are stopped.
// The operator plan identifies missing proofs without guessing their contents.
pub(crate) async fn backfill(tx: &Transaction<'_>) -> Result<()> {
    let portal = tx
        .bind(
            "SELECT o.case_key,o.revision,o.proof_digest,e.* FROM flow_review_returns o
         JOIN flow_effects e USING(run_id,step) JOIN flow_runs r USING(run_id)
         WHERE o.successor_step IS NULL AND r.payload_erased_at IS NULL AND e.phase='confirmed'",
            &[],
        )
        .await?;
    loop {
        let rows = tx.query_portal(&portal, 16).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let id: Uuid = row.get("run_id");
            let Ok(req) = checked_request(&row, id) else {
                continue;
            };
            let Ok(event) =
                serde_json::from_value::<VerifiedEvent>(req.protected["producer"].clone())
            else {
                continue;
            };
            let (Some(procedure), Some(policy)) = (
                req.protected["procedure"].as_str(),
                req.call["policy"].as_str(),
            ) else {
                continue;
            };
            if event.revision != row.get::<_, i64>("revision")
                || case(&event, procedure, policy) != Ok(row.get("case_key"))
            {
                continue;
            }
            let evidence: Value = row.get("evidence");
            if return_digest(row.get("request_digest"), &evidence)?
                != row.get::<_, String>("proof_digest")
            {
                continue;
            }
            let Some(saved) = row.get::<_, Option<Value>>("acceptance") else {
                continue;
            };
            let Ok((proof, until)) = projection(&req, &saved["binding"]["receipt"], &evidence)
            else {
                continue;
            };
            let hash = proof_digest(
                row.get("case_key"),
                row.get("revision"),
                id,
                &req.step,
                &proof,
            )?;
            tx.execute(
                "UPDATE flow_review_returns SET proof=$3,proof_digest=$4,available_until=$5
                        WHERE run_id=$1 AND step=$2",
                &[&id, &req.step, &proof, &hash, &until],
            )
            .await?;
        }
    }
    Ok(())
}

pub(crate) async fn unavailable(db: &Database, package: &Package) -> Result<Vec<Uuid>> {
    let rows = db
        .client()
        .await?
        .query(
            "SELECT DISTINCT o.run_id FROM flow_review_returns o
        JOIN flow_runs r ON r.run_id=o.run_id
        JOIN flow_packages p ON p.activation_id=r.activation_id
        LEFT JOIN flow_runs next ON next.run_id=o.successor
        WHERE p.institution=$1 AND p.project=$2 AND o.successor_step IS NULL
          AND next.ended_at IS NULL AND (o.available_until IS NULL
            OR (o.proof IS NULL AND o.available_until>clock_timestamp())
            OR (o.successor IS NOT NULL AND o.available_until<=clock_timestamp()))
        ORDER BY o.run_id",
            &[&package.institution, &package.project],
        )
        .await?;
    Ok(rows.iter().map(|r| r.get("run_id")).collect())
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
    acceptance: Option<&Acceptance>,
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
    let receipt = &acceptance.ok_or(Error::Invalid)?.binding["receipt"];
    let (proof, until) = projection(req, receipt, evidence)?;
    let hash = proof_digest(&key, event.revision, req.run, &req.step, &proof)?;
    tx.execute(
        "INSERT INTO flow_review_returns(case_key,revision,run_id,step,proof_digest,proof,available_until)
        VALUES($1,$2,$3,$4,$5,$6,$7)",
        &[&key, &event.revision, &req.run, &req.step, &hash,&proof,&until],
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
        AND proof IS NOT NULL AND available_until>clock_timestamp()
        RETURNING *",
            &[&run, &key, &revision, &step],
        )
        .await?
        .ok_or(Error::Missing)?;
    let proof = checked_proof(&row).map_err(|_unusable_proof| Error::Missing)?;
    carry(protected, proof, revision).map_err(|_wrong_predecessor| Error::Missing)
}

fn carry(next: &mut Value, prior: Value, revision: i64) -> Result<()> {
    let accepted = &prior["receipt"]["accepted"];
    let round: u32 = serde_json::from_value(prior["work"]["round"].clone())?;
    if round == 0
        || !prior["requesterReference"].is_string()
        || !prior["resultId"].is_string()
        || !prior["resultDigest"].is_string()
        || prior["work"]["procedure"] != next["procedure"]
        || accepted["subject"]["version"].as_str() != Some(revision.to_string().as_str())
    {
        return Err(Error::Invalid);
    }
    next["round"] = json!(round.checked_add(1).ok_or(Error::Invalid)?);
    next["workId"] = prior["workId"].clone();
    next["requesterReference"] = prior["requesterReference"].clone();
    next["returnReview"] = json!({"version":1,"previous":{"requestId":accepted["requestId"],
        "resultId":prior["resultId"],"submissionDigest":accepted["submissionDigest"],"subject":accepted["subject"]}});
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
        let prior = lookup();
        let mut next = json!({"procedure":"change","occurrence":{"step":"renamed"}});
        carry(&mut next, prior.clone(), 7).unwrap();
        assert_eq!(next["round"], 2);
        assert_eq!(next["workId"], prior["workId"]);
        assert_eq!(next["requesterReference"], "first");
        assert_eq!(
            next["returnReview"]["previous"]["resultId"],
            prior["resultId"]
        );
        assert_eq!(next["returnPredecessor"]["work"]["step"], "before");
        assert!(next["returnReview"]["previous"].get("evidence").is_none());
    }

    fn lookup() -> Value {
        let prior = proof();
        let result = &prior["evidence"]["result"];
        json!({
            "operationKey":"first","workId":prior["workId"],"requesterReference":"first",
            "work":{"procedure":"change","step":"before","round":1},
            "receipt":{"accepted":{"requestId":result["requestId"],"subject":result["subject"],
                "submissionDigest":result["submissionDigest"]}},
            "resultId":result["resultId"], "resultDigest":"digest",
            "initiatorDigest":"digest","firstSubmittedAt":"2026-03-01T10:00:00Z",
            "availableUntil":"2026-04-01T10:00:00Z"
        })
    }

    #[test]
    fn erased_predecessor_supplies_only_a_casework_lookup() {
        let projection = lookup();
        let mut next = json!({"procedure":"change","occurrence":{"step":"renamed"}});
        carry(&mut next, projection.clone(), 7).unwrap();
        assert_eq!(next["round"], 2);
        assert_eq!(
            next["returnReview"]["previous"]["resultId"],
            projection["resultId"]
        );
        assert_eq!(next["returnPredecessor"], projection);
        assert!(carry(&mut next, projection, 8).is_err());
    }

    #[test]
    fn never_turn_a_missing_or_wrong_predecessor_into_a_new_review() {
        for (path, bad) in [
            ("/work/procedure", json!("different")),
            ("/work/round", json!(u32::MAX)),
            ("/resultId", Value::Null),
            ("/receipt/accepted/subject/version", json!("5")),
            ("/receipt/accepted/subject/version", json!(7)),
            ("/receipt/accepted/subject/version", json!("07")),
            ("/receipt", Value::Null),
            ("/requesterReference", Value::Null),
        ] {
            let mut prior = lookup();
            *prior.pointer_mut(path).unwrap() = bad;
            let mut next = json!({"procedure":"change"});
            assert!(carry(&mut next, prior, 7).is_err(), "{path}");
        }
    }

    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn migrate_verified_returns_and_fence_expired_or_competing_claims() -> Result<()> {
        let url = std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated local test database");
        let db = Database::local(&url).await?;
        db.migrate().await?;
        let mut client = db.client().await?;
        let tx = client.transaction().await?;
        let activation = Uuid::new_v4();
        tx.execute(
            "INSERT INTO flow_activations
                (activation_id,apply_order,package_digest,database_id,plan_kind,applied_at,
                 backup_references,role_mode,posture,runtime_role)
             VALUES ($1,1,'example','test','example',now(),'{}','test','local','test')",
            &[&activation],
        )
        .await?;
        tx.execute(
            "INSERT INTO flow_packages
                (activation_id,institution,project,version,binding_revision,package,bindings,closed)
             VALUES ($1,'test','records','1','binding','example','{}',true)",
            &[&activation],
        )
        .await?;
        tx.execute(
            "INSERT INTO flow_retention VALUES ($1,60,3600,3600,3600)",
            &[&activation],
        )
        .await?;
        let (old, next, other) = (Uuid::new_v4(), Uuid::new_v4(), Uuid::new_v4());
        for id in [old, next, other] {
            tx.execute(
                "INSERT INTO flow_runs
                    (run_id,admission_key,request_digest,input_digest,admission_receipt,
                     activation_id,trigger_id,source_key,input,engine_version,interpreter_version)
                 VALUES ($1,$2,'request','input',gen_random_uuid(),$3,'filing','origin','{}',$4,$5)",
                &[&id,&id.to_string(),&activation,&ENGINE_VERSION,&INTERPRETER_VERSION_V2],
            ).await?;
        }
        let mut prior = proof();
        prior["producer"] = json!({"eventType":"record.updated","source":"origin","eventId":"event",
            "schema":"v1","objectType":"item","reference":"opaque","revision":7,"digest":"digest"});
        let key = case(
            &serde_json::from_value(prior["producer"].clone())?,
            "change",
            "policy",
        )?;
        prior["initiator"] = json!("initiator-digest");
        let mut evidence = prior["evidence"].take();
        let result = &mut evidence["result"];
        result["policy"] = json!({"id":"policy"});
        result["availableUntil"] = json!(Utc::now() + chrono::Duration::days(1));
        result["result"] = json!({"instruction":"erase-me"});
        let mut accepted = result.clone();
        for field in ["status", "resultId", "result", "availableUntil"] {
            accepted.as_object_mut().unwrap().remove(field);
        }
        let receipt = json!({"binding":{"receipt":{"accepted":accepted}}});
        evidence["request"] = json!({"workId":prior["workId"], "request":{
            "work":{"procedure":"change","step":"before","round":1},"requesterReference":"first",
            "subject":accepted["subject"],"policy":accepted["policy"],
            "context":{"snapshot":{"display":"erase-me","returnReview":{"version":1}}},
            "firstSubmittedAt":"2026-03-01T10:00:00Z"}});
        let request = json!({"run":old,"step":"before","operationKey":"first","operation":"office",
            "destination":"office","audience":"review","serviceRole":"worker","bindingRevision":"one",
            "call":{"policy":"policy"},"protected":prior,"deadlineSeconds":null});
        let hash = digest(&request)?;
        tx.execute(
            "INSERT INTO flow_effects
                (run_id,step,operation_key,request_digest,request,kind,phase,recovery_until,
                 occurrence_id,first_handed_at,evidence,acceptance,disposition)
             VALUES ($1,'before','first',$2,$3,'human','confirmed',now(),'before',now(),$4,$5,'committed')",
            &[&old,&hash,&request,&evidence,&receipt],
        ).await?;
        tx.execute(
            "INSERT INTO flow_review_returns(case_key,revision,run_id,step,proof_digest)
             VALUES ($1,7,$2,'before',$3)",
            &[&key, &old, &return_digest(&hash, &evidence)?],
        )
        .await?;
        let keys = [key];
        assert_eq!(claim(&tx, next, &keys, 7).await, Err(Error::Conflict));
        backfill(&tx).await?;
        let row = tx
            .query_one(
                "SELECT proof, available_until FROM flow_review_returns",
                &[],
            )
            .await?;
        let retained: Value = row.get("proof");
        assert!(!retained.to_string().contains("erase-me"));
        let until: DateTime<Utc> = row.get("available_until");
        tx.batch_execute(
            "UPDATE flow_effects SET request='{}',acceptance=NULL,evidence='{}';
             UPDATE flow_review_returns SET available_until=now() - interval '1 second';",
        )
        .await?;
        assert_eq!(claim(&tx, next, &keys, 7).await, Err(Error::Conflict));
        tx.execute(
            "UPDATE flow_review_returns SET available_until=$1",
            &[&until],
        )
        .await?;
        assert_eq!(claim(&tx, next, &keys, 8).await, Err(Error::Conflict));
        claim(&tx, next, &keys, 7).await?;
        assert_eq!(claim(&tx, other, &keys, 7).await, Err(Error::Conflict));
        tx.rollback().await?;
        Ok(())
    }
}
