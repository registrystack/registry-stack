// SPDX-License-Identifier: Apache-2.0
//! A submitted hook is a hint. Only the authenticated receipt of this exact
//! prepared Submit may associate the submission with its initiating caller.
use super::*;
use registry_flow_core::{proposal::Verb, Activity, Operation};
use registry_platform_yaml::Digest;

pub(crate) enum Correlation {
    None,
    Pending,
    Proven(Admission),
}

pub(crate) fn selected(op: &Operation) -> bool {
    op.activity == Activity::ProposalOperation
        && op
            .proposal
            .as_ref()
            .is_some_and(|p| p.command == Verb::Submit)
}

// One prospective identity per installed subscription, independent of the
// initiating run and caller. A second sender cannot borrow this reservation.
struct Claim {
    correlation: String,
    proof: String,
}

fn correlation(
    source: &str,
    owner: &str,
    action: &str,
    id: &str,
    version: u32,
    purpose: &str,
) -> Result<String> {
    if owner.is_empty()
        || action.is_empty()
        || version == 0
        || purpose.is_empty()
        || !Uuid::parse_str(id).is_ok_and(|v| !v.is_nil() && v.to_string() == id)
    {
        return Err(Error::Invalid);
    }
    digest(&json!([
        "flow.proposal.submitted/1",
        source,
        owner,
        action,
        id,
        version,
        purpose
    ]))
}

fn text(v: &Value) -> Result<&str> {
    v.as_str().filter(|s| !s.is_empty()).ok_or(Error::Invalid)
}

fn ownership(request: &Invocation, proof: &Value) -> Result<String> {
    // Includes the original owner-approved actor, command, scope and key.
    // The host checks these on prepare, dispatch and by-key reconciliation.
    let revision = Digest::new(text(&proof["actionRevision"])?)
        .map_err(|_invalid_action_revision| Error::Invalid)?;
    digest(&json!([request, text(&proof["source"])?, revision]))
}

fn prospective(request: &Invocation, op: &Operation, source: &str) -> Result<Claim> {
    let p = &request.protected;
    let prepared = &p["prepared"];
    let role = op.origins.get("proposalId").ok_or(Error::Invalid)?;
    let [producer] = p["roles"][role.group.as_str()]
        .as_array()
        .ok_or(Error::Invalid)?
        .as_slice()
    else {
        return Err(Error::Invalid);
    };
    let prior = &p["steps"][text(producer)?]["evidence"];
    let values = &request.call["values"];
    let action = op.settings.get("action").ok_or(Error::Invalid)?;
    if !selected(op)
        || role.provider.as_deref() != Some(request.destination.as_str())
        || request.operation_key.is_empty()
        || prepared["prior"] != "draft"
        || ["actor", "scope"]
            .iter()
            .any(|k| Digest::new(prepared[*k].as_str().unwrap_or("")).is_err())
        || prepared["command"].as_str().is_none_or(str::is_empty)
        || prior["action"] != *action
        || request.call["action"] != *action
        || registry_flow_core::proposal::HANDLE
            .iter()
            .any(|k| prior[*k] != values[*k])
        || !values["revision"]
            .as_i64()
            .is_some_and(|v| (1..9_007_199_254_740_991).contains(&v))
    {
        return Err(Error::Invalid);
    }
    Ok(Claim {
        correlation: correlation(
            source,
            &request.destination,
            action,
            text(&values["proposalId"])?,
            serde_json::from_value(values["submissionVersion"].clone())?,
            op.purpose.as_str(),
        )?,
        proof: ownership(request, prior)?,
    })
}

// A valid event and a valid receipt describe the very same owner transition.
// Neither the latest Proposal state nor a later revision can substitute.
fn transition(action: &str, revision: i64, effect: &str) -> Result<String> {
    if !(2..=9_007_199_254_740_991).contains(&revision)
        || Digest::new(action).is_err()
        || Digest::new(effect).is_err()
    {
        return Err(Error::Invalid);
    }
    digest(&json!([action, revision, effect]))
}

fn submitted(event: &VerifiedEvent, owner: &str, purpose: &str) -> Result<Claim> {
    if event.source.is_empty()
        || event.event_type != "proposal.submitted"
        || event.object_type != "proposal"
        || event.digest.is_empty()
        || event.event_id.is_empty()
    {
        return Err(Error::Invalid);
    }
    Ok(Claim {
        correlation: correlation(
            &event.source,
            owner,
            event.action_id.as_deref().ok_or(Error::Invalid)?,
            event
                .reference
                .strip_prefix("/v1/proposals/")
                .ok_or(Error::Invalid)?,
            event.submission_version.ok_or(Error::Invalid)?,
            purpose,
        )?,
        proof: transition(
            event.action_revision.as_deref().ok_or(Error::Invalid)?,
            event.revision,
            event.effect_digest.as_deref().ok_or(Error::Invalid)?,
        )?,
    })
}

fn outcome(
    request: &Invocation,
    proof: &str,
    evidence: &Value,
    output: &Value,
) -> Result<Option<String>> {
    if output == &json!({}) && prevented(evidence, &request.operation_key) {
        return Ok(None);
    }
    if evidence["operationKey"] != request.operation_key
        || evidence["bindingRevision"] != request.binding_revision
        || evidence["action"] != request.call["action"]
        || ownership(request, evidence)? != proof
    {
        return Err(Error::Conflict);
    }
    if matches!(output["status"].as_str(), Some("refused" | "conflict"))
        && evidence["prevented"] == true
        && [
            "state",
            "proposalId",
            "revision",
            "submissionVersion",
            "effectDigest",
        ]
        .iter()
        .all(|key| evidence.get(*key).is_none())
    {
        return Ok(None);
    }
    let prior = &request.call["values"];
    let revision = output["revision"].as_i64().ok_or(Error::Invalid)?;
    if output["status"] != "committed"
        || evidence["state"] != "submitted"
        || evidence.get("prevented").is_some()
        || prior["revision"].as_i64().and_then(|v| v.checked_add(1)) != Some(revision)
        || prior["proposalId"] != output["proposalId"]
        || prior["submissionVersion"] != output["submissionVersion"]
        || registry_flow_core::proposal::HANDLE
            .iter()
            .any(|k| evidence[*k] != output[*k])
    {
        return Err(Error::Conflict);
    }
    transition(
        text(&evidence["actionRevision"])?,
        revision,
        text(&evidence["effectDigest"])?,
    )
    .map(Some)
}

/// Under the original run lock, after owner prepare and before authorizing a send.
pub(super) async fn reserve(
    tx: &Transaction<'_>,
    request: &Invocation,
    op: &Operation,
    source: &str,
) -> Result<()> {
    let claim = prospective(request, op, source)?;
    if tx
        .execute(
            "INSERT INTO flow_proposal_submissions(correlation,run_id,step,proof_digest)
        VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING",
            &[
                &claim.correlation,
                &request.run,
                &request.step,
                &claim.proof,
            ],
        )
        .await?
        != 1
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

/// Same transaction as the authenticated terminal effect. Unknown, lookup
/// miss, denied access and timeout never enter this path or free this slot.
pub(super) async fn record(
    tx: &Transaction<'_>,
    request: &Invocation,
    evidence: &Value,
    output: &Value,
) -> Result<()> {
    let row = tx
        .query_opt(
            "SELECT s.proof_digest,e.first_handed_at IS NULL AS unsent
        FROM flow_proposal_submissions s JOIN flow_effects e USING(run_id,step)
        WHERE s.run_id=$1 AND s.step=$2 AND s.committed_digest IS NULL
          AND e.operation_key=$3 AND e.request_digest=$4 FOR UPDATE OF s",
            &[
                &request.run,
                &request.step,
                &request.operation_key,
                &digest(&serde_json::to_value(request)?)?,
            ],
        )
        .await?
        .ok_or(Error::Conflict)?;
    let receipt = if row.get::<_, bool>("unsent")
        && evidence == &json!({"notDispatched":true})
        && output == &json!({})
    {
        None
    } else {
        outcome(request, row.get("proof_digest"), evidence, output)?
    };
    if let Some(proof) = receipt {
        tx.execute(
            "UPDATE flow_proposal_submissions SET committed_digest=$3 WHERE run_id=$1 AND step=$2",
            &[&request.run, &request.step, &proof],
        )
        .await?;
    } else {
        // The signed delivery has not been acknowledged. A competing actor's
        // real submission can now be admitted independently on redelivery.
        release(tx, request).await?;
    }
    Ok(())
}

/// Free the slot of a submission that provably never left.
pub(super) async fn release(tx: &Transaction<'_>, request: &Invocation) -> Result<()> {
    tx.execute(
        "DELETE FROM flow_proposal_submissions WHERE run_id=$1 AND step=$2 AND committed_digest IS NULL",
        &[&request.run, &request.step],
    )
    .await?;
    Ok(())
}

/// Called after hook authentication, current authorization and the usual
/// admission lock. Pending must be committed and returned as retryable.
/// It supplies neither an original receipt nor permission to send work.
pub(crate) async fn correlate(
    tx: &Transaction<'_>,
    package: &Package,
    event: &VerifiedEvent,
    owner: &str,
    purpose: &str,
    scoped: &str,
) -> Result<Correlation> {
    let claim = submitted(event, owner, purpose)?;
    let rows = tx.query(
        "SELECT s.correlation,r.run_id,r.admission_receipt,p.version,p.institution,p.project
        FROM flow_proposal_submissions s JOIN flow_runs r USING(run_id) JOIN flow_packages p USING(activation_id)
        WHERE s.correlation=$1 OR s.event_key=$2 ORDER BY r.run_id FOR UPDATE OF r",
        &[&claim.correlation, &scoped],
    ).await?;
    let original = match rows.as_slice() {
        [] => return Ok(Correlation::None),
        [row]
            if row.get::<_, &str>("correlation") == claim.correlation
                && row.get::<_, &str>("institution") == package.institution
                && row.get::<_, &str>("project") == package.project =>
        {
            row
        }
        _ => return Err(Error::Conflict),
    };
    // Refresh after acquiring the run lock. Settlement or prevention may
    // have won while this delivery waited behind the original worker.
    let run: Uuid = original.get("run_id");
    let row = tx
        .query_opt(
            "SELECT s.event_key,s.event_digest,s.committed_digest,e.phase,e.disposition,
            e.request->'call'->'values'->>'revision' AS prior_revision
        FROM flow_proposal_submissions s JOIN flow_effects e USING(run_id,step)
        WHERE s.correlation=$1 AND s.run_id=$2 FOR UPDATE OF s",
            &[&claim.correlation, &run],
        )
        .await?
        .ok_or(Error::Unavailable)?;
    let result = match row.get::<_, Option<&str>>("committed_digest") {
        None if row.get::<_, Option<&str>>("disposition").is_none()
            && matches!(row.get::<_, &str>("phase"), "reserved" | "unknown")
            && row
                .get::<_, Option<&str>>("prior_revision")
                .and_then(|s| s.parse::<i64>().ok())
                == Some(event.revision - 1) =>
        {
            Correlation::Pending
        }
        Some(proof)
            if proof == claim.proof
                && row.get::<_, &str>("phase") == "confirmed"
                && row.get::<_, Option<&str>>("disposition") == Some("committed") =>
        {
            Correlation::Proven(crate::service::admission(
                run,
                original.get("admission_receipt"),
                original.get("version"),
            ))
        }
        _ => return Err(Error::Conflict),
    };
    match (
        row.get::<_, Option<&str>>("event_key"),
        row.get::<_, Option<&str>>("event_digest"),
    ) {
        (None, None) => {
            tx.execute(
                "UPDATE flow_proposal_submissions SET event_key=$2,event_digest=$3
                 WHERE correlation=$1",
                &[&claim.correlation, &scoped, &event.digest],
            )
            .await?;
        }
        (Some(key), Some(body)) if key == scoped && body == event.digest => {}
        _ => return Err(Error::Conflict),
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_config::sha256_uri;
    const SOURCE: &str = "urn:registrystack:registry:records:instance:test";
    const OWNER: &str = "breg.records";
    const ID: &str = "4dd88c9f-5271-4d34-a730-4b3b265ebf3e";

    fn submit() -> (Invocation, Operation) {
        let operation = serde_json::from_value(json!({
            "activity":"proposal-operation","decision":"none","purpose":"filing","recipient":"store",
            "settings":{"action":"amend","version":"R2"},"proposal":{"command":"submit"},
            "inputs":{},"outputs":{},"origins":{"proposalId":{"group":"handle","field":"id","provider":OWNER}},
            "recovery":{"method":"lookup","settlement":"by-key","protection":"none",
                "maximumAttempts":1,"retryDelaySeconds":5,"windowSeconds":3600,"evidenceSeconds":3600}
        })).unwrap();
        let values = json!({"proposalId":ID,"submissionVersion":3,"revision":7});
        let mut prior = values.clone();
        prior["source"] = json!("records");
        prior["action"] = json!("amend");
        prior["actionRevision"] = json!(sha256_uri(b"action"));
        let request = Invocation {
            run: Uuid::new_v4(),
            step: "occurrence".into(),
            operation: "register.file".into(),
            operation_key: Uuid::new_v4().to_string(),
            destination: OWNER.into(),
            audience: "records".into(),
            service_role: "clerk".into(),
            binding_revision: "binding".into(),
            deadline_seconds: None,
            call: json!({"action":"amend","version":"R2","values":values}),
            protected: json!({"roles":{"handle":["read"]},"steps":{"read":{"evidence":prior}},
                "prepared":{"prior":"draft","command":"opaque approved bytes",
                    "actor":sha256_uri(b"clerk"),"scope":sha256_uri(b"authorized")}}),
        };
        (request, operation)
    }

    fn hint() -> VerifiedEvent {
        serde_json::from_value(json!({
            "source":SOURCE,"eventId":"submission","eventType":"proposal.submitted","schema":"event",
            "objectType":"proposal","reference":format!("/v1/proposals/{ID}"),"revision":8,
            "actionId":"amend","submissionVersion":3,"actionRevision":sha256_uri(b"action"),
            "effectDigest":sha256_uri(b"effect"),"digest":"signed"
        })).unwrap()
    }

    fn receipt(req: &Invocation) -> (Value, Value) {
        let output =
            json!({"status":"committed","proposalId":ID,"submissionVersion":3,"revision":8});
        (
            json!({"operationKey":req.operation_key,"bindingRevision":req.binding_revision,
            "source":"records","action":"amend","actionRevision":sha256_uri(b"action"),
            "state":"submitted","effectDigest":sha256_uri(b"effect"),"proposalId":ID,
            "submissionVersion":3,"revision":8}),
            output,
        )
    }

    #[test]
    fn one_owner_action_version_and_purpose_across_runs() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let (other, _) = submit();
        let again = prospective(&other, &op, SOURCE).unwrap();
        assert_eq!(claim.correlation, again.correlation);
        assert_ne!(claim.proof, again.proof);
        let event = hint();
        let signed = submitted(&event, OWNER, "filing").unwrap();
        assert_eq!(claim.correlation, signed.correlation);
        for (field, value) in [
            ("source", json!("different")),
            ("actionId", json!("other")),
            (
                "reference",
                json!(format!("/v1/proposals/{}", Uuid::new_v4())),
            ),
            ("submissionVersion", json!(2)),
        ] {
            let mut changed = serde_json::to_value(&event).unwrap();
            changed[field] = value;
            let altered: VerifiedEvent = serde_json::from_value(changed).unwrap();
            assert_ne!(
                submitted(&altered, OWNER, "filing").unwrap().correlation,
                claim.correlation
            );
        }
        for (owner, purpose) in [(OWNER, "another"), ("other.records", "filing")] {
            assert_ne!(
                submitted(&event, owner, purpose).unwrap().correlation,
                claim.correlation
            );
        }
        assert_ne!(
            prospective(&req, &op, "").unwrap().correlation,
            claim.correlation
        );
    }

    #[test]
    fn unprepared_or_crossed_producer_cannot_reserve() {
        let (req, op) = submit();
        for (path, value) in [
            ("/prepared/actor", Value::Null),
            ("/prepared/scope", Value::Null),
            ("/prepared/prior", json!("submitted")),
            ("/prepared/command", json!("")),
            ("/roles/handle", json!(["read", "second"])),
            ("/steps/read/evidence/submissionVersion", json!(4)),
            ("/steps/read/evidence/action", json!("other")),
        ] {
            let mut changed = req.clone();
            *changed.protected.pointer_mut(path).unwrap() = value;
            assert!(prospective(&changed, &op, SOURCE).is_err(), "{path}");
        }
    }

    #[test]
    fn only_a_proved_successor_can_match_the_hint() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let (evidence, output) = receipt(&req);
        let verified = outcome(&req, &claim.proof, &evidence, &output)
            .unwrap()
            .unwrap();
        assert_eq!(verified, submitted(&hint(), OWNER, "filing").unwrap().proof);
        for (key, value) in [
            ("operationKey", json!("other")),
            ("bindingRevision", json!("new")),
            ("actionRevision", json!(sha256_uri(b"new"))),
            ("source", json!("other")),
            ("state", json!("draft")),
            ("effectDigest", Value::Null),
            ("submissionVersion", json!(4)),
            ("revision", json!(9)),
            ("proposalId", json!("other")),
        ] {
            let mut changed = evidence.clone();
            changed[key] = value;
            assert!(
                outcome(&req, &claim.proof, &changed, &output).is_err(),
                "{key}"
            );
        }
        let mut changed = req.clone();
        changed.protected["prepared"]["actor"] = json!(sha256_uri(b"another caller"));
        assert!(outcome(&changed, &claim.proof, &evidence, &output).is_err());
        for (key, value) in [
            ("effectDigest", json!(sha256_uri(b"other"))),
            ("revision", json!(9)),
            ("actionRevision", json!(sha256_uri(b"new"))),
        ] {
            let mut changed = serde_json::to_value(hint()).unwrap();
            changed[key] = value;
            let event: VerifiedEvent = serde_json::from_value(changed).unwrap();
            assert_ne!(submitted(&event, OWNER, "filing").unwrap().proof, verified);
        }
    }

    #[test]
    fn only_an_original_key_prevention_releases_the_claim() {
        let (req, op) = submit();
        let claim = prospective(&req, &op, SOURCE).unwrap();
        let held = json!({"key":req.operation_key,"prevented":true});
        assert!(outcome(&req, &claim.proof, &held, &json!({}))
            .unwrap()
            .is_none());
        let mut proof = receipt(&req).0;
        let refusal = json!({"status":"conflict"});
        assert!(outcome(&req, &claim.proof, &proof, &refusal).is_err());
        proof["prevented"] = json!(true);
        assert!(outcome(&req, &claim.proof, &proof, &refusal).is_err());
        for key in [
            "state",
            "proposalId",
            "revision",
            "submissionVersion",
            "effectDigest",
        ] {
            proof.as_object_mut().unwrap().remove(key);
        }
        assert!(outcome(&req, &claim.proof, &proof, &refusal)
            .unwrap()
            .is_none());
        let mismatched = json!({"key":"other","prevented":true});
        assert!(outcome(&req, &claim.proof, &mismatched, &json!({})).is_err());
    }

    // Only the correlation protocol is under test. Exercise the actual
    // migration with synthetic protected requests, never an owner endpoint.
    #[cfg(feature = "postgres-test")]
    #[tokio::test]
    async fn early_delivery_requires_the_original_receipt_in_the_ledger() -> Result<()> {
        let url = std::env::var("FLOW_TEST_DATABASE_URL").expect("dedicated local test database");
        let db = Database::local(&url).await?;
        db.migrate().await?;
        let mut client = db.client().await?;
        let package = Package {
            institution: "test".into(),
            project: "records".into(),
            version: "2".into(),
            package_digest: "example".into(),
            bytes: vec![],
            bindings: BTreeMap::new(),
        };
        for prevent in [false, true] {
            let tx = client.transaction().await?;
            let (req, op) = submit();
            let receipt_id = Uuid::new_v4();
            let activation = Uuid::new_v4();
            let event = hint();
            // The original run belongs to a prior version. Neither its
            // actor nor its receipt may be replaced by the hook caller.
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
                 VALUES ($1,'test','records','1','binding','example','{}',true)", &[&activation],
            ).await?;
            tx.execute(
                "INSERT INTO flow_runs
                    (run_id,admission_key,request_digest,input_digest,admission_receipt,
                     activation_id,trigger_id,source_key,input,engine_version,interpreter_version)
                 VALUES ($1,'original','request','input',$2,$3,'filing','clerk','{}',$4,$5)",
                &[
                    &req.run,
                    &receipt_id,
                    &activation,
                    &ENGINE_VERSION,
                    &INTERPRETER_VERSION,
                ],
            )
            .await?;
            let request = serde_json::to_value(&req)?;
            tx.execute(
                "INSERT INTO flow_effects
                    (run_id,step,operation_key,request_digest,request,kind,phase,recovery_until,
                     occurrence_id,first_handed_at)
                 VALUES ($1,$2,$3,$4,$5,'other','unknown',now()+interval '1 hour',$2,now())",
                &[
                    &req.run,
                    &req.step,
                    &req.operation_key,
                    &digest(&request)?,
                    &request,
                ],
            )
            .await?;
            let matches = || correlate(&tx, &package, &event, OWNER, "filing", "signed");
            assert!(matches!(matches().await?, Correlation::None));
            reserve(&tx, &req, &op, SOURCE).await?;
            assert_eq!(reserve(&tx, &req, &op, SOURCE).await, Err(Error::Conflict));
            let mut changed = hint();
            changed.revision += 1;
            assert!(matches!(
                correlate(&tx, &package, &changed, OWNER, "filing", "signed").await,
                Err(Error::Conflict)
            ));
            for _ in 0..2 {
                assert!(matches!(matches().await?, Correlation::Pending));
            }
            changed = hint();
            changed.digest = "changed".into();
            assert!(matches!(
                correlate(&tx, &package, &changed, OWNER, "filing", "signed").await,
                Err(Error::Conflict)
            ));
            if prevent {
                let proof = json!({"key":req.operation_key,"prevented":true});
                record(&tx, &req, &proof, &json!({})).await?;
                assert!(matches!(matches().await?, Correlation::None));
            } else {
                let (evidence, output) = receipt(&req);
                let mut other = req.clone();
                other.operation_key = "other".into();
                assert_eq!(
                    record(&tx, &other, &evidence, &output).await,
                    Err(Error::Conflict)
                );
                record(&tx, &req, &evidence, &output).await?;
                tx.execute(
                    "UPDATE flow_effects SET phase='confirmed',disposition='committed',
                     evidence=$2,output=$3 WHERE run_id=$1",
                    &[&req.run, &evidence, &output],
                )
                .await?;
                for _ in 0..2 {
                    let Correlation::Proven(admission) = matches().await? else {
                        panic!("expected the original admission")
                    };
                    assert_eq!(admission.run, req.run);
                    assert_eq!(admission.receipt, receipt_id);
                    assert_eq!(admission.version, "1");
                }
                let mut wrong = hint();
                wrong.effect_digest = Some(sha256_uri(b"other"));
                assert!(matches!(
                    correlate(&tx, &package, &wrong, OWNER, "filing", "signed").await,
                    Err(Error::Conflict)
                ));
            }
            tx.rollback().await?;
        }
        Ok(())
    }
}
