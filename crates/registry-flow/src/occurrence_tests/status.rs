// SPDX-License-Identifier: Apache-2.0
//! Observe disclosed status only. Each test uses a fresh loopback ledger.
use super::*;

fn operator() -> Principal {
    Principal {
        subject: "synthetic-supervisor".into(),
        role: "operator".into(),
        permissions: vec![Permission::ReadAll],
    }
}

fn one(status: &Value) -> (&str, &Value) {
    let details = status["occurrences"]["details"].as_object().unwrap();
    assert_eq!(details.len(), 1);
    let (key, detail) = details.iter().next().unwrap();
    (key, detail)
}

#[tokio::test]
async fn erased_return_directs_the_supervisor_to_casework() {
    let (flow, _, run, _dir) = customer_run(Arc::new(Controlled::default())).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_runs SET state='blocked',reason='return-proof-unavailable' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let status = flow.status(&operator(), run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("return-proof-unavailable"));
    assert_eq!(status.next_action.as_deref(), Some("contact-casework"));
    // The proof is gone from the ledger of Flow, so no order brings it back.
    let mut who = operator();
    who.permissions.push(Permission::Reconcile);
    let before = saved(&flow, run).await;
    let answer = order(&flow, &who, run, Action::Reconcile, false).await;
    assert!(matches!(
        answer,
        Err(Error::NothingToAsk(left)) if left[0].reason == "return-proof-unavailable"
    ));
    assert_eq!(saved(&flow, run).await, before);
}

#[tokio::test]
async fn read_all_counts_distinct_occurrences_without_private_fields() {
    let owner = Arc::new(Controlled {
        review: true,
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner.clone()).await;
    step(&flow, run, 2, false).await;
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT request,step,operation_key FROM flow_effects WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    let original: Value = row.get(0);
    // Model a simultaneous second office, a held read and a suppressed
    // sibling. Only the original checked step may be named to an operator.
    for (index, kind, phase) in [
        (0, "review", "accepted"),
        (1, "read", "unsent"),
        (2, "read", "closed"),
    ] {
        let address = format!("private-item-{index}");
        let key = format!("private-command-{index}");
        let mut request = original.clone();
        request["operationKey"] = json!(key);
        request["step"] = json!(address);
        request["protected"]["occurrence"]["scope"] =
            json!([{"kind":"item","key":"private-member"}]);
        if kind == "read" {
            request["protected"]["step"] = json!("private-label");
        }
        let acceptance = (phase == "accepted").then_some(json!({"owner":"private-office"}));
        let evidence = (phase == "closed").then_some(json!({"value":"private-proof"}));
        let reason = (phase == "unsent").then_some("authority-denied");
        let disposition = (phase == "closed").then_some("suppressed");
        db.execute("INSERT INTO flow_effects(run_id,step,occurrence_id,operation_key,request_digest,request,kind,phase,
              recovery_until,acceptance,evidence,reason,disposition)
              VALUES ($1,$2,$2,$3,$4,$5,$6,$7,clock_timestamp()+interval '1 hour',$8,$9,$10,$11)",
              &[&run,&address,&key,&digest(&request).unwrap(),&request,&kind,&phase,&acceptance,&evidence,&reason,&disposition]).await.unwrap();
    }
    db.execute(
        "UPDATE flow_runs SET state='waiting',last_step='private-item-2' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let public = json!(flow.status(&caller, run).await.unwrap());
    let mut viewer = operator();
    let inspected = json!(flow.status(&viewer, run).await.unwrap());
    assert_eq!(
        inspected["occurrences"]["byState"],
        json!({"accepted":2,"unsent":1,"closed":1})
    );
    assert_eq!(
        inspected["occurrences"]["byDisposition"],
        json!({"suppressed":1})
    );
    assert_eq!(inspected, json!(flow.status(&viewer, run).await.unwrap()));
    assert!(public.get("occurrences").is_none());
    assert_eq!(public["waitingFor"], "owner");
    for status in [&public, &inspected] {
        assert!(status["lastConfirmedStep"].is_null());
        assert!(status.get("output").is_none());
        let text = status.to_string();
        for secret in [
            "private-",
            row.get::<_, &str>(1),
            row.get::<_, &str>(2),
            original["protected"]["workId"].as_str().unwrap(),
            "clear",
        ] {
            assert!(
                !text.contains(secret),
                "an internal identifier or input escaped"
            );
        }
    }
    let details = inspected["occurrences"]["details"].as_object().unwrap();
    assert_eq!(details.len(), 4);
    viewer.permissions.push(Permission::Reconcile);
    let authorized = json!(flow.status(&viewer, run).await.unwrap());
    for (id, detail) in details {
        let hash = id.strip_prefix("hmac-sha256:").unwrap();
        assert_eq!(hash.len(), 64);
        assert!(hash
            .bytes()
            .all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(
            detail["step"].as_str(),
            (detail["state"] == "accepted").then_some("question")
        );
        match detail["state"].as_str().unwrap() {
            "accepted" => {
                assert_eq!(detail["nextAction"], "await-office");
                assert!(detail["cutoff"]
                    .as_str()
                    .unwrap()
                    .parse::<chrono::DateTime<Utc>>()
                    .is_ok());
            }
            "unsent" => {
                assert_eq!(detail["nextAction"], "await-operator");
                // The package has no such step, so nobody can be asked about it.
                assert_eq!(
                    authorized["occurrences"]["details"][id]["nextAction"],
                    "cancel"
                );
            }
            "closed" => {
                assert_eq!(detail["disposition"], "suppressed");
                assert!(detail.get("nextAction").is_none());
            }
            _ => panic!("unexpected status"),
        }
    }
    assert_eq!(owner.calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn correlation_survives_settlement_and_erasure_without_leaking_a_private_key() {
    let owner = Arc::new(Controlled {
        review: true,
        project_time: Some(true),
        ..Controlled::default()
    });
    let (flow, caller, run, _dir) = customer_run(owner).await;
    let viewer = operator();
    let reserved = json!(flow.status(&viewer, run).await.unwrap());
    let (id, detail) = one(&reserved);
    assert_eq!(detail["nextAction"], "await-dispatch");
    for invocation in 2..=4 {
        step(&flow, run, invocation, false).await;
    }
    let confirmed = json!(flow.status(&viewer, run).await.unwrap());
    let (same, detail) = one(&confirmed);
    assert_eq!(id, same);
    assert_eq!(detail["step"], "question");
    assert_eq!(detail["disposition"], "committed");
    assert!(detail.get("nextAction").is_none());
    assert_eq!(
        confirmed["occurrences"]["byDisposition"],
        json!({"committed":1})
    );
    assert!(flow
        .status(&caller, run)
        .await
        .unwrap()
        .last_confirmed_step
        .is_none());
    command(&flow, &caller, run, Action::Cancel).await;
    step(&flow, run, 5, false).await;
    assert!(matches!(step(&flow, run, 6, true).await, Turn::Done(_)));
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_effects SET request='{}',acceptance=NULL,output=NULL WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    let erased = json!(flow.status(&viewer, run).await.unwrap());
    let (same, detail) = one(&erased);
    assert_eq!(id, same);
    assert_eq!(detail["disposition"], "committed");
    assert!(detail.get("step").is_none());
    assert!(erased.get("output").is_none());
}

#[tokio::test]
async fn lookup_and_command_replay_do_not_disclose_internal_occurrence_addresses() {
    let (flow, mut caller, _, _dir) = customer_run(Arc::new(Controlled::default())).await;
    let reference = Reference {
        source: "desk".into(),
        object_type: "service".into(),
        reference: "subject".into(),
    };
    let run = flow
        .admit(
            &caller,
            "accept",
            "other",
            json!({"finding":"clear"}),
            Some(&reference),
        )
        .await
        .unwrap()
        .run;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_runs SET last_step='private-item' WHERE run_id=$1",
        &[&run],
    )
    .await
    .unwrap();
    caller.permissions.push(Permission::ReadAll);
    let cancel = Command {
        action: Action::Cancel,
        command_id: uuid::Uuid::new_v4(),
        expected_revision: flow.status(&caller, run).await.unwrap().revision,
        reason_code: "requested".into(),
        report: None,
        send_again: false,
        even_if_changed: false,
    };
    let original = json!(flow.command(&caller, run, &cancel).await.unwrap());
    // Simulate an earlier v2 command receipt carrying the old internal step.
    db.execute("UPDATE flow_commands SET result=jsonb_set(result,'{lastConfirmedStep}',to_jsonb('private-item'::text)) WHERE run_id=$1", &[&run]).await.unwrap();
    caller.permissions.retain(|p| *p != Permission::ReadAll);
    let repeated = json!(flow.command(&caller, run, &cancel).await.unwrap());
    let lookup = json!(flow.lookup(&caller, &reference).await.unwrap());
    assert_eq!(lookup.as_array().unwrap().len(), 1);
    for status in [&original, &repeated, &lookup[0]] {
        assert!(status["lastConfirmedStep"].is_null());
        assert!(status.get("occurrences").is_none());
        assert!(!status.to_string().contains("private-"));
    }
}
