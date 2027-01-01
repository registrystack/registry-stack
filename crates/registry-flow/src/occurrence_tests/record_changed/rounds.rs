// SPDX-License-Identifier: Apache-2.0
//! Each round reads which record to write. A refusal goes back, and a
//! successful write goes back only if another record is due.
use super::super::absent_owner::until_called;
use super::*;

async fn rounds(owner: Arc<Scripted>) -> (Flow, Uuid, tempfile::TempDir) {
    let mut files = recovery::project(false);
    let mut contract: Value = serde_json::from_slice(&files[recovery::PROVIDER]).unwrap();
    let record = json!({"type":"reference","basis":"confirmed"});
    let read = &mut contract["operations"]["check"][0]["outputs"];
    read["record"] = record.clone();
    read["next"] = json!({"type":"code","codes":["more","last"],"basis":"confirmed"});
    contract["operations"]["renew"] = json!([{
        "activity":"run-registry-action","decision":"none","recipient":"desk","purpose":"check",
        "settings":{"action":"renew"},"exclusiveKey":"record",
        "inputs":{"record":record},
        "origins":{"record":{"provider":"desk.incoming","operation":"check",
            "group":"filing","field":"record"}},
        "outputs":{"status":{"type":"code","codes":["committed","refused"],"basis":"confirmed"}},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"business-key",
            "maximumAttempts":1,"retryDelaySeconds":1,"windowSeconds":60,"evidenceSeconds":7200}
    }]);
    files.insert(
        recovery::PROVIDER.into(),
        serde_json::to_vec(&contract).unwrap(),
    );
    let mut process = String::from_utf8(files.remove(PROCESS).unwrap()).unwrap();
    let path = [
        r#"<exclusiveGateway id="again" flow:maximumRounds="3" flow:exhausted="limit"/>
        <serviceTask id="write"><extensionElements><flow:call ref="office.renew" action="renew">
            <flow:input name="record" from="question.record"/>
        </flow:call></extensionElements></serviceTask>
        <exclusiveGateway id="result"/>
        <exclusiveGateway id="another"/>
        <endEvent id="exhausted"/>
        <sequenceFlow id="entered" sourceRef="start" targetRef="again"/>
        <sequenceFlow id="limit" sourceRef="again" targetRef="exhausted"/>
        <sequenceFlow id="body" sourceRef="again" targetRef="question"/>
        <sequenceFlow id="found" sourceRef="question" targetRef="write"/>
        <sequenceFlow id="written" sourceRef="write" targetRef="result"/>"#,
        &on("retry", "result", "again", "write", "refused"),
        &on("saved", "result", "another", "write", COMMITTED),
        &on("next", "another", "again", FIRST, "more").replace("question.status", "question.next"),
        &on("done", "another", "assess", FIRST, "last").replace("question.status", "question.next"),
    ]
    .concat();
    let start = process.find(r#"<sequenceFlow id="entered""#).unwrap();
    let end = process.find(r#"<sequenceFlow id="reviewed""#).unwrap();
    process.replace_range(start..end, &path);
    files.insert(PROCESS.into(), process.into_bytes());
    let write = Binding {
        kind: Kind::Exclusive,
        maximum_attempts: 1,
        retry_delay_seconds: 1,
        recovery_seconds: 60,
        attempt_timeout_milliseconds: 1000,
        ..customer_binding(true)
    };
    let (flow, caller, dir) = bound_fixture(
        owner,
        files,
        "intake",
        &[
            ("office.check", customer_binding(false)),
            ("office.renew", write),
        ],
    )
    .await;
    let run = flow
        .admit(
            &caller,
            "accept",
            "root",
            json!({"finding":"blocked"}),
            None,
        )
        .await
        .unwrap()
        .run;
    (flow, run, dir)
}

fn read(record: &str, status: &str) -> Option<Observation> {
    Some(Observation::Confirmed {
        output: json!({"record":record,"status":"known","next":status}),
        evidence: json!({"revision":1}),
        completed_at: None,
    })
}

/// Inspect the request and retained business key of each write in round order.
async fn writes(flow: &Flow, run: Uuid, expected: &[(&str, bool)]) -> Vec<String> {
    let db = flow.db.protected_session().await.unwrap();
    let rows = db
        .query(
            "SELECT request, operation_key, attempts, b.step IS NOT NULL AS claimed
         FROM flow_effects e LEFT JOIN flow_business_identities b USING (run_id,step)
         WHERE run_id=$1 AND request->'protected'->>'step'='write'
         ORDER BY request#>>'{protected,occurrence,scope,0,pass}'",
            &[&run],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), expected.len());
    rows.iter()
        .enumerate()
        .map(|(index, row)| {
            let request: Value = row.get("request");
            let (record, claimed) = expected[index];
            assert_eq!(request["call"]["values"]["record"], record);
            assert_eq!(row.get::<_, bool>("claimed"), claimed);
            assert_eq!(row.get::<_, i16>("attempts"), 1);
            assert_eq!(
                request["protected"]["occurrence"]["scope"],
                json!([{"kind":"pass","site":"again","pass":index+1}])
            );
            row.get("operation_key")
        })
        .collect()
}

async fn needs_receipt(reply: Option<Observation>) {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            read("record-1", "last"),
            reply,
            Some(Observation::Unknown),
            saved(),
        ],
    );
    let (flow, run, _dir) = rounds(owner.clone()).await;
    let mut at = until_called(&flow, run, &owner, 3).await;
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Lookup]
    );
    let expected = [("record-1", true)];
    let first = writes(&flow, run, &expected).await;
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(
        owner.modes(),
        [Mode::Dispatch, Mode::Dispatch, Mode::Lookup, Mode::Lookup]
    );
    assert_eq!(writes(&flow, run, &expected).await, first);
    let status = flow.status(&operator(), run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some("referred"));
}

#[tokio::test]
async fn a_lost_reply_keeps_the_first_round_until_lookup() {
    needs_receipt(Some(Observation::Unknown)).await;
}

#[tokio::test]
async fn an_unconfirmed_refusal_cannot_start_another_round() {
    needs_receipt(not_saved("refused", false)).await;
}

#[tokio::test]
async fn a_written_key_cannot_be_spent_in_another_round() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [read("record-1", "more"), saved(), read("record-1", "last")],
    );
    let (flow, run, _dir) = rounds(owner.clone()).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Blocked));
    let status = flow.status(&operator(), run).await.unwrap();
    assert_eq!(status.reason.as_deref(), Some("duplicate-business-key"));
    assert_eq!(owner.modes(), [Mode::Dispatch; 3]);
    writes(&flow, run, &[("record-1", true)]).await;
}

async fn two_writes(first: Option<Observation>, second_record: &str) {
    let same = second_record == "record-1";
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            read("record-1", if same { "last" } else { "more" }),
            first,
            read(second_record, "last"),
            saved(),
        ],
    );
    let (flow, run, _dir) = rounds(owner.clone()).await;
    assert!(matches!(work(&flow, run, &mut 1).await, Turn::Done(_)));
    let status = flow.status(&operator(), run).await.unwrap();
    assert_eq!(status.outcome.as_deref(), Some("referred"));
    assert_eq!(owner.modes(), [Mode::Dispatch; 4]);
    let keys = writes(&flow, run, &[("record-1", !same), (second_record, true)]).await;
    assert_ne!(keys[0], keys[1]);
}

#[tokio::test]
async fn a_confirmed_refusal_releases_the_key_for_the_next_round() {
    two_writes(not_saved("refused", true), "record-1").await;
}

#[tokio::test]
async fn a_different_key_can_be_written_in_the_next_round() {
    two_writes(saved(), "record-2").await;
}

#[tokio::test]
async fn only_the_operator_sees_which_round_needs_reconciliation() {
    let owner = Scripted::prepared(
        Some(json!({"command":"frozen"})),
        [
            read("record-1", "last"),
            not_saved("refused", true),
            read("record-1", "last"),
            Some(Observation::Denied),
        ],
    );
    let (flow, run, _dir) = rounds(owner.clone()).await;
    let mut at = 1;
    let status = stopped(&flow, run, &mut at, "authority-denied").await;
    let inspected = json!(status);
    let details = inspected["occurrences"]["details"].as_object().unwrap();
    assert_eq!(details.len(), 4);
    assert!(!inspected.to_string().contains("record-1"));
    for pass in 1..=2 {
        let label = format!("round {pass} of 3");
        for step in [FIRST, "write"] {
            let mut matching = details
                .values()
                .filter(|d| d["step"] == step && d["round"] == label);
            let detail = matching.next().expect("the step names its round");
            assert!(matching.next().is_none());
            if pass == 2 && step == "write" {
                assert_eq!(detail["nextAction"], "reconcile");
            } else {
                assert!(detail.get("nextAction").is_none());
            }
        }
    }

    let applicant = Principal {
        subject: "synthetic-clerk".into(),
        role: "intake".into(),
        permissions: vec![Permission::ReadOwn],
    };
    let own = flow.status(&applicant, run).await.unwrap();
    assert_eq!(own.waiting_for.as_deref(), Some("operator"));
    assert!(own.occurrences.is_none());
    let page = json!(flow.own_run(&applicant, run).await.unwrap());
    assert_eq!(page["state"], "blocked");
    let cases = flow.own_runs(&applicant, None).await.unwrap();
    assert_eq!(cases.items.len(), 1);
    assert_eq!(json!(cases.items[0]), page);
    for private in [FIRST, "write", "round", "record-1"] {
        assert!(!page.to_string().contains(private));
    }

    owner.then([saved()]);
    let check = order(&flow, &operator(), run, Action::Reconcile, false)
        .await
        .unwrap();
    assert_eq!(check.reconciled.unwrap().asked, 1);
    assert!(matches!(work(&flow, run, &mut at).await, Turn::Done(_)));
    assert_eq!(owner.modes(), [Mode::Lookup]);
    writes(&flow, run, &[("record-1", false), ("record-1", true)]).await;
}
