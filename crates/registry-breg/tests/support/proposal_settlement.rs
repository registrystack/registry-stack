// SPDX-License-Identifier: Apache-2.0
//! Exercises the public, caller-filtered wire boundary against the real owner.
use super::*;

async fn counts(fixture: &client_http::ClientFixture) -> (i64, i64, i64) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_idempotency),
                (SELECT count(*) FROM registry_internal.registry_proposal_submissions),
                (SELECT count(*) FROM registry_internal.registry_proposal_applications)",
            &[],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

#[tokio::test]
async fn read_cannot_create_and_settlement_prevents_a_late_submit() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "receipt-start").await;
    let attempt = client
        .prepare_proposal(&draft, "submit", json!({}), &key("receipt-submit"))
        .unwrap();
    let evidence: Value = serde_json::from_slice(attempt.as_bytes()).unwrap();
    let exchange = |operation: &str| {
        registry_platform_httputil::reqwest_client()
            .post(format!("{}/v1/proposals/{}/submit?accessProfile=clerk", fixture.http.base_url, draft.id()))
            .header("if-match",evidence["link"]["ifMatch"].as_str().unwrap())
            .header("idempotency-key","receipt-submit")
            .json(&json!({(operation):{
                "actionId":draft.action_id(),"actionRevision":draft.action_revision(),
                "revision":draft.revision(),"submissionVersion":draft.submission_version(),"command":{}
            }}))
            .send()
    };
    let before = counts(&fixture).await;
    let response = exchange("observeReceipt").await.unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(
        response.json::<Value>().await.unwrap(),
        json!({"settlement":"absent"})
    );
    assert_eq!(counts(&fixture).await, before);
    for operation in ["settleReceipt", "settleReceipt", "observeReceipt"] {
        let response = exchange(operation).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert_eq!(
            response.json::<Value>().await.unwrap(),
            json!({"settlement":"prevented"})
        );
    }
    assert!(client.execute_proposal(&attempt).await.is_err());
    assert_eq!(counts(&fixture).await, (before.0 + 1, 0, 0));
    assert_eq!(
        client.read_proposal(&draft).await.unwrap().value.revision(),
        draft.revision()
    );
    fixture.finish().await;
}

#[tokio::test]
async fn exact_version_observation_does_not_apply() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "observe-start").await;
    let attempt = client
        .prepare_proposal(&draft, "submit", json!({}), &key("observe-submit"))
        .unwrap();
    let submitted = client.execute_proposal(&attempt).await.unwrap().value;
    let before = counts(&fixture).await;
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}/submissions/1?accessProfile=clerk",
            fixture.http.base_url,
            draft.id()
        ))
        .header("registry-proposal-observation", "submission-v1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let value: Value = response.json().await.unwrap();
    assert_eq!(value["disposition"], "ready-to-apply");
    assert_eq!(value["actionRevision"], submitted.action_revision());
    assert_eq!(value["effectDigest"], submitted.effect_digest().unwrap());
    assert!(value.get("application").is_none());
    assert_eq!(counts(&fixture).await, before);
    fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn start_and_settlement_race_spends_one_key_no_matter_who_wins() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let contract = client.registry_contract(Some("clerk")).await.unwrap().value;
    let action = contract.select_action("correct-name", "clerk").unwrap();
    let request = BRegActionInvocationRequest::new(&action, Map::new(), None).unwrap();
    let url = format!(
        "{}{}?accessProfile=clerk",
        fixture.http.base_url,
        action.invoke_path()
    );
    let settle = |name: &str| {
        registry_platform_httputil::reqwest_client().post(&url)
            .header("idempotency-key",name)
            .json(&json!({"settleReceipt":{"actionId":"correct-name","actionRevision":action.definition_revision(),"command":{"input":{}}}}))
            .send()
    };
    let mut created = 0;
    for n in 0..5 {
        let name = format!("racing-start-{n}");
        let k = key(&name);
        let (first, retained) =
            tokio::join!(client.start_proposal(&action, &request, &k), settle(&name));
        let retained = retained.unwrap();
        assert_eq!(retained.status(), reqwest::StatusCode::OK);
        let answer = retained.json::<Value>().await.unwrap();
        let duplicate = client.start_proposal(&action, &request, &k).await;
        if answer == json!({"settlement":"prevented"}) {
            assert!(first.is_err() && duplicate.is_err());
        } else {
            created += 1;
            assert_eq!(answer["id"], first.unwrap().value.id());
            assert_eq!(answer["id"], duplicate.unwrap().value.id());
        }
        let again = settle(&name).await.unwrap();
        assert_eq!(again.status(), reqwest::StatusCode::OK);
        assert_eq!(answer, again.json::<Value>().await.unwrap());
    }
    assert_eq!(counts(&fixture).await, (5, 0, 0));
    let state: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_state",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, created);
    fixture.finish().await;
}

#[tokio::test]
async fn command_receipt_after_revision_advance_requires_the_original_binding() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let draft = start(&fixture, "After", "recover-draft").await;
    let attempt = client
        .prepare_proposal(&draft, "submit", json!({}), &key("recover-command"))
        .unwrap();
    let evidence: Value = serde_json::from_slice(attempt.as_bytes()).unwrap();
    let held = client.execute_proposal(&attempt).await.unwrap().value;
    let apply = client
        .prepare_proposal(
            &held,
            "apply",
            json!({
                "submissionVersion":1,"effectDigest":held.effect_digest().unwrap()
            }),
            &key("recover-apply"),
        )
        .unwrap();
    client.execute_proposal(&apply).await.unwrap();
    let before = counts(&fixture).await;
    let other = fixture.client_for(claims("other", "zone-a")).await;
    let exchange = |base: &str, operation: &str, body: &Value| {
        registry_platform_httputil::reqwest_client()
            .post(format!(
                "{base}/v1/proposals/{}/submit?accessProfile=clerk",
                draft.id()
            ))
            .header("if-match", evidence["link"]["ifMatch"].as_str().unwrap())
            .header("idempotency-key", "recover-command")
            .json(&json!({(operation): body}))
            .send()
    };
    let original = json!({"actionId":draft.action_id(),"actionRevision":draft.action_revision(),
        "revision":draft.revision(),"submissionVersion":draft.submission_version(),"command":{}});
    for operation in ["observeReceipt", "settleReceipt"] {
        let response = exchange(&fixture.http.base_url, operation, &original)
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        let received = response.json::<Value>().await.unwrap();
        assert_eq!(received["revision"], held.revision());
        assert_eq!(received["state"], "submitted");
        assert_eq!(received["effectDigest"], held.effect_digest().unwrap());
        for (field, wrong) in [
            ("revision", json!(draft.revision() + 1)),
            ("submissionVersion", json!(2)),
            ("actionId", json!("different")),
            (
                "actionRevision",
                json!(format!("sha256:{}", "1".repeat(64))),
            ),
            ("command", json!({"input":{}})),
        ] {
            let mut changed = original.clone();
            changed[field] = wrong;
            assert!(exchange(&fixture.http.base_url, operation, &changed)
                .await
                .unwrap()
                .status()
                .is_client_error());
        }
        assert!(exchange(&other.base_url, operation, &original)
            .await
            .unwrap()
            .status()
            .is_client_error());
    }
    assert_eq!(before, counts(&fixture).await);
    // Loss of the owner's correlation cannot be converted into a prevented claim.
    fixture.database.admin.execute("DELETE FROM registry_internal.registry_proposal_idempotency_links
        WHERE key_reference IN (SELECT key_reference FROM registry_internal.registry_idempotency WHERE idempotency_key='recover-command')",&[]).await.unwrap();
    assert!(
        !exchange(&fixture.http.base_url, "settleReceipt", &original)
            .await
            .unwrap()
            .status()
            .is_success()
    );
    assert_eq!(before, counts(&fixture).await);
    drop(other);
    fixture.finish().await;
}

async fn observe(fixture: &client_http::ClientFixture, id: &str, version: u32) -> Value {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{id}/submissions/{version}?accessProfile=clerk",
            fixture.http.base_url
        ))
        .header("registry-proposal-observation", "submission-v1")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let response = response.json::<Value>().await.unwrap();
    assert_eq!(response["id"], id);
    assert_eq!(response["submissionVersion"], version);
    assert!(response.get("input").is_none());
    response
}

#[tokio::test]
async fn read_honors_manual_and_automatic_application_and_rechecks_frozen_targets() {
    let fixture =
        client_http::ClientFixture::start(registry(true), claims("author", "zone-a")).await;
    let automatic = proposal_status::submit(&fixture, "auto-watch").await;
    assert_eq!(
        observe(&fixture, automatic.id(), 1).await["disposition"],
        "pending"
    );
    assert_eq!(counts(&fixture).await.2, 0);
    fixture.finish().await;

    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let first = proposal_status::submit(&fixture, "first").await;
    let contract = client.registry_contract(Some("clerk")).await.unwrap().value;
    let action = contract.select_action("correct-name", "clerk").unwrap();
    let request =
        BRegActionInvocationRequest::new(&action, first.input().unwrap().clone(), None).unwrap();
    let draft = client
        .start_proposal(&action, &request, &key("second"))
        .await
        .unwrap()
        .value;
    let second = client
        .execute_proposal(
            &client
                .prepare_proposal(&draft, "submit", json!({}), &key("second-submit"))
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    assert_eq!(
        observe(&fixture, second.id(), 1).await["disposition"],
        "ready-to-apply"
    );
    let apply = client
        .prepare_proposal(
            &first,
            "apply",
            json!({"submissionVersion":1,"effectDigest":first.effect_digest().unwrap()}),
            &key("first-apply"),
        )
        .unwrap();
    client.execute_proposal(&apply).await.unwrap();
    let before = counts(&fixture).await;
    let applied = observe(&fixture, first.id(), 1).await;
    assert_eq!(applied["disposition"], "applied");
    assert_eq!(
        applied["results"][0]["recordId"],
        first.input().unwrap()["target"]
    );
    assert_eq!(
        observe(&fixture, second.id(), 1).await["disposition"],
        "needs-resubmission"
    );
    assert_eq!(counts(&fixture).await, before);
    fixture.finish().await;
}

#[tokio::test]
async fn retained_changes_requested_precedes_successor_and_never_approves_it() {
    let (fixture, review) = proposal_status::fixture(true).await;
    let client = &fixture.http.client;
    let first = proposal_status::submit(&fixture, "return").await;
    assert_eq!(
        observe(&fixture, first.id(), 1).await["disposition"],
        "pending"
    );
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    inject_review_decision(&fixture, &review, policy, "changes-requested").await;
    let current = client.read_proposal(&first).await.unwrap().value;
    let revise = client
        .prepare_proposal(&current, "revise", json!({}), &key("return-revise"))
        .unwrap();
    let draft = client.execute_proposal(&revise).await.unwrap().value;
    let resubmit = client
        .prepare_proposal(&draft, "submit", json!({}), &key("return-resubmit"))
        .unwrap();
    let second = client.execute_proposal(&resubmit).await.unwrap().value;
    let before = counts(&fixture).await;
    let historical = observe(&fixture, second.id(), 1).await;
    assert_eq!(historical["disposition"], "changes-requested");
    assert_eq!(
        historical["decision"]["publicReason"],
        "Public reason canary"
    );
    assert_eq!(historical["effectDigest"], first.effect_digest().unwrap());
    assert_eq!(
        observe(&fixture, second.id(), 2).await["disposition"],
        "pending"
    );
    let requests: i64 = fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_review_submissions",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(requests, 2);
    assert_eq!(counts(&fixture).await, before);
    fixture.finish().await;
}

#[tokio::test]
async fn each_transition_reads_its_own_receipt_and_cannot_repurpose_an_earlier_key() {
    let mut source = registry_source(false);
    proposal_status::require_review(&mut source);
    let fixture = proposal_status::pending_review_fixture(compile(source)).await;
    let client = &fixture.http.client;
    let mut current = start(&fixture, "Sequence", "sequence-start").await;
    let input = current.input().unwrap().clone();
    let mut saved = Vec::new();
    for (n, (operation, body)) in [
        ("edit", json!({"input":input})),
        ("submit", json!({})),
        ("retry", json!({})),
        ("revise", json!({})),
        ("rebase", json!({"input":input})),
        ("submit", json!({})),
        ("cancel", json!({})),
    ]
    .into_iter()
    .enumerate()
    {
        let name = format!("sequence-command-{n}");
        let attempt = client
            .prepare_proposal(&current, operation, body.clone(), &key(&name))
            .unwrap();
        let data: Value = serde_json::from_slice(attempt.as_bytes()).unwrap();
        let encoded = json!({"actionId":current.action_id(),"actionRevision":current.action_revision(),"revision":current.revision(),"submissionVersion":current.submission_version(),"command":body});
        if n > 0 {
            let other = client
                .prepare_proposal(&current, operation, body, &key("sequence-command-0"))
                .unwrap();
            assert!(client.execute_proposal(&other).await.is_err());
        }
        current = client.execute_proposal(&attempt).await.unwrap().value;
        saved.push((data, encoded, serde_json::to_value(&current).unwrap()));
    }
    let before = counts(&fixture).await;
    assert_eq!(before.1, 2);
    assert_eq!(before.2, 0);
    for (data, encoded, original) in saved {
        for operation in ["observeReceipt", "settleReceipt"] {
            let response = registry_platform_httputil::reqwest_client()
                .post(format!(
                    "{}{}?accessProfile=clerk",
                    fixture.http.base_url,
                    data["link"]["path"].as_str().unwrap()
                ))
                .header("if-match", data["link"]["ifMatch"].as_str().unwrap())
                .header("idempotency-key", data["key"].as_str().unwrap())
                .json(&json!({(operation):encoded}))
                .send()
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                reqwest::StatusCode::OK,
                "{}",
                data["link"]["operation"]
            );
            let received = response.json::<Value>().await.unwrap();
            for member in [
                "id",
                "revision",
                "actionId",
                "actionRevision",
                "state",
                "submissionVersion",
                "effectDigest",
            ] {
                assert_eq!(received[member], original[member]);
            }
        }
    }
    assert_eq!(
        observe(&fixture, current.id(), 1).await["disposition"],
        "superseded"
    );
    assert_eq!(
        observe(&fixture, current.id(), 2).await["disposition"],
        "cancelled"
    );
    assert_eq!(counts(&fixture).await, before);
    fixture.finish().await;
}
