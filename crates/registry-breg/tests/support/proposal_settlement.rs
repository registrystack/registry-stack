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
    fixture.database.admin.execute("UPDATE registry_internal.registry_idempotency
        SET created_at=transaction_timestamp()-interval '2 seconds',receipt_expires_at=transaction_timestamp()-interval '1 second'",&[]).await.unwrap();
    for operation in ["observeReceipt", "settleReceipt"] {
        assert_eq!(
            exchange(operation).await.unwrap().status(),
            reqwest::StatusCode::GONE
        );
    }
    assert!(client.execute_proposal(&attempt).await.is_err());
    assert_eq!(counts(&fixture).await, (before.0 + 1, 0, 0));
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
        .header("registry-proposal-status", "submission-v1")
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
    let removed=fixture.database.admin.execute("DELETE FROM registry_internal.registry_proposal_idempotency_links
        WHERE key_reference IN (SELECT key_reference FROM registry_internal.registry_idempotency WHERE record_reference=$1 AND record_revision=$2)",&[&format!("/v1/proposals/{}",held.id()),&(held.revision() as i64)]).await.unwrap();
    assert_eq!(removed, 1);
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
        .header("registry-proposal-status", "submission-v1")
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
    fixture.database.admin.execute("UPDATE registry_internal.registry_proposal_application_jobs SET state='blocked',last_error_code='dependency-outage',attempt_count=1", &[]).await.unwrap();
    let before = counts(&fixture).await;
    assert_eq!(
        observe(&fixture, automatic.id(), 1).await["disposition"],
        "blocked"
    );
    assert_eq!(counts(&fixture).await, before);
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
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let returned = client
        .observe_proposal_submission(&get, "correct-name", second.id(), 1)
        .await
        .unwrap()
        .value;
    assert_eq!(
        returned.return_reference(),
        Some(format!("/v1/proposals/{}/submissions/1", first.id()))
    );
    assert!(client
        .observe_proposal_submission(&get, "correct-name", second.id(), 3)
        .await
        .is_err());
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
        let get = client
            .registry_contract(Some("clerk"))
            .await
            .unwrap()
            .value
            .select_proposal_get("clerk")
            .unwrap();
        let prevent_key = key(&format!("unused-command-{n}"));
        let unused = client
            .prepare_proposal(&current, operation, body.clone(), &prevent_key)
            .unwrap();
        let before = counts(&fixture).await;
        assert!(matches!(
            client
                .settle_proposal_receipt(&get, &unused, &prevent_key)
                .await
                .unwrap()
                .value,
            registry_breg_client::BRegProposalSettlement::Prevented
        ));
        assert!(client.execute_proposal(&unused).await.is_err());
        assert_eq!(counts(&fixture).await, (before.0 + 1, before.1, before.2));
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

#[tokio::test]
async fn prepared_start_and_apply_have_local_exact_receipts_not_readiness() {
    use registry_breg_client::{
        BRegProposalDisposition as Status, BRegProposalSettlement as Settlement,
    };
    let (fixture, review) = proposal_status::fixture(true).await;
    let client = &fixture.http.client;
    let contract = client.registry_contract(Some("clerk")).await.unwrap();
    assert!(contract.metadata.supports_proposal_settlement());
    assert!(contract.metadata.supports_proposal_observation());
    let action = contract
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let get = contract.value.select_proposal_get("clerk").unwrap();
    let openapi: Value = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/openapi.json?accessProfile=clerk",
            fixture.http.base_url
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    let paths = &openapi["paths"];
    for path in ["/v1/proposals/{proposal_id}/submit", action.invoke_path()] {
        assert_eq!(
            paths[path]["post"]["x-registry-proposal-settlement"],
            "by-key-v1"
        );
        assert!(
            paths[path]["post"]["responses"]["200"]["content"]["application/json"]["schema"]
                ["oneOf"]
                .is_array()
        );
    }
    assert_eq!(
        paths["/v1/proposals/{proposal_id}/submissions/{submission_version}"]["get"]
            ["x-registry-proposal-status"],
        "submission-v1"
    );
    let packaged: Value = serde_json::from_slice(
        &fixture.registry.artifacts().entries()["generated/openapi.json"].bytes,
    )
    .unwrap();
    assert!(packaged["paths"][action.invoke_path()]["post"]
        .get("x-registry-proposal-settlement")
        .is_none());
    let inputs = Map::new();
    let request = BRegActionInvocationRequest::new(&action, inputs.clone(), None).unwrap();
    let start_key = key("first-start");
    let saved = client
        .prepare_action(&action, &request, &start_key)
        .unwrap();
    assert!(matches!(
        client
            .observe_proposal_start_receipt(&action, &saved, &inputs, &start_key)
            .await
            .unwrap()
            .value,
        Settlement::Absent
    ));
    assert_eq!(counts(&fixture).await, (0, 0, 0));
    let created = client
        .start_proposal(&action, &request, &start_key)
        .await
        .unwrap()
        .value;
    assert!(client
        .settle_proposal_start_receipt(&action, &saved, &inputs, &key("different"))
        .await
        .is_err());
    let Settlement::Committed(held) = client
        .settle_proposal_start_receipt(&action, &saved, &inputs, &start_key)
        .await
        .unwrap()
        .value
    else {
        panic!("missing Start receipt");
    };
    assert_eq!(held.id(), created.id());
    let submitted = proposal_status::submit(&fixture, "observe-approval").await;
    let watch = || client.observe_proposal_submission(&get, "correct-name", submitted.id(), 1);
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    inject_review_decision(&fixture, &review, policy, "approved").await;
    let ready = client.read_proposal(&submitted).await.unwrap().value;
    let blocked = key("prevent-review-apply");
    let late = client
        .prepare_proposal(
            &ready,
            "apply",
            json!({"submissionVersion":1,"effectDigest":ready.effect_digest().unwrap()}),
            &blocked,
        )
        .unwrap();
    let calls = review.calls.load(std::sync::atomic::Ordering::SeqCst);
    assert!(matches!(
        client
            .settle_proposal_receipt(&get, &late, &blocked)
            .await
            .unwrap()
            .value,
        Settlement::Prevented
    ));
    assert!(client.execute_proposal(&late).await.is_err());
    assert_eq!(
        review.calls.load(std::sync::atomic::Ordering::SeqCst),
        calls
    );
    let before = counts(&fixture).await;
    assert_eq!(
        watch().await.unwrap().value.disposition,
        Status::ReadyToApply
    );
    for mode in [1, 2, 3] {
        review.mode.store(mode, std::sync::atomic::Ordering::SeqCst);
        assert!(watch().await.is_err());
    }
    review.mode.store(0, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(counts(&fixture).await, before);
    let current = client.read_proposal(&submitted).await.unwrap().value;
    let k = key("review-apply-proof");
    let apply = client
        .prepare_proposal(
            &current,
            "apply",
            json!({"submissionVersion":1,"effectDigest":current.effect_digest().unwrap()}),
            &k,
        )
        .unwrap();
    assert!(matches!(
        client
            .observe_proposal_receipt(&get, &apply, &k)
            .await
            .unwrap()
            .value,
        Settlement::Absent
    ));
    let first = client.execute_proposal(&apply).await.unwrap().value;
    review.mode.store(3, std::sync::atomic::Ordering::SeqCst);
    let calls = review.calls.load(std::sync::atomic::Ordering::SeqCst);
    let restored =
        registry_breg_client::BRegPreparedProposal::from_slice(apply.as_bytes()).unwrap();
    assert!(client.execute_proposal(&restored).await.is_err());
    for result in [
        client.observe_proposal_receipt(&get, &restored, &k).await,
        client.settle_proposal_receipt(&get, &restored, &k).await,
    ] {
        let Settlement::Committed(current) = result.unwrap().value else {
            panic!("lost original receipt")
        };
        assert_eq!(current.revision(), first.revision());
    }
    let applied = watch().await.unwrap().value;
    assert_eq!(applied.disposition, Status::Applied);
    assert_eq!(applied.results.len(), 1);
    assert_eq!(
        review.calls.load(std::sync::atomic::Ordering::SeqCst),
        calls
    );
    assert_eq!(counts(&fixture).await, (before.0 + 1, 1, 1));
    fixture.finish().await;
}

#[tokio::test]
async fn rejection_and_mismatched_review_evidence_are_never_ready() {
    let (fixture, review) = proposal_status::fixture(true).await;
    let proposal = proposal_status::submit(&fixture, "reject-approval").await;
    let policy =
        json!({"id":"name-correction","version":"1","digest":format!("sha256:{}","b".repeat(64))});
    inject_review_decision(&fixture, &review, policy, "rejected").await;
    let observed = observe(&fixture, proposal.id(), 1).await;
    assert_eq!(observed["disposition"], "rejected");
    assert_eq!(observed["decision"]["publicReason"], "Public reason canary");
    let client = &fixture.http.client;
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_results SET result_id=$1",
            &[&uuid::Uuid::new_v4()],
        )
        .await
        .unwrap();
    assert!(client
        .observe_proposal_submission(&get, "correct-name", proposal.id(), 1)
        .await
        .is_err());
    assert_eq!(counts(&fixture).await.2, 0);
    fixture.finish().await;
}

#[tokio::test]
async fn absent_stale_attempt_cannot_be_settled_using_a_new_condition() {
    let fixture =
        client_http::ClientFixture::start(registry(false), claims("author", "zone-a")).await;
    let client = &fixture.http.client;
    let get = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let draft = start(&fixture, "Stale", "first").await;
    let action = client
        .registry_contract(Some("clerk"))
        .await
        .unwrap()
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let inputs = draft.input().unwrap();
    let body = BRegActionInvocationRequest::new(&action, inputs.clone(), None).unwrap();
    let blocked = key("late-start-with-target");
    let late = client.prepare_action(&action, &body, &blocked).unwrap();
    let before = counts(&fixture).await;
    assert!(matches!(
        client
            .observe_proposal_start_receipt(&action, &late, inputs, &blocked)
            .await
            .unwrap()
            .value,
        registry_breg_client::BRegProposalSettlement::Absent
    ));
    assert_eq!(counts(&fixture).await, before);
    assert!(matches!(
        client
            .settle_proposal_start_receipt(&action, &late, inputs, &blocked)
            .await
            .unwrap()
            .value,
        registry_breg_client::BRegProposalSettlement::Prevented
    ));
    assert!(client
        .start_proposal(&action, &body, &blocked)
        .await
        .is_err());
    let mut changed = inputs.clone();
    changed.insert("value".into(), json!("Changed"));
    assert!(client
        .settle_proposal_start_receipt(&action, &late, &changed, &blocked)
        .await
        .is_err());
    assert_eq!(counts(&fixture).await, (before.0 + 1, before.1, before.2));
    let stale = client
        .prepare_proposal(&draft, "submit", json!({}), &key("stale"))
        .unwrap();
    let edit = client
        .prepare_proposal(
            &draft,
            "edit",
            json!({"input":draft.input().unwrap()}),
            &key("advance"),
        )
        .unwrap();
    client.execute_proposal(&edit).await.unwrap();
    let before = counts(&fixture).await;
    assert!(client
        .settle_proposal_receipt(&get, &stale, &key("stale"))
        .await
        .is_err());
    assert!(client
        .settle_proposal_receipt(&get, &stale, &key("advance"))
        .await
        .is_err());
    assert_eq!(counts(&fixture).await, before);
    fixture.finish().await;
}

#[tokio::test]
async fn automatic_recovery_stays_staff_only_and_get_does_not_require_a_write_grant() {
    use registry_breg_client::BRegProposalDisposition as Status;
    let mut source = registry_source(true);
    let mut observer = source["accessProfiles"]["clerk"].clone();
    observer["default"] = json!(false);
    let permissions = observer["permissions"].as_object_mut().unwrap();
    permissions.remove("actions");
    permissions.remove("records");
    let grant = permissions["proposals"][0].as_object_mut().unwrap();
    grant.insert("operations".into(), json!(["get"]));
    grant.remove("writableAttachments");
    source["accessProfiles"]["observer"] = observer;
    let fixture =
        client_http::ClientFixture::start(compile(source), claims("author", "zone-a")).await;
    let proposal = proposal_status::submit(&fixture, "auto-guard").await;
    let service = VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Service,
    )
    .unwrap();
    let other = fixture.client_for(service).await;
    let contract = other
        .client
        .registry_contract(Some("observer"))
        .await
        .unwrap();
    assert!(!contract.metadata.supports_proposal_settlement());
    assert!(contract.metadata.supports_proposal_observation());
    let get = contract.value.select_proposal_get("observer").unwrap();
    let before = counts(&fixture).await;
    let observed = other
        .client
        .observe_proposal_submission(&get, "correct-name", proposal.id(), 1)
        .await
        .unwrap()
        .value;
    assert_eq!(observed.disposition, Status::Pending);
    let current = serde_json::to_value(&proposal).unwrap();
    for op in ["apply", "retry"] {
        let body = if op == "apply" {
            json!({"submissionVersion":1,"effectDigest":proposal.effect_digest().unwrap()})
        } else {
            json!({})
        };
        let etag = current["links"][op]["ifMatch"].as_str().unwrap();
        for command in [
            body.clone(),
            json!({"settleReceipt":{"actionId":"correct-name","actionRevision":proposal.action_revision(),"revision":proposal.revision(),"submissionVersion":1,"command":body}}),
        ] {
            let reply = registry_platform_httputil::reqwest_client()
                .post(format!(
                    "{}/v1/proposals/{}/{op}?accessProfile=clerk",
                    other.base_url,
                    proposal.id()
                ))
                .header("if-match", etag)
                .header("idempotency-key", format!("blocked-{op}"))
                .json(&command)
                .send()
                .await
                .unwrap();
            assert!(reply.status().is_client_error());
        }
    }
    assert_eq!(counts(&fixture).await, before);
    drop(other);
    fixture.finish().await;
}
