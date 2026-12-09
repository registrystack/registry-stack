// SPDX-License-Identifier: Apache-2.0

//! Database-backed operator action tests: the served routes that replay or
//! discard a dead-lettered content verification job, erasure job, or hook
//! delivery.
//!
//! Only a profile the item's policy lists in `recoveryProfiles` acts; an
//! operator that may only read the item is refused, and every other caller
//! is answered as for a missing item. An action names the generation it
//! read and is refused at any other; it is written to the journal before it
//! changes anything, and refused when that entry cannot be written. A
//! repeated command under its idempotency key answers the first outcome and
//! changes nothing. A discard is final: a discarded verification never
//! releases its version, a discarded delivery is never sent again, and an
//! owed erasure is never discarded.
//!
//! Every test runs in its own schema inside the database named by
//! `DOCUMENTS_TEST_DATABASE_URL`; without it every test fails on the spot.

mod support;

use registry_documents::audit::DocumentsAudit;
use registry_documents::runtime::prepare_with_verifier;
use registry_documents_core::ProblemCode;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_hooks::delivery::DeliveryOutcome;
use serde_json::{json, Value};
use support::operator::{
    dead_letter_verifications, dead_lettered_erasure, fail_hook_deliveries, hook_delivery,
    operator_deployment as deployment, start, uploaded, without_trace, DELIVERY_OPERATOR,
    ERASURE_JOBS, HOOK_DELIVERIES, IDLE_OPERATOR, OPERATOR, POLICY_A, POLICY_B, VERIFICATION_JOBS,
};
use support::{
    Answer, Api, Deployment, FakeVerifier, Principal, APP, APPROVE, CITIZEN, READER, UNAVAILABLE,
};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The event every operator action's own journal entries carry.
const OPERATOR_ACTION_EVENT: &str = "documents.operator-action";

const REASON: &str = "the verifier answers again after its outage";

/// The body of an action at `generation`.
fn body(generation: i64) -> Value {
    json!({"expectedGeneration": generation, "reason": REASON})
}

/// Send `action` on the item at `item` as `caller`, under `key`.
async fn act(
    api: &Api,
    caller: Principal,
    item: &str,
    action: &str,
    key: &str,
    body: &Value,
) -> Answer {
    api.send_json(
        caller,
        axum::http::Method::POST,
        &format!("{item}/{action}"),
        Some(key),
        body,
    )
    .await
}

/// Send `action` at `generation` under a fresh key.
async fn act_at(api: &Api, caller: Principal, item: &str, action: &str, generation: i64) -> Answer {
    act(
        api,
        caller,
        item,
        action,
        &Uuid::new_v4().to_string(),
        &body(generation),
    )
    .await
}

fn ok(answer: &Answer) -> Value {
    assert_eq!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    answer.json()
}

/// The state and generation of the verification job of `version`.
async fn verification_job(deployment: &Deployment, version: &str) -> (String, i64) {
    let state = deployment
        .scalar(&format!(
            "SELECT state FROM documents_verification_jobs WHERE version_id = '{version}'"
        ))
        .await;
    let generation = deployment
        .scalar(&format!(
            "SELECT generation FROM documents_verification_jobs WHERE version_id = '{version}'"
        ))
        .await;
    (state, generation)
}

/// The state and generation of the erasure job of `version`.
async fn erasure_job(deployment: &Deployment, version: &str) -> (String, i64) {
    let state = deployment
        .scalar(&format!(
            "SELECT state FROM documents_erasure_jobs WHERE version_id = '{version}'"
        ))
        .await;
    let generation = deployment
        .scalar(&format!(
            "SELECT generation FROM documents_erasure_jobs WHERE version_id = '{version}'"
        ))
        .await;
    (state, generation)
}

/// The state, generation, and attempt of one hook delivery.
async fn delivery_row(deployment: &Deployment, event: Uuid) -> (String, i64, i16) {
    let row = deployment
        .admin
        .query_one(
            &format!(
                "SELECT state, generation, attempt
                   FROM {}.registry_webhook_delivery_state WHERE event_id = $1",
                deployment.schema
            ),
            &[&event],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1), row.get(2))
}

/// The journal entries whose record names `event`.
fn entries_of(deployment: &Deployment, event: &str) -> Vec<Value> {
    deployment
        .audit_entries()
        .into_iter()
        .filter(|entry| entry["record"]["event"] == event)
        .collect()
}

/// The dispatcher's own replay entries for the verification of `version`.
fn verification_replays(deployment: &Deployment, version: &str) -> Vec<Value> {
    entries_of(deployment, "documents.content-verification")
        .into_iter()
        .filter(|entry| {
            entry["record"]["transition"] == "replayed" && entry["record"]["versionId"] == version
        })
        .collect()
}

fn failing_audit() -> DocumentsAudit {
    struct Refusing;
    impl std::io::Write for Refusing {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("the audit destination refuses"))
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("the audit destination refuses"))
        }
    }
    DocumentsAudit::new(
        AuditWriter::from_line_sink(Box::new(Refusing), support::TEST_POSTURE.posture),
        AuditProfile::production_from_secret_bytes(zeroize::Zeroizing::new(
            b"documents-test-audit-key-not-a-secret".to_vec(),
        ))
        .unwrap()
        .key_hasher(),
    )
}

/// A receiver that refuses the first `refusals` deliveries and accepts
/// every one after.
async fn receiver(refusals: u64) -> MockServer {
    let receiver = MockServer::start().await;
    if refusals > 0 {
        Mock::given(method("POST"))
            .and(path("/document-events"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(refusals)
            .mount(&receiver)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/document-events"))
        .respond_with(ResponseTemplate::new(204))
        .mount(&receiver)
        .await;
    receiver
}

/// One approved document under policy A whose ready event's delivery is
/// dead-lettered after both attempts, and the delivery's item path.
async fn dead_lettered_delivery(
    deployment: &Deployment,
    prepared: &registry_documents::runtime::Prepared,
    api: &Api,
    seed: u8,
) -> (String, String, Uuid, String) {
    let (document, version) = uploaded(api, POLICY_A, seed).await;
    assert_eq!(prepared.verify_due().await, 1);
    fail_hook_deliveries(deployment, prepared, 2).await;
    let (event, delivery) = hook_delivery(deployment, "document-version.ready", &document).await;
    assert_eq!(delivery_row(deployment, event).await.0, "dead-lettered");
    let item = format!("{HOOK_DELIVERIES}/{event}/{delivery}");
    (document, version, event, item)
}

#[tokio::test]
async fn a_replay_returns_each_family_to_pending_under_the_next_generation_and_it_completes() {
    let mut deployment = deployment().await;
    let receiver = receiver(2).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;

    // Verification: the verifier was down, the job dead-lettered; replayed,
    // it verifies and the version becomes ready.
    let (document, version) = uploaded(&api, POLICY_A, 1).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    let view = ok(&act_at(&api, OPERATOR, &item, "replay", 1).await);
    assert_eq!(view["versionId"], version);
    assert_eq!(view["state"], "pending");
    assert_eq!(view["generation"], 2);
    assert_eq!(view["attempt"], 0);
    assert_eq!(view, ok(&api.get(OPERATOR, &item).await));
    verifier.answer(APPROVE);
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("delivered".to_owned(), 2)
    );
    assert_eq!(
        api.read(CITIZEN, &document).await.json()["version"]["status"],
        "ready"
    );

    // Hook delivery: the ready event the verdict captured fails twice and
    // is dead-lettered; replayed, it is delivered.
    let (event, delivery) = hook_delivery(&deployment, "document-version.ready", &document).await;
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("dead-lettered".to_owned(), 1, 2)
    );
    let item = format!("{HOOK_DELIVERIES}/{event}/{delivery}");
    let view = ok(&act_at(&api, OPERATOR, &item, "replay", 1).await);
    assert_eq!(view["state"], "pending");
    assert_eq!(view["generation"], 2);
    assert_eq!(view["attempt"], 0);
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Delivered
    );
    assert_eq!(delivery_row(&deployment, event).await.0, "delivered");
    assert_eq!(receiver.received_requests().await.unwrap().len(), 3);

    // Erasure: the custodian's removal is owed; the dead-lettered job,
    // replayed, erases the bytes.
    let (document, version) = uploaded(&api, POLICY_B, 2).await;
    dead_lettered_erasure(&deployment, &api, APP, &document, 1).await;
    deployment
        .execute(&format!(
            "UPDATE documents_versions
                SET erasure_requested_at = erasure_requested_at - interval '2 days',
                    erasure_due_at = now() - interval '1 second'
              WHERE version_id = '{version}'"
        ))
        .await;
    let item = format!("{ERASURE_JOBS}/{version}");
    let view = ok(&act_at(&api, OPERATOR, &item, "replay", 1).await);
    assert_eq!(view["state"], "pending");
    assert_eq!(view["generation"], 2);
    assert_eq!(view["attempt"], 0);
    prepared.erase_due().await;
    assert_eq!(
        erasure_job(&deployment, &version).await,
        ("delivered".to_owned(), 2)
    );
    let erased: String = deployment
        .scalar(&format!(
            "SELECT erasure_state FROM documents_versions WHERE version_id = '{version}'"
        ))
        .await;
    assert_eq!(erased, "erased");

    // Each action is journaled by the operator's reference, before and
    // after, with a keyed reference to its reason and never the text.
    let actions = entries_of(&deployment, OPERATOR_ACTION_EVENT);
    assert_eq!(actions.len(), 6, "{actions:?}");
    for pair in actions.chunks(2) {
        let (request, response) = (&pair[0], &pair[1]);
        assert_eq!(request["phase"], "request");
        assert_eq!(response["phase"], "response");
        assert_eq!(request["correlation"], response["correlation"]);
        assert_eq!(request["record"]["action"], "replay");
        assert_eq!(request["record"]["expectedGeneration"], 1);
        assert!(request["record"]["actor"].is_string());
        assert!(request["record"]["reasonReference"].is_string());
        assert_eq!(response["record"]["outcome"], "replayed");
        assert_eq!(response["record"]["generation"], 2);
    }
    let families: Vec<&Value> = actions
        .iter()
        .step_by(2)
        .map(|entry| &entry["record"]["family"])
        .collect();
    assert_eq!(
        families,
        [
            &json!("verification-job"),
            &json!("hook-delivery"),
            &json!("erasure-job")
        ]
    );
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(!journal.contains(REASON));
    assert!(!journal.contains(OPERATOR.subject));
}

#[tokio::test]
async fn concurrent_replays_of_one_item_commit_exactly_once() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 3).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");

    let (first, second) = tokio::join!(
        act_at(&api, OPERATOR, &item, "replay", 1),
        act_at(&api, OPERATOR, &item, "replay", 1),
    );
    let (won, lost) = if first.status == 200 {
        (first, second)
    } else {
        (second, first)
    };
    assert_eq!(ok(&won)["generation"], 2);
    lost.assert_problem(ProblemCode::OperatorGenerationMismatch);
    assert_eq!(lost.json()["currentGeneration"], 2);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );
    let replays = verification_replays(&deployment, &version);
    let committed = replays
        .iter()
        .filter(|entry| entry["record"]["outcome"] == "committed")
        .count();
    assert_eq!(committed, 1, "{replays:?}");
}

#[tokio::test]
async fn a_stale_generation_or_live_work_is_refused_and_changes_nothing() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, dead) = uploaded(&api, POLICY_A, 4).await;
    let (_, live) = uploaded(&api, POLICY_A, 5).await;
    dead_letter_verifications(&deployment, &prepared, &[&dead]).await;

    for action in ["replay", "discard"] {
        let refused = act_at(
            &api,
            OPERATOR,
            &format!("{VERIFICATION_JOBS}/{dead}"),
            action,
            2,
        )
        .await;
        refused.assert_problem(ProblemCode::OperatorGenerationMismatch);
        assert_eq!(refused.json()["currentGeneration"], 1);
        assert_eq!(
            verification_job(&deployment, &dead).await,
            ("dead-lettered".to_owned(), 1)
        );

        let refused = act_at(
            &api,
            OPERATOR,
            &format!("{VERIFICATION_JOBS}/{live}"),
            action,
            1,
        )
        .await;
        refused.assert_problem(ProblemCode::OperatorNotDeadLettered);
        assert!(refused.json().get("currentGeneration").is_none());
        assert_eq!(
            verification_job(&deployment, &live).await,
            ("pending".to_owned(), 1)
        );
    }
    assert!(verification_replays(&deployment, &dead).is_empty());
}

#[tokio::test]
async fn a_repeated_command_answers_its_first_outcome_and_another_body_under_its_key_is_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 6).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    let key = "operator-replay-0001";

    let first = ok(&act(&api, OPERATOR, &item, "replay", key, &body(1)).await);
    let again = act(&api, OPERATOR, &item, "replay", key, &body(1)).await;
    assert_eq!(ok(&again), first);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );
    // The change was made, and journaled by the dispatcher, once.
    assert_eq!(verification_replays(&deployment, &version).len(), 2);
    let actions = entries_of(&deployment, OPERATOR_ACTION_EVENT);
    let outcomes: Vec<&Value> = actions
        .iter()
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| &entry["record"]["outcome"])
        .collect();
    assert_eq!(outcomes, [&json!("replayed"), &json!("repeated")]);

    // Another body under the key is refused and changes nothing.
    let reused = act(
        &api,
        OPERATOR,
        &item,
        "replay",
        key,
        &json!({"expectedGeneration": 1, "reason": "another reason"}),
    )
    .await;
    reused.assert_problem(ProblemCode::IdempotencyKeyReused);
    let reused = act(&api, OPERATOR, &item, "replay", key, &body(2)).await;
    reused.assert_problem(ProblemCode::IdempotencyKeyReused);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );

    // The key belongs to its operation and item: the same key on the
    // discard of this item is a new command, refused on its own merits.
    act(&api, OPERATOR, &item, "discard", key, &body(1))
        .await
        .assert_problem(ProblemCode::OperatorGenerationMismatch);
}

#[tokio::test]
async fn an_action_whose_audit_request_cannot_be_written_is_refused_and_changes_nothing() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (version, event, delivery_item) = {
        let (prepared, api) = start(&deployment, &verifier).await;
        let (_, version, event, item) =
            dead_lettered_delivery(&deployment, &prepared, &api, 7).await;
        deployment
            .execute(&format!(
                "UPDATE documents_verification_jobs
                    SET state = 'dead-lettered', attempt = 1, delivered_at = NULL,
                        dead_lettered_at = now()
                  WHERE version_id = '{version}'"
            ))
            .await;
        (version, event, item)
    };
    let journal = deployment.audit_entries().len();

    let failing =
        prepare_with_verifier(&deployment.runtime, verifier.clone(), support::TEST_POSTURE)
            .await
            .expect("the runtime prepares again")
            .with_audit(failing_audit());
    let api = Api::new(&failing);
    for (item, action) in [
        (format!("{VERIFICATION_JOBS}/{version}"), "replay"),
        (format!("{VERIFICATION_JOBS}/{version}"), "discard"),
        (delivery_item.clone(), "replay"),
        (delivery_item.clone(), "discard"),
    ] {
        act_at(&api, OPERATOR, &item, action, 1)
            .await
            .assert_problem(ProblemCode::ServiceUnavailable);
    }
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("dead-lettered".to_owned(), 1, 2)
    );
    let keys: i64 = deployment
        .scalar("SELECT count(*) FROM documents_idempotency")
        .await;
    // Only the upload's reservation holds a key.
    assert_eq!(keys, 1);
    assert_eq!(deployment.audit_entries().len(), journal);
}

#[tokio::test]
async fn only_a_recovery_profile_acts_and_another_policy_s_item_is_not_found() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, in_a) = uploaded(&api, POLICY_A, 8).await;
    let (_, in_b) = uploaded(&api, POLICY_B, 9).await;
    dead_letter_verifications(&deployment, &prepared, &[&in_a, &in_b]).await;
    let item_a = format!("{VERIFICATION_JOBS}/{in_a}");
    let item_b = format!("{VERIFICATION_JOBS}/{in_b}");

    // The delivery operator reads policy A's job but may not act on it.
    assert_eq!(api.get(DELIVERY_OPERATOR, &item_a).await.status, 200);
    for action in ["replay", "discard"] {
        act_at(&api, DELIVERY_OPERATOR, &item_a, action, 1)
            .await
            .assert_problem(ProblemCode::ProfileNotAuthorized);
    }
    // A version with no erasure job has nothing to act on.
    act_at(
        &api,
        DELIVERY_OPERATOR,
        &format!("{ERASURE_JOBS}/{in_a}"),
        "discard",
        1,
    )
    .await
    .assert_problem(ProblemCode::ResourceNotFound);

    // Policy B's job, an unknown job, a malformed id, and every caller that
    // operates nothing answer the same not-found.
    let reference = act_at(
        &api,
        OPERATOR,
        &format!("{VERIFICATION_JOBS}/{}", Uuid::new_v4()),
        "replay",
        1,
    )
    .await;
    reference.assert_problem(ProblemCode::ResourceNotFound);
    let reference = without_trace(&reference);
    for (caller, item) in [
        (DELIVERY_OPERATOR, item_b.clone()),
        (DELIVERY_OPERATOR, format!("{VERIFICATION_JOBS}/not-a-uuid")),
        (
            DELIVERY_OPERATOR,
            format!(
                "{HOOK_DELIVERIES}/{}/document-version-ready",
                Uuid::new_v4()
            ),
        ),
        (IDLE_OPERATOR, item_a.clone()),
        (APP, item_a.clone()),
        (CITIZEN, item_a.clone()),
        (READER, item_b.clone()),
    ] {
        for action in ["replay", "discard"] {
            let answer = act_at(&api, caller, &item, action, 1).await;
            answer.assert_problem(ProblemCode::ResourceNotFound);
            assert_eq!(without_trace(&answer), reference, "{caller:?} {item}");
        }
    }
    for version in [&in_a, &in_b] {
        assert_eq!(
            verification_job(&deployment, version).await,
            ("dead-lettered".to_owned(), 1)
        );
    }

    // The request itself is checked: a key, and a closed body.
    let missing_key = api
        .send_json(
            OPERATOR,
            axum::http::Method::POST,
            &format!("{item_a}/replay"),
            None,
            &body(1),
        )
        .await;
    missing_key.assert_problem(ProblemCode::RequestInvalid);
    for refused in [
        json!({"expectedGeneration": 1}),
        json!({"expectedGeneration": 1, "reason": REASON, "force": true}),
        json!({"expectedGeneration": "1", "reason": REASON}),
    ] {
        act(&api, OPERATOR, &item_a, "replay", "k-shape", &refused)
            .await
            .assert_problem(ProblemCode::RequestUnprocessable);
    }
    for refused in [
        json!({"expectedGeneration": 0, "reason": REASON}),
        json!({"expectedGeneration": 1, "reason": ""}),
        json!({"expectedGeneration": 1, "reason": "r".repeat(501)}),
        json!({"expectedGeneration": 1, "reason": "two\nlines"}),
    ] {
        act(&api, OPERATOR, &item_a, "replay", "k-value", &refused)
            .await
            .assert_problem(ProblemCode::RequestUnprocessable);
    }
    assert_eq!(
        verification_job(&deployment, &in_a).await,
        ("dead-lettered".to_owned(), 1)
    );

    // The operator listed in recoveryProfiles acts on both policies.
    ok(&act_at(&api, OPERATOR, &item_a, "replay", 1).await);
    ok(&act_at(&api, OPERATOR, &item_b, "replay", 1).await);
}

#[tokio::test]
async fn a_discarded_verification_never_releases_its_version() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, 10).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");

    let view = ok(&act_at(&api, OPERATOR, &item, "discard", 1).await);
    assert_eq!(view["state"], "expired");
    assert_eq!(view["generation"], 2);
    assert!(view.get("failureClass").is_none());
    assert_eq!(view, ok(&api.get(OPERATOR, &item).await));

    // The verifier answers again: nothing is attempted, nothing released.
    verifier.answer(APPROVE);
    assert_eq!(prepared.verify_due().await, 0);
    let read = api.read(CITIZEN, &document).await.json();
    assert_ne!(read["version"]["status"], "ready");
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
    api.grant(CITIZEN, &document, &version, READER.subject, None)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);

    // A discard is final: it is neither replayed nor discarded again.
    for action in ["replay", "discard"] {
        act_at(&api, OPERATOR, &item, action, 2)
            .await
            .assert_problem(ProblemCode::OperatorNotDeadLettered);
    }

    // A later verifier binding does not verify it again either.
    drop((prepared, api));
    let rebound = FakeVerifier::new("binding-b", APPROVE);
    let (prepared, api) = start(&deployment, &rebound).await;
    assert_eq!(prepared.verify_due().await, 0);
    let (state, eligibility): (String, String) = (
        deployment
            .scalar(&format!(
                "SELECT verification_state FROM documents_versions WHERE version_id = '{version}'"
            ))
            .await,
        deployment
            .scalar(&format!(
                "SELECT eligibility FROM documents_versions WHERE version_id = '{version}'"
            ))
            .await,
    );
    assert_eq!(
        (state.as_str(), eligibility.as_str()),
        ("pending", "suspended")
    );
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);

    // Its custodian may still remove it.
    let erased = api.erase(CITIZEN, &document).await;
    assert_eq!(
        erased.status,
        200,
        "{}",
        String::from_utf8_lossy(&erased.body)
    );

    let actions = entries_of(&deployment, OPERATOR_ACTION_EVENT);
    assert_eq!(actions[0]["record"]["action"], "discard");
    assert_eq!(actions[1]["record"]["outcome"], "discarded");
}

#[tokio::test]
async fn an_owed_erasure_is_never_discarded() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_B, 11).await;
    assert_eq!(prepared.verify_due().await, 1);
    dead_lettered_erasure(&deployment, &api, APP, &document, 1).await;
    let held = || async {
        deployment
            .scalar::<i64>(&format!(
                "SELECT count(*) FROM documents_contents WHERE version_id = '{version}'"
            ))
            .await
    };
    assert_eq!(held().await, 1);
    let item = format!("{ERASURE_JOBS}/{version}");

    let refused = act_at(&api, OPERATOR, &item, "discard", 1).await;
    refused.assert_problem(ProblemCode::OperatorErasureDiscardRefused);
    assert!(refused.json()["detail"]
        .as_str()
        .unwrap()
        .contains("pause erasure"));
    assert_eq!(
        erasure_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let erasure: String = deployment
        .scalar(&format!(
            "SELECT erasure_state FROM documents_versions WHERE version_id = '{version}'"
        ))
        .await;
    assert_eq!(erasure, "pending");
    assert_eq!(held().await, 1);
    assert_eq!(
        ok(&api.get(OPERATOR, &item).await)["state"],
        "dead-lettered"
    );
}

#[tokio::test]
async fn a_discarded_hook_delivery_is_never_sent_again_and_keeps_its_attempts() {
    let mut deployment = deployment().await;
    let receiver = receiver(u64::MAX).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, _, event, item) = dead_lettered_delivery(&deployment, &prepared, &api, 12).await;
    let sent = receiver.received_requests().await.unwrap().len();
    assert_eq!(sent, 2);

    // An operator that may only read the delivery may not discard it.
    act_at(&api, DELIVERY_OPERATOR, &item, "discard", 1)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);

    let view = ok(&act_at(&api, OPERATOR, &item, "discard", 1).await);
    assert_eq!(view["state"], "expired");
    assert_eq!(view["generation"], 2);
    assert_eq!(view["attempt"], 2);
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("expired".to_owned(), 2, 2)
    );

    // Never sent again, and still listed with its attempts.
    assert_eq!(
        prepared.deliver_hooks_once().await.unwrap(),
        DeliveryOutcome::Idle
    );
    assert_eq!(receiver.received_requests().await.unwrap().len(), sent);
    let listed = ok(&api
        .get(OPERATOR, &format!("{HOOK_DELIVERIES}?state=expired"))
        .await);
    let items = listed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0], view);
    for action in ["replay", "discard"] {
        act_at(&api, OPERATOR, &item, action, 2)
            .await
            .assert_problem(ProblemCode::OperatorNotDeadLettered);
    }

    // The platform journals the discard under the operator's own pair.
    let discards: Vec<Value> = entries_of(&deployment, "documents.hook-delivery")
        .into_iter()
        .filter(|entry| entry["record"]["outcome"] == "discard-committed")
        .collect();
    assert_eq!(discards.len(), 1);
    let actions = entries_of(&deployment, OPERATOR_ACTION_EVENT);
    let outcomes: Vec<&Value> = actions
        .iter()
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| &entry["record"]["outcome"])
        .collect();
    assert!(outcomes.contains(&&json!("discarded")), "{outcomes:?}");
}

#[tokio::test]
async fn a_verification_of_content_being_removed_is_not_replayed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, 13).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let erased = api.erase(CITIZEN, &document).await;
    assert_eq!(
        erased.status,
        200,
        "{}",
        String::from_utf8_lossy(&erased.body)
    );

    act_at(
        &api,
        OPERATOR,
        &format!("{VERIFICATION_JOBS}/{version}"),
        "replay",
        1,
    )
    .await
    .assert_problem(ProblemCode::OperatorNotRecoverable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    // The removal is not blocked by the job: it may still be discarded.
    let view = ok(&act_at(
        &api,
        OPERATOR,
        &format!("{VERIFICATION_JOBS}/{version}"),
        "discard",
        1,
    )
    .await);
    assert_eq!(view["state"], "expired");
}
