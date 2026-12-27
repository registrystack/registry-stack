// SPDX-License-Identifier: Apache-2.0

//! Database-backed operator action tests: the served routes that replay or
//! discard a dead-lettered content verification job, erasure job, or hook
//! delivery.
//!
//! Only a profile the item's policy lists in `recoveryProfiles` acts; an
//! operator that may only read the item is refused, and every other caller
//! is answered as for a missing item. An action names the generation it
//! read and is refused at any other; it is written to the journal, with its
//! reason code and operator reference in clear, before it changes anything,
//! and refused when that entry cannot be written. A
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
    dead_letter_verifications, dead_lettered_erasure, erase_removed, fail_hook_deliveries,
    hook_delivery, operator_deployment as deployment, operator_deployment_of, operator_project,
    project_with_an_unoperated_policy, project_with_divided_operators, retire_policy_of, start,
    uploaded, without_policy, without_trace, DELIVERY_OPERATOR, ERASURE_JOBS, HOOK_DELIVERIES,
    IDLE_OPERATOR, OPERATOR, POLICY_A, POLICY_B, RETIRED_POLICY, UNOPERATED_POLICY,
    VERIFICATION_JOBS,
};
use support::{
    Answer, Api, Deployment, FakeVerifier, Principal, APP, APPROVE, CITIZEN, READER, UNAVAILABLE,
};
use uuid::Uuid;
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

/// The event every operator action's own journal entries carry.
const OPERATOR_ACTION_EVENT: &str = "documents.operator-action";

const REASON_CODE: &str = "dependency-restored";
const OPERATOR_REFERENCE: &str = "OPS-1042";

/// The body of an action at `generation`.
fn body(generation: i64) -> Value {
    json!({"expectedGeneration": generation, "reasonCode": REASON_CODE, "operatorReference": OPERATOR_REFERENCE})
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
    // after, with its reason code and operator reference in clear.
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
        assert!(request["record"].get("reasonReference").is_none());
        for entry in [request, response] {
            assert_eq!(entry["record"]["reasonCode"], REASON_CODE, "{entry}");
            assert_eq!(
                entry["record"]["operatorReference"], OPERATOR_REFERENCE,
                "{entry}"
            );
        }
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

    // Another body under the key is refused and changes nothing: another
    // generation, another reason code, another operator reference, or none.
    for other in [
        body(2),
        json!({"expectedGeneration": 1, "reasonCode": "configuration-corrected", "operatorReference": OPERATOR_REFERENCE}),
        json!({"expectedGeneration": 1, "reasonCode": REASON_CODE, "operatorReference": "OPS-1043"}),
        json!({"expectedGeneration": 1, "reasonCode": REASON_CODE}),
    ] {
        act(&api, OPERATOR, &item, "replay", key, &other)
            .await
            .assert_problem(ProblemCode::IdempotencyKeyReused);
    }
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
    let (version, event, delivery_item, erased) = {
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
        let (document, erased) = uploaded(&api, POLICY_B, 18).await;
        assert_eq!(prepared.verify_due().await, 1);
        dead_lettered_erasure(&deployment, &api, APP, &document, 1).await;
        (version, event, item, erased)
    };
    let journal = deployment.audit_entries().len();
    let keys = || async {
        deployment
            .scalar::<i64>("SELECT count(*) FROM documents_idempotency")
            .await
    };
    let held_keys = keys().await;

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
        (format!("{ERASURE_JOBS}/{erased}"), "replay"),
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
    assert_eq!(
        erasure_job(&deployment, &erased).await,
        ("dead-lettered".to_owned(), 1)
    );
    // Only the uploads' reservations hold a key; no refused action does.
    assert_eq!(keys().await, held_keys);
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
    missing_key.assert_problem(ProblemCode::IdempotencyKeyInvalid);
    // A free-text reason is no longer a member, alone or beside a code.
    let free_text = "the citizen Jane Doe called about her permit";
    for refused in [
        json!({"expectedGeneration": 1}),
        json!({"expectedGeneration": 1, "reason": free_text}),
        json!({"expectedGeneration": 1, "reasonCode": REASON_CODE, "reason": free_text}),
        json!({"expectedGeneration": 1, "reasonCode": REASON_CODE, "force": true}),
        json!({"expectedGeneration": "1", "reasonCode": REASON_CODE}),
        json!({"expectedGeneration": 1, "reasonCode": "because"}),
        json!({"expectedGeneration": 1, "reasonCode": "Dependency-Restored"}),
    ] {
        act(&api, OPERATOR, &item_a, "replay", "k-shape", &refused)
            .await
            .assert_problem(ProblemCode::RequestUnprocessable);
    }
    for refused in [
        json!({"expectedGeneration": 0, "reasonCode": REASON_CODE}),
        // `other` and `incident` name an operator reference.
        json!({"expectedGeneration": 1, "reasonCode": "other"}),
        json!({"expectedGeneration": 1, "reasonCode": "incident"}),
    ] {
        act(&api, OPERATOR, &item_a, "replay", "k-value", &refused)
            .await
            .assert_problem(ProblemCode::RequestUnprocessable);
    }
    // An operator reference outside the grammar, such as a sentence about a
    // person, is refused, and neither the answer nor the journal repeats it.
    let sentence = "Jane Doe asked twice";
    for reference in [sentence, "", "-OPS-1", "OPS-1\n", &"A".repeat(65)] {
        let refused = act(
            &api,
            OPERATOR,
            &item_a,
            "replay",
            "k-reference",
            &json!({"expectedGeneration": 1, "reasonCode": "other", "operatorReference": reference}),
        )
        .await;
        refused.assert_problem(ProblemCode::RequestUnprocessable);
        assert!(
            !String::from_utf8_lossy(&refused.body).contains("Jane"),
            "{}",
            String::from_utf8_lossy(&refused.body)
        );
    }
    let journal = std::fs::read_to_string(deployment.audit_path()).unwrap();
    assert!(!journal.contains("Jane"), "{journal}");
    assert!(!journal.contains("\"reason\""), "{journal}");
    assert_eq!(
        verification_job(&deployment, &in_a).await,
        ("dead-lettered".to_owned(), 1)
    );

    // The operator listed in recoveryProfiles acts on both policies.
    ok(&act_at(&api, OPERATOR, &item_a, "replay", 1).await);
    ok(&act_at(&api, OPERATOR, &item_b, "replay", 1).await);
}

/// Work under a policy the package no longer declares is replayed and
/// discarded only by a profile that every declared policy lists in
/// `recoveryProfiles`. A profile one policy leaves out reads the work and is
/// refused, and an owed erasure is not discarded either. A verification
/// approved after the replay gives neither the custodian nor a recipient the
/// document, and sends no event.
#[tokio::test]
async fn only_recovery_of_every_policy_replays_or_discards_work_under_an_undeclared_one() {
    let (listed, last) = operator_project()
        .replace(
            "operatorProfiles: [operations]\n",
            "operatorProfiles: [operations, delivery-operations]\n",
        )
        .replace(
            "recoveryProfiles: [operations]\n",
            "recoveryProfiles: [operations, delivery-operations]\n",
        )
        .rsplit_once("recoveryProfiles: [operations, delivery-operations]\n")
        .map(|(listed, last)| (listed.to_owned(), last.to_owned()))
        .unwrap();
    let project = format!("{listed}recoveryProfiles: [operations]\n{last}");
    let deployment = operator_deployment_of(&project).await;

    let (document, version, ready_hook, grant_hook) = {
        let verifier = FakeVerifier::new("binding-a", APPROVE);
        let (prepared, api) = start(&deployment, &verifier).await;
        let (document, version) = uploaded(&api, POLICY_A, 60).await;
        assert_eq!(prepared.verify_due().await, 1);
        let shared = api
            .grant(CITIZEN, &document, &version, READER.subject, None)
            .await;
        assert_eq!(shared.status, 201);
        assert_eq!(
            api.download(READER, &document, &version).await.status,
            200,
            "the recipient reads the document while its policy is declared"
        );
        fail_hook_deliveries(&deployment, &prepared, 2).await;
        let mut hooks = Vec::new();
        for trigger in ["document-version.ready", "document-grant.changed"] {
            let (event, delivery) = hook_delivery(&deployment, trigger, &document).await;
            hooks.push(format!("{HOOK_DELIVERIES}/{event}/{delivery}"));
        }
        let grant_hook = hooks.pop().unwrap();
        (document, version, hooks.pop().unwrap(), grant_hook)
    };
    // Another verifier suspends the version and asks for a new verdict,
    // which the verifier cannot give.
    let verifier = FakeVerifier::new("binding-b", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (ended, ended_version) = uploaded(&api, POLICY_A, 61).await;
    dead_letter_verifications(&deployment, &prepared, &[&version, &ended_version]).await;
    let (removed, removed_version) = uploaded(&api, POLICY_B, 62).await;
    dead_lettered_erasure(&deployment, &api, APP, &removed, 1).await;
    retire_policy_of(&deployment, &[&document, &ended, &removed]).await;

    let verification = format!("{VERIFICATION_JOBS}/{version}");
    let ended = format!("{VERIFICATION_JOBS}/{ended_version}");
    let erasure = format!("{ERASURE_JOBS}/{removed_version}");
    for item in [&verification, &ended, &erasure, &ready_hook, &grant_hook] {
        let before = ok(&api.get(OPERATOR, item).await);
        assert_eq!(before["policyId"], RETIRED_POLICY);
        assert_eq!(before["state"], "dead-lettered");
        let generation = before["generation"].as_i64().unwrap();
        assert_eq!(ok(&api.get(DELIVERY_OPERATOR, item).await), before);
        for action in ["replay", "discard"] {
            act_at(&api, DELIVERY_OPERATOR, item, action, generation)
                .await
                .assert_problem(ProblemCode::ProfileNotAuthorized);
            for caller in [IDLE_OPERATOR, APP, CITIZEN, READER] {
                act_at(&api, caller, item, action, generation)
                    .await
                    .assert_problem(ProblemCode::ResourceNotFound);
            }
        }
        assert_eq!(ok(&api.get(OPERATOR, item).await), before);
    }

    act_at(&api, OPERATOR, &erasure, "discard", 1)
        .await
        .assert_problem(ProblemCode::OperatorErasureDiscardRefused);
    for (item, action, state) in [
        (&verification, "replay", "pending"),
        (&ended, "discard", "expired"),
        (&erasure, "replay", "pending"),
        (&ready_hook, "replay", "pending"),
        (&grant_hook, "discard", "expired"),
    ] {
        let generation = ok(&api.get(OPERATOR, item).await)["generation"]
            .as_i64()
            .unwrap();
        let after = ok(&act_at(&api, OPERATOR, item, action, generation).await);
        assert_eq!(after["state"], state, "{item}");
        assert_eq!(after["generation"], generation + 1, "{item}");
        assert_eq!(after["policyId"], RETIRED_POLICY, "{item}");
    }

    let events = "SELECT count(*) FROM registry_outbox";
    let sent: i64 = deployment.scalar(events).await;
    verifier.answer(APPROVE);
    assert_eq!(prepared.verify_due().await, 1);
    assert_eq!(
        deployment
            .scalar::<String>(&format!(
                "SELECT eligibility FROM documents_versions WHERE version_id = '{version}'"
            ))
            .await,
        "releasable"
    );
    assert_eq!(deployment.scalar::<i64>(events).await, sent);
    for caller in [CITIZEN, READER] {
        api.read(caller, &document)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        api.download(caller, &document, &version)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
    }
}

/// The one operator every remaining policy lists recovers the work of a policy
/// a deployment lost, while the version is held. What the lost policy left
/// about an erased version answers as unknown and does not change.
#[tokio::test]
async fn an_operator_of_every_remaining_policy_recovers_only_held_work_of_a_lost_one() {
    let project = without_policy(&project_with_divided_operators(), UNOPERATED_POLICY);
    let deployment = operator_deployment_of(&without_policy(&project, POLICY_B)).await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (erased, erased_version) = uploaded(&api, POLICY_A, 63).await;
    let (held, _) = uploaded(&api, POLICY_A, 64).await;
    assert_eq!(prepared.verify_due().await, 2);
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    let (erased_event, delivery) =
        hook_delivery(&deployment, "document-version.ready", &erased).await;
    let erased_hook = format!("{HOOK_DELIVERIES}/{erased_event}/{delivery}");
    let (event, delivery) = hook_delivery(&deployment, "document-version.ready", &held).await;
    let hook = format!("{HOOK_DELIVERIES}/{event}/{delivery}");
    assert_eq!(api.erase(CITIZEN, &erased).await.status, 200);
    erase_removed(&deployment, &prepared).await;
    verifier.answer(UNAVAILABLE);
    let (stuck, stuck_version) = uploaded(&api, POLICY_A, 65).await;
    dead_letter_verifications(&deployment, &prepared, &[&stuck_version]).await;
    let (owed, owed_version) = uploaded(&api, POLICY_A, 66).await;
    dead_lettered_erasure(&deployment, &api, CITIZEN, &owed, 1).await;
    retire_policy_of(&deployment, &[&erased, &held, &stuck, &owed]).await;

    let left = (
        delivery_row(&deployment, erased_event).await,
        erasure_job(&deployment, &erased_version).await,
    );
    assert_eq!(left.0 .0, "dead-lettered");
    for item in [
        erased_hook,
        format!("{ERASURE_JOBS}/{erased_version}"),
        format!("{VERIFICATION_JOBS}/{erased_version}"),
    ] {
        for action in ["replay", "discard"] {
            act_at(&api, DELIVERY_OPERATOR, &item, action, 1)
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
        }
    }
    assert_eq!(
        left,
        (
            delivery_row(&deployment, erased_event).await,
            erasure_job(&deployment, &erased_version).await,
        )
    );
    for (item, action, state) in [
        (hook, "discard", "expired"),
        (
            format!("{VERIFICATION_JOBS}/{stuck_version}"),
            "replay",
            "pending",
        ),
        (
            format!("{ERASURE_JOBS}/{owed_version}"),
            "replay",
            "pending",
        ),
    ] {
        let after = ok(&act_at(&api, DELIVERY_OPERATOR, &item, action, 1).await);
        assert_eq!(after["state"], state, "{item}");
        assert_eq!(after["generation"], 2, "{item}");
    }
}

/// An erasure that finishes between an action and its read-back does not
/// turn the committed action into a missing item: the operator is answered
/// what it did, and again when it repeats the command under its key because
/// the first answer was lost. Everything else about the erased version is
/// missing from then on, also a new command, and a key names one body.
#[tokio::test]
async fn an_action_answers_what_it_did_when_the_version_is_erased_before_the_read_back() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (owed, owed_version) = uploaded(&api, POLICY_A, 67).await;
    dead_lettered_erasure(&deployment, &api, CITIZEN, &owed, 1).await;
    let (stuck, stuck_version) = uploaded(&api, POLICY_A, 68).await;
    dead_letter_verifications(&deployment, &prepared, &[&stuck_version]).await;
    retire_policy_of(&deployment, &[&owed, &stuck]).await;
    deployment
        .execute(
            "CREATE FUNCTION finish_erasure() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               UPDATE documents_versions
                  SET erasure_state = 'erased', erased_at = now(),
                      erasure_requested_at = coalesce(erasure_requested_at, now()),
                      erasure_due_at = coalesce(erasure_due_at, now())
                WHERE version_id = NEW.version_id;
               RETURN NULL;
             END $$;
             CREATE TRIGGER finish_erasure AFTER UPDATE ON documents_erasure_jobs
                FOR EACH ROW WHEN (NEW.generation = 2) EXECUTE FUNCTION finish_erasure();
             CREATE TRIGGER finish_erasure AFTER UPDATE ON documents_verification_jobs
                FOR EACH ROW WHEN (NEW.generation = 2) EXECUTE FUNCTION finish_erasure();",
        )
        .await;

    for (item, action, outcome, state) in [
        (
            format!("{ERASURE_JOBS}/{owed_version}"),
            "replay",
            "replayed",
            "pending",
        ),
        (
            format!("{VERIFICATION_JOBS}/{stuck_version}"),
            "discard",
            "discarded",
            "expired",
        ),
    ] {
        let first = ok(&act(&api, OPERATOR, &item, action, "raced", &body(1)).await);
        assert_eq!(first["state"], state, "{item}");
        assert_eq!(first["generation"], 2, "{item}");
        let response = response_of_last_action(&deployment);
        assert_eq!(response["record"]["outcome"], outcome, "{response}");
        assert_eq!(response["record"]["generation"], 2, "{response}");
        assert_eq!(response["record"].get("code"), None, "{response}");

        let repeated = ok(&act(&api, OPERATOR, &item, action, "raced", &body(1)).await);
        assert_eq!(repeated, first, "{item}");
        let response = response_of_last_action(&deployment);
        assert_eq!(response["record"]["outcome"], "repeated", "{response}");

        act(&api, OPERATOR, &item, action, "raced", &body(2))
            .await
            .assert_problem(ProblemCode::IdempotencyKeyReused);
        api.get(OPERATOR, &item)
            .await
            .assert_problem(ProblemCode::ResourceNotFound);
        for (caller, key) in [(OPERATOR, "another"), (DELIVERY_OPERATOR, "raced")] {
            act(&api, caller, &item, action, key, &body(2))
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
        }
    }
}

#[tokio::test]
async fn a_service_token_is_refused_by_the_operator_routes_and_changes_nothing() {
    // Only a person replays or discards held work. The project refuses an
    // operator profile for a service, so a service token carrying the
    // operator's own client and scope resolves to no operator.
    let service = Principal {
        kind: "service",
        ..OPERATOR
    };
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 12).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    let before = verification_job(&deployment, &version).await;
    assert_eq!(api.get(OPERATOR, &item).await.status, 200);

    let refused = |answer: Answer| {
        answer.assert_problem(ProblemCode::ProfileNotAuthorized);
        assert_eq!(answer.json()["failedCheck"], "actor-kind");
    };
    for path in [VERIFICATION_JOBS, item.as_str()] {
        refused(api.get(service, path).await);
    }
    for action in ["replay", "discard"] {
        refused(act_at(&api, service, &item, action, before.1).await);
    }
    assert_eq!(verification_job(&deployment, &version).await, before);
}

#[tokio::test]
async fn an_erasure_replay_is_refused_to_a_read_only_operator_and_at_another_generation() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, 17).await;
    assert_eq!(prepared.verify_due().await, 1);
    dead_lettered_erasure(&deployment, &api, CITIZEN, &document, 1).await;
    let item = format!("{ERASURE_JOBS}/{version}");

    // The delivery operator reads policy A's erasure job but may not
    // replay it, and the recovery operator may not replay it at a
    // generation it did not read.
    assert_eq!(api.get(DELIVERY_OPERATOR, &item).await.status, 200);
    act_at(&api, DELIVERY_OPERATOR, &item, "replay", 1)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    let refused = act_at(&api, OPERATOR, &item, "replay", 2).await;
    refused.assert_problem(ProblemCode::OperatorGenerationMismatch);
    assert_eq!(refused.json()["currentGeneration"], 1);
    assert_eq!(
        erasure_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
}

#[tokio::test]
async fn a_hook_delivery_replay_is_refused_to_a_read_only_operator_and_at_another_generation() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, _, event, item) = dead_lettered_delivery(&deployment, &prepared, &api, 18).await;

    // The delivery operator reads policy A's delivery but may not replay
    // it, and the recovery operator may not replay it at a generation it
    // did not read.
    assert_eq!(api.get(DELIVERY_OPERATOR, &item).await.status, 200);
    act_at(&api, DELIVERY_OPERATOR, &item, "replay", 1)
        .await
        .assert_problem(ProblemCode::ProfileNotAuthorized);
    let refused = act_at(&api, OPERATOR, &item, "replay", 2).await;
    refused.assert_problem(ProblemCode::OperatorGenerationMismatch);
    assert_eq!(refused.json()["currentGeneration"], 1);
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("dead-lettered".to_owned(), 1, 2)
    );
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
async fn a_read_only_operator_may_not_act_on_an_erasure_and_another_policy_s_items_are_not_found() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document_a, in_a) = uploaded(&api, POLICY_A, 21).await;
    let (document_b, in_b) = uploaded(&api, POLICY_B, 22).await;
    assert_eq!(prepared.verify_due().await, 2);
    fail_hook_deliveries(&deployment, &prepared, 2).await;
    let (event, delivery) = hook_delivery(&deployment, "document-version.ready", &document_b).await;
    assert_eq!(delivery_row(&deployment, event).await.0, "dead-lettered");
    dead_lettered_erasure(&deployment, &api, CITIZEN, &document_a, 1).await;
    dead_lettered_erasure(&deployment, &api, APP, &document_b, 1).await;

    // The delivery operator reads policy A's erasure job but may not act on
    // it, a discard included.
    let erasure_a = format!("{ERASURE_JOBS}/{in_a}");
    assert_eq!(api.get(DELIVERY_OPERATOR, &erasure_a).await.status, 200);
    for action in ["replay", "discard"] {
        act_at(&api, DELIVERY_OPERATOR, &erasure_a, action, 1)
            .await
            .assert_problem(ProblemCode::ProfileNotAuthorized);
    }

    // Policy B's erasure job and hook delivery exist, and the delivery
    // operator, which cannot read them, finds neither.
    let erasure_b = format!("{ERASURE_JOBS}/{in_b}");
    let delivery_b = format!("{HOOK_DELIVERIES}/{event}/{delivery}");
    for item in [&erasure_b, &delivery_b] {
        assert_eq!(api.get(OPERATOR, item).await.status, 200, "{item}");
        for action in ["replay", "discard"] {
            act_at(&api, DELIVERY_OPERATOR, item, action, 1)
                .await
                .assert_problem(ProblemCode::ResourceNotFound);
        }
    }

    for version in [&in_a, &in_b] {
        assert_eq!(
            erasure_job(&deployment, version).await,
            ("dead-lettered".to_owned(), 1)
        );
    }
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("dead-lettered".to_owned(), 1, 2)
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
    // The removal is not blocked by the job, and once the document is erased
    // the job may still be discarded.
    erase_removed(&deployment, &prepared).await;
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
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

/// How many sessions wait, directly or behind another waiter, on a lock
/// this deployment's admin session holds. It reads `pg_locks`, which is
/// read afresh on every statement, where the activity view would be read
/// once for the admin session's whole open transaction.
const WAITING_BEHIND_ADMIN: &str = "
    WITH RECURSIVE waiting(pid) AS (
        SELECT pid FROM pg_locks
         WHERE NOT granted AND pg_backend_pid() = ANY(pg_blocking_pids(pid))
      UNION
        SELECT lock.pid FROM pg_locks AS lock, waiting
         WHERE NOT lock.granted AND waiting.pid = ANY(pg_blocking_pids(lock.pid)))
    SELECT count(*) FROM waiting";

/// Wait until `settled` holds for the number of sessions waiting behind
/// the admin session: an observed database wait, never a guessed sleep.
async fn settle(deployment: &Deployment, settled: impl Fn(i64) -> bool) {
    tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if settled(deployment.scalar::<i64>(WAITING_BEHIND_ADMIN).await) {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the concurrent work reaches the expected wait");
}

/// The runtime document of a second instance of `deployment`, which writes
/// its own journal, as each instance does.
fn rebound_runtime(deployment: &Deployment) -> std::path::PathBuf {
    let runtime = deployment.directory.path().join("runtime-rebound.yaml");
    let audit = deployment.audit_path().display().to_string();
    let contents = std::fs::read_to_string(&deployment.runtime).unwrap();
    assert!(contents.contains(&audit));
    std::fs::write(
        &runtime,
        contents.replace(
            &audit,
            &deployment
                .directory
                .path()
                .join("audit-rebound.ndjson")
                .display()
                .to_string(),
        ),
    )
    .unwrap();
    runtime
}

/// A discard of a dead-lettered verification and another instance's
/// startup under a new verifier binding run concurrently over one version.
/// The admin session holds the version's row until both wait behind it or
/// have finished, so each starts before the other can commit. When
/// `discard_first`, the discard starts first; otherwise the sweep does. Returns the discard's answer, the second instance, and the
/// document and version.
async fn discard_beside_a_rebinding_start(
    discard_first: bool,
    seed: u8,
) -> (
    Deployment,
    Answer,
    registry_documents::runtime::Prepared,
    Api,
    String,
    String,
) {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_A, seed).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");

    deployment
        .execute(&format!(
            "BEGIN; SELECT 1 FROM documents_versions WHERE version_id = '{version}' FOR UPDATE"
        ))
        .await;
    let rebound = FakeVerifier::new("binding-b", APPROVE);
    let runtime = rebound_runtime(&deployment);
    let starting = || {
        let (runtime, rebound) = (runtime.clone(), rebound.clone());
        tokio::spawn(async move {
            prepare_with_verifier(&runtime, rebound, support::TEST_POSTURE)
                .await
                .expect("the rebound runtime prepares")
        })
    };
    let discarding = || {
        let (api, item) = (api.clone(), item.clone());
        tokio::spawn(async move { act_at(&api, OPERATOR, &item, "discard", 1).await })
    };
    let (rebinding, discard) = if discard_first {
        let discard = discarding();
        settle(&deployment, |waiting| {
            usize::try_from(waiting).unwrap() + usize::from(discard.is_finished()) == 1
        })
        .await;
        let rebinding = starting();
        settle(&deployment, |waiting| {
            usize::try_from(waiting).unwrap()
                + usize::from(discard.is_finished())
                + usize::from(rebinding.is_finished())
                == 2
        })
        .await;
        (rebinding, discard)
    } else {
        let rebinding = starting();
        settle(&deployment, |waiting| waiting == 1).await;
        let discard = discarding();
        settle(&deployment, |waiting| {
            usize::try_from(waiting).unwrap() + usize::from(discard.is_finished()) == 2
        })
        .await;
        (rebinding, discard)
    };
    deployment.execute("COMMIT").await;
    let answer = discard.await.unwrap();
    let rebound_prepared = rebinding.await.unwrap();
    let rebound_api = Api::new(&rebound_prepared);
    drop((prepared, api));
    (
        deployment,
        answer,
        rebound_prepared,
        rebound_api,
        document,
        version,
    )
}

/// The state of every verification job of `version`, by generation.
async fn verification_jobs_of(deployment: &Deployment, version: &str) -> Vec<(String, i64)> {
    deployment
        .admin
        .query(
            &format!(
                "SELECT state, generation FROM {}.documents_verification_jobs
                  WHERE version_id = $1 ORDER BY state, part",
                deployment.schema
            ),
            &[&Uuid::parse_str(version).unwrap()],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

#[tokio::test]
async fn a_discard_committed_while_a_rebinding_sweep_waits_is_never_released() {
    let (deployment, answer, prepared, api, document, version) =
        discard_beside_a_rebinding_start(true, 14).await;
    let view = ok(&answer);
    assert_eq!(view["state"], "expired");
    assert_eq!(view["generation"], 2);

    // The sweep read the discard: the version keeps its one, discarded
    // job, and the later verifier neither attempts nor releases it.
    assert_eq!(
        verification_jobs_of(&deployment, &version).await,
        [("expired".to_owned(), 2)]
    );
    assert_eq!(prepared.verify_due().await, 0);
    api.download(CITIZEN, &document, &version)
        .await
        .assert_problem(ProblemCode::DocumentVersionNotReleasable);
}

#[tokio::test]
async fn a_discard_after_a_rebinding_sweep_read_the_job_is_refused_and_ends_nothing() {
    let (deployment, answer, prepared, _api, _document, version) =
        discard_beside_a_rebinding_start(false, 15).await;
    // The sweep moved the version to the new binding first, so the job the
    // operator read is no longer the version's current job: the discard is
    // refused at the new job's generation and never reported as done.
    answer.assert_problem(ProblemCode::OperatorGenerationMismatch);
    assert_eq!(answer.json()["currentGeneration"], 2);
    let jobs = verification_jobs_of(&deployment, &version).await;
    assert_eq!(jobs.len(), 2, "{jobs:?}");
    assert!(jobs.contains(&("dead-lettered".to_owned(), 1)), "{jobs:?}");
    // The new binding's job continues the version's generations.
    assert!(jobs.contains(&("pending".to_owned(), 2)), "{jobs:?}");
    let outcomes: Vec<Value> = entries_of(&deployment, OPERATOR_ACTION_EVENT)
        .into_iter()
        .filter(|entry| entry["phase"] == "response")
        .map(|entry| entry["record"]["outcome"].clone())
        .collect();
    assert!(!outcomes.contains(&json!("discarded")), "{outcomes:?}");
    // The version is verified under the new binding like any other.
    assert_eq!(prepared.verify_due().await, 1);
}

#[tokio::test]
async fn an_action_s_idempotency_record_binds_its_reason_code_and_operator_reference() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 16).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    let key = "operator-discard-0001";
    let first_body = json!({"expectedGeneration": 1, "reasonCode": "reupload-required"});

    // A repeat under the key answers the first outcome; another reason code
    // or an operator reference under the key is another command.
    let first = ok(&act(&api, OPERATOR, &item, "discard", key, &first_body).await);
    assert_eq!(
        ok(&act(&api, OPERATOR, &item, "discard", key, &first_body).await),
        first
    );
    for other in [
        json!({"expectedGeneration": 1, "reasonCode": "other", "operatorReference": OPERATOR_REFERENCE}),
        json!({"expectedGeneration": 1, "reasonCode": "reupload-required", "operatorReference": OPERATOR_REFERENCE}),
    ] {
        act(&api, OPERATOR, &item, "discard", key, &other)
            .await
            .assert_problem(ProblemCode::IdempotencyKeyReused);
    }
    let actions = entries_of(&deployment, OPERATOR_ACTION_EVENT);
    let codes: Vec<&Value> = actions
        .iter()
        .map(|entry| &entry["record"]["reasonCode"])
        .collect();
    // The two refused repeats journal their own code before they are
    // refused; a refusal's response entry names only its problem.
    assert!(codes.contains(&&json!("reupload-required")), "{actions:?}");
    assert!(codes.contains(&&json!("other")), "{actions:?}");
}

/// The response entry of the one operator action journaled under `key`'s
/// request, found by the request's correlation.
fn response_of_last_action(deployment: &Deployment) -> Value {
    let actions = entries_of(deployment, OPERATOR_ACTION_EVENT);
    let request = actions
        .iter()
        .rev()
        .find(|entry| entry["phase"] == "request")
        .expect("an action request entry");
    actions
        .iter()
        .find(|entry| {
            entry["phase"] == "response" && entry["correlation"] == request["correlation"]
        })
        .expect("its response entry")
        .clone()
}

/// Refuse every idempotency record insert, so an action fails after the
/// change it made committed on its own connection, or before its own
/// transaction commits.
async fn refuse_idempotency_records(deployment: &Deployment) {
    deployment
        .execute(
            "CREATE FUNCTION refuse_key() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN RAISE EXCEPTION 'injected idempotency failure'; END $$;
             CREATE TRIGGER refuse_key BEFORE INSERT ON documents_idempotency
                FOR EACH ROW EXECUTE FUNCTION refuse_key();",
        )
        .await;
}

#[tokio::test]
async fn a_replay_that_committed_before_its_key_failed_is_journaled_as_replayed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 17).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    refuse_idempotency_records(&deployment).await;

    // The dispatcher's replay commits on its own connection; recording the
    // key then fails, so the caller is answered unavailable.
    act(&api, OPERATOR, &item, "replay", "replay-unkeyed", &body(1))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );
    // The journal says what committed, by whom and why, and that the
    // caller was answered with an outage. It never says refused.
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "replayed", "{response}");
    assert_eq!(response["record"]["generation"], 2, "{response}");
    assert_eq!(
        response["record"]["code"], "service.unavailable",
        "{response}"
    );
    assert_eq!(response["record"]["reasonCode"], REASON_CODE, "{response}");
    assert_eq!(
        response["record"]["operatorReference"], OPERATOR_REFERENCE,
        "{response}"
    );
}

#[tokio::test]
async fn a_replay_whose_caller_went_away_after_it_committed_still_finishes_its_journal_and_key() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 31).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    // Hold the key's insert back, so the action waits after its change
    // committed and before its key and response are written.
    deployment
        .admin
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {}.documents_idempotency IN EXCLUSIVE MODE",
            deployment.schema
        ))
        .await
        .unwrap();
    let responses = || {
        entries_of(&deployment, OPERATOR_ACTION_EVENT)
            .into_iter()
            .filter(|entry| entry["phase"] == "response")
            .count()
    };
    let before = responses();

    let caller = {
        let api = api.clone();
        let item = item.clone();
        tokio::spawn(
            async move { act(&api, OPERATOR, &item, "replay", "caller-gone", &body(1)).await },
        )
    };
    let mut committed = false;
    for _ in 0..3000 {
        if verification_job(&deployment, &version).await.1 == 2 {
            committed = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert!(committed, "the replay committed");
    caller.abort();
    assert!(caller.await.is_err(), "the caller went away");
    deployment.admin.batch_execute("COMMIT").await.unwrap();

    for _ in 0..3000 {
        if responses() > before {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "replayed", "{response}");
    assert_eq!(response["record"]["generation"], 2, "{response}");
    // The key was recorded, so a repeat answers the replay it made.
    let repeated = ok(&act(&api, OPERATOR, &item, "replay", "caller-gone", &body(1)).await);
    assert_eq!(repeated["generation"], 2, "{repeated}");
}

#[tokio::test]
async fn a_discard_whose_key_failed_changes_nothing_and_is_journaled_as_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 18).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    refuse_idempotency_records(&deployment).await;

    // The discard and its key share one transaction, so neither commits.
    act(
        &api,
        OPERATOR,
        &item,
        "discard",
        "discard-unkeyed",
        &body(1),
    )
    .await
    .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "refused", "{response}");
    assert_eq!(
        response["record"]["code"], "service.unavailable",
        "{response}"
    );
}

#[tokio::test]
async fn a_discard_whose_read_back_fails_after_the_commit_is_journaled_as_discarded() {
    let deployment = operator_deployment_of(&project_with_an_unoperated_policy()).await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 19).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    // Once the job is discarded, its document moves to a policy the
    // operator does not read, in the same transaction, so the read after
    // the commit fails.
    deployment
        .execute(&format!(
            "CREATE FUNCTION hide_document() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN
               UPDATE documents_documents AS d SET policy_id = '{UNOPERATED_POLICY}'
                 FROM documents_versions AS v
                WHERE v.version_id = NEW.version_id AND d.document_id = v.document_id;
               RETURN NULL;
             END $$;
             CREATE TRIGGER hide_document AFTER UPDATE ON documents_verification_jobs
                FOR EACH ROW WHEN (NEW.state = 'expired') EXECUTE FUNCTION hide_document();",
        ))
        .await;

    let answer = act(&api, OPERATOR, &item, "discard", "discard-unread", &body(1)).await;
    assert_ne!(
        answer.status,
        200,
        "{}",
        String::from_utf8_lossy(&answer.body)
    );
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("expired".to_owned(), 2)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "discarded", "{response}");
    assert_eq!(response["record"]["generation"], 2, "{response}");
    assert_eq!(
        response["record"]["code"],
        answer.json()["code"],
        "{response}"
    );
    assert_eq!(response["record"]["reasonCode"], REASON_CODE, "{response}");
}

#[tokio::test]
async fn a_discarded_verification_job_is_never_armed_again() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 20).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    ok(&act_at(&api, OPERATOR, &item, "discard", 1).await);
    let part: String = deployment
        .scalar(&format!(
            "SELECT part FROM documents_verification_jobs WHERE version_id = '{version}'"
        ))
        .await;

    // Arming the discarded job's part, as a rebinding sweep would, leaves
    // it expired at its generation.
    let store = registry_documents::runtime::activated_store_for_test(&support::operator::config(
        &deployment,
    ))
    .await
    .unwrap();
    registry_documents::verification::arm_job_for_test(
        &store,
        Uuid::parse_str(&version).unwrap(),
        &part,
    )
    .await
    .unwrap();
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("expired".to_owned(), 2)
    );
    assert_eq!(prepared.verify_due().await, 0);
}

/// Whether `record` is the response entry a job dispatcher or the shared
/// hook delivery writes once an operator's replay or discard committed.
fn committed_response(record: &Value) -> bool {
    matches!(
        record["outcome"].as_str(),
        Some("replay-committed" | "discard-committed")
    ) || (record["transition"] == "replayed" && record["outcome"] == "committed")
}

/// `prepared` with a journal that refuses only the response entry the
/// inner replay or discard writes once its change committed.
fn refusing_committed_responses(
    prepared: registry_documents::runtime::Prepared,
) -> (registry_documents::runtime::Prepared, Api) {
    let prepared = prepared.refusing_audit_entries(committed_response);
    let api = Api::new(&prepared);
    (prepared, api)
}

/// Act on `item` once its inner change commits with no audit response, and
/// prove the action is journaled as `outcome` at generation 2, by whom and
/// why, the caller is answered unavailable, and the key is recorded: a
/// repeat under it answers the item as it stands.
async fn assert_committed_without_its_inner_response(
    deployment: &Deployment,
    api: &Api,
    item: &str,
    action: &str,
    outcome: &str,
) {
    let key = format!("{action}-unaudited");
    act(api, OPERATOR, item, action, &key, &body(1))
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    let response = response_of_last_action(deployment);
    assert_eq!(response["record"]["outcome"], outcome, "{response}");
    assert_eq!(response["record"]["generation"], 2, "{response}");
    assert_eq!(
        response["record"]["code"], "service.unavailable",
        "{response}"
    );
    assert_eq!(response["record"]["reasonCode"], REASON_CODE, "{response}");
    assert_eq!(
        response["record"]["operatorReference"], OPERATOR_REFERENCE,
        "{response}"
    );
    let request = entries_of(deployment, OPERATOR_ACTION_EVENT)
        .into_iter()
        .rev()
        .find(|entry| entry["phase"] == "request")
        .unwrap();
    assert!(request["record"]["actor"].is_string(), "{request}");
    let repeated = ok(&act(api, OPERATOR, item, action, &key, &body(1)).await);
    assert_eq!(repeated["generation"], 2, "{repeated}");
}

#[tokio::test]
async fn a_verification_replay_whose_dispatcher_response_failed_is_journaled_as_replayed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 21).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let (_prepared, api) = refusing_committed_responses(prepared);

    let item = format!("{VERIFICATION_JOBS}/{version}");
    assert_committed_without_its_inner_response(&deployment, &api, &item, "replay", "replayed")
        .await;
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );
}

#[tokio::test]
async fn an_erasure_replay_whose_dispatcher_response_failed_is_journaled_as_replayed() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (document, version) = uploaded(&api, POLICY_B, 22).await;
    dead_lettered_erasure(&deployment, &api, APP, &document, 1).await;
    let (_prepared, api) = refusing_committed_responses(prepared);

    let item = format!("{ERASURE_JOBS}/{version}");
    assert_committed_without_its_inner_response(&deployment, &api, &item, "replay", "replayed")
        .await;
    assert_eq!(
        erasure_job(&deployment, &version).await,
        ("pending".to_owned(), 2)
    );
}

#[tokio::test]
async fn a_hook_replay_whose_delivery_response_failed_is_journaled_as_replayed() {
    let mut deployment = deployment().await;
    let receiver = receiver(2).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, _, event, item) = dead_lettered_delivery(&deployment, &prepared, &api, 23).await;
    let (_prepared, api) = refusing_committed_responses(prepared);

    assert_committed_without_its_inner_response(&deployment, &api, &item, "replay", "replayed")
        .await;
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("pending".to_owned(), 2, 0)
    );
}

#[tokio::test]
async fn a_hook_discard_whose_delivery_response_failed_is_journaled_as_discarded() {
    let mut deployment = deployment().await;
    let receiver = receiver(2).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, _, event, item) = dead_lettered_delivery(&deployment, &prepared, &api, 24).await;
    let (_prepared, api) = refusing_committed_responses(prepared);

    assert_committed_without_its_inner_response(&deployment, &api, &item, "discard", "discarded")
        .await;
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("expired".to_owned(), 2, 2)
    );
}

/// Fail the commit of every update of `table` that matches `when` through
/// a deferred trigger that runs `statement` when the update commits.
async fn fail_commits(deployment: &Deployment, table: &str, when: &str, statement: &str) {
    deployment
        .execute(&format!(
            "CREATE FUNCTION fail_commit() RETURNS trigger LANGUAGE plpgsql AS $$
             BEGIN {statement}; RETURN NULL; END $$;
             CREATE CONSTRAINT TRIGGER fail_commit AFTER UPDATE ON {table}
                DEFERRABLE INITIALLY DEFERRED
                FOR EACH ROW WHEN ({when}) EXECUTE FUNCTION fail_commit();"
        ))
        .await;
}

/// Fail the commit of a verification discard through a deferred trigger
/// that runs `statement` when the discard commits.
async fn fail_discard_commits(deployment: &Deployment, statement: &str) {
    fail_commits(
        deployment,
        "documents_verification_jobs",
        "NEW.state = 'expired'",
        statement,
    )
    .await;
}

/// Ends the session that runs it, so its commit is never confirmed.
const END_SESSION: &str = "PERFORM pg_terminate_backend(pg_backend_pid())";

#[tokio::test]
async fn a_discard_the_server_rolled_back_at_its_commit_is_journaled_as_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 25).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    fail_discard_commits(&deployment, "RAISE EXCEPTION 'injected commit failure'").await;

    let item = format!("{VERIFICATION_JOBS}/{version}");
    act_at(&api, OPERATOR, &item, "discard", 1)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "refused", "{response}");
}

#[tokio::test]
async fn a_discard_whose_connection_ended_at_its_commit_is_journaled_as_unfinished() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 26).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    // The session ends while it commits, so the caller cannot tell from the
    // answer whether the discard committed. The read after it finds the job
    // still dead-lettered, which a commit made visible later would change.
    fail_discard_commits(&deployment, END_SESSION).await;

    let item = format!("{VERIFICATION_JOBS}/{version}");
    act_at(&api, OPERATOR, &item, "discard", 1)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "unfinished", "{response}");
    assert!(response["record"].get("generation").is_none(), "{response}");
    assert_eq!(response["record"]["reasonCode"], REASON_CODE, "{response}");
}

#[tokio::test]
async fn a_replay_the_server_rolled_back_at_its_commit_is_journaled_as_refused() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 28).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    fail_commits(
        &deployment,
        "documents_verification_jobs",
        "NEW.generation > OLD.generation",
        "RAISE EXCEPTION 'injected commit failure'",
    )
    .await;

    let item = format!("{VERIFICATION_JOBS}/{version}");
    act_at(&api, OPERATOR, &item, "replay", 1)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "refused", "{response}");
}

#[tokio::test]
async fn a_replay_whose_session_ended_at_its_commit_is_journaled_as_unfinished() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 29).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    // The read after the failed commit finds the job still dead-lettered,
    // which a commit made visible later would change.
    fail_commits(
        &deployment,
        "documents_verification_jobs",
        "NEW.generation > OLD.generation",
        END_SESSION,
    )
    .await;

    let item = format!("{VERIFICATION_JOBS}/{version}");
    act_at(&api, OPERATOR, &item, "replay", 1)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        verification_job(&deployment, &version).await,
        ("dead-lettered".to_owned(), 1)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "unfinished", "{response}");
    assert!(response["record"].get("generation").is_none(), "{response}");
}

#[tokio::test]
async fn a_hook_discard_whose_session_ended_at_its_commit_is_journaled_as_unfinished() {
    let mut deployment = deployment().await;
    let receiver = receiver(2).await;
    deployment.bind_hooks(&format!("{}/document-events", receiver.uri()));
    let verifier = FakeVerifier::new("binding-a", APPROVE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, _, event, item) = dead_lettered_delivery(&deployment, &prepared, &api, 30).await;
    fail_commits(
        &deployment,
        "registry_webhook_delivery_state",
        "NEW.state = 'expired'",
        END_SESSION,
    )
    .await;

    act_at(&api, OPERATOR, &item, "discard", 1)
        .await
        .assert_problem(ProblemCode::ServiceUnavailable);
    assert_eq!(
        delivery_row(&deployment, event).await,
        ("dead-lettered".to_owned(), 1, 2)
    );
    let response = response_of_last_action(&deployment);
    assert_eq!(response["record"]["outcome"], "unfinished", "{response}");
    assert!(response["record"].get("generation").is_none(), "{response}");
}

#[tokio::test]
async fn a_stale_discard_is_refused_against_the_job_of_a_new_binding() {
    let deployment = deployment().await;
    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 27).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;
    let item = format!("{VERIFICATION_JOBS}/{version}");
    assert_eq!(ok(&api.get(OPERATOR, &item).await)["generation"], 1);
    drop((prepared, api));

    // Another instance starts under a new verifier binding, and the job it
    // gives the version dead-letters too.
    let rebound = FakeVerifier::new("binding-b", UNAVAILABLE);
    let prepared = prepare_with_verifier(
        &rebound_runtime(&deployment),
        rebound,
        support::TEST_POSTURE,
    )
    .await
    .expect("the rebound runtime prepares");
    let api = Api::new(&prepared);
    deployment
        .execute(&format!(
            "UPDATE documents_verification_jobs
                SET attempt = {}, next_attempt_at = now()
              WHERE version_id = '{version}' AND state = 'pending'",
            registry_documents::verification::MAXIMUM_ATTEMPTS - 1
        ))
        .await;
    assert_eq!(prepared.verify_due().await, 1);
    let current = ok(&api.get(OPERATOR, &item).await);
    assert_eq!(current["state"], "dead-lettered");
    assert_eq!(current["generation"], 2);

    // A discard decided on the first job's failure never ends the second.
    let stale = act_at(&api, OPERATOR, &item, "discard", 1).await;
    stale.assert_problem(ProblemCode::OperatorGenerationMismatch);
    assert_eq!(stale.json()["currentGeneration"], 2);
    assert_eq!(ok(&api.get(OPERATOR, &item).await), current);
}

#[tokio::test]
async fn operator_replay_completes_at_the_minimum_configured_pool_size() {
    let deployment = deployment().await;
    let base_yaml = std::fs::read_to_string(&deployment.runtime).unwrap();
    let with_pool = |connections: u32| {
        base_yaml.replacen(
            "  transport: loopback-plaintext\n",
            &format!(
                "  transport: loopback-plaintext\n  pool:\n    maximumConnections: {connections}\n"
            ),
            1,
        )
    };

    // A single-connection pool cannot complete an operator replay, so runtime
    // configuration loading refuses values below the shared minimum.
    let too_small_path = deployment.runtime.with_file_name("runtime-pool-1.yaml");
    std::fs::write(&too_small_path, with_pool(1)).unwrap();
    let refused = registry_documents::config::RuntimeConfig::load_with_posture(
        &too_small_path,
        support::TEST_POSTURE,
    )
    .expect_err("a 1-connection pool must be refused at configuration load");
    assert!(
        refused.to_string().contains("maximumConnections"),
        "expected maximumConnections refusal, got: {refused}"
    );

    let min_connections = registry_platform_config::MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS;
    let min_yaml = with_pool(min_connections);
    assert!(min_yaml.contains(&format!("maximumConnections: {min_connections}")));
    std::fs::write(&deployment.runtime, &min_yaml).unwrap();

    let verifier = FakeVerifier::new("binding-a", UNAVAILABLE);
    let (prepared, api) = start(&deployment, &verifier).await;
    let (_, version) = uploaded(&api, POLICY_A, 28).await;
    dead_letter_verifications(&deployment, &prepared, &[&version]).await;

    let item = format!("{VERIFICATION_JOBS}/{version}");
    let replayed = tokio::time::timeout(
        std::time::Duration::from_secs(10),
        act_at(&api, OPERATOR, &item, "replay", 1),
    )
    .await
    .expect("operator replay must not deadlock on a minimum-sized pool");
    let view = ok(&replayed);
    assert_eq!(view["state"], "pending");
    assert_eq!(view["generation"], 2);
}
