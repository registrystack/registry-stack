// SPDX-License-Identifier: Apache-2.0
//! Two independent questions with the same policy, filing and returned value.
//! Only the owner's step and admission order distinguish their proofs.
use super::*;

fn office(f: &Fixture) -> CaseworkService {
    let mut model = role_project(asks_project(false, false));
    // Two procedures share the office policy but each requires its own steps.
    let mut closing = model.review_policies[0].clone();
    closing.id = "closing-decision".into();
    for role in closing.required_answers.values_mut() {
        role.from.as_mut().unwrap().procedure = "closing".parse().unwrap();
    }
    for producer in &mut model.trusted_producers {
        producer.review_policies.push(closing.id.clone());
    }
    model.review_policies.push(closing);
    CaseworkService::new(f.store.clone(), model, Vec::new()).unwrap()
}

fn initial(service: &CaseworkService, step: &str, version: u32) -> ReviewWorkSubmission {
    let policy = if step == "decide" {
        "registry-correction"
    } else {
        "registry-answer"
    };
    let mut request = event(policy, "one", version, work(("filing", step), 1));
    request.first_submitted_at = Some("2025-01-01T00:00:00Z".parse().unwrap());
    ReviewWorkSubmission {
        work_id: Uuid::new_v4(),
        request: bind_request(service, request),
        expires_after_seconds: None,
    }
}

async fn send(
    service: &CaseworkService,
    actor: &ActorContext,
    submission: &ReviewWorkSubmission,
) -> Result<ReviewAcceptance, ReviewRuntimeError> {
    let producer = if actor.profile_id == "producer" {
        "registry"
    } else {
        "other"
    };
    let digest = work_submission_digest(producer, "registry", submission).unwrap();
    service
        .create_review_work(
            actor,
            submission.clone(),
            &submission.work_id.to_string(),
            &digest,
        )
        .await
        .map(|response| response.accepted)
}

async fn answer(
    f: &Fixture,
    service: &CaseworkService,
    actor: &ActorContext,
    submission: &ReviewWorkSubmission,
) -> ReviewAnswerReference {
    let id = send(service, actor, submission)
        .await
        .unwrap()
        .accepted
        .request_id;
    settle_answer(f, service, actor, id).await
}

async fn settle_answer(
    f: &Fixture,
    service: &CaseworkService,
    actor: &ActorContext,
    id: Uuid,
) -> ReviewAnswerReference {
    c2_sod2_claim_and_decide(
        service,
        &f.reviewer_a,
        task_id(f, id, 0).await,
        DecisionKind::Answer {
            outcome: "found".into(),
            reason: None,
            public_reason: None,
            result: Some(json!({"correction":"clear"})),
        },
        &id.to_string(),
    )
    .await;
    let ReviewResultRead::Available(result) = service.review_result(actor, id).await.unwrap()
    else {
        panic!("missing office answer")
    };
    ReviewAnswerReference {
        request_id: id,
        result_id: result.result_id,
        submission_digest: result.submission_digest,
    }
}

fn approval(
    service: &CaseworkService,
    first: &ReviewAnswerReference,
    second: &ReviewAnswerReference,
) -> ReviewWorkSubmission {
    let mut request = initial(service, "decide", 1);
    request.request.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"summary":"Review one","checked":"clear","inspected":"clear"},
            "answers":{"first":first,"second":second}}),
    };
    request
}

async fn refused(f: &Fixture, service: &CaseworkService, decision: &ReviewWorkSubmission) {
    let result = send(service, &f.producer, decision).await;
    assert!(
        matches!(result, Err(ReviewRuntimeError::Invalid)),
        "{result:?}"
    );
}

fn question_about(
    service: &CaseworkService,
    procedure: &str,
    step: &str,
    fields: &str,
) -> ReviewWorkSubmission {
    let mut question = initial(service, step, 1);
    question.request.work = work((procedure, step), 1);
    question.request.subject.digest = ContentDigest::for_bytes(fields.as_bytes());
    question
}

fn decision_about(
    service: &CaseworkService,
    procedure: &str,
    fields: &str,
    first: &ReviewAnswerReference,
    second: &ReviewAnswerReference,
) -> ReviewWorkSubmission {
    let mut decision = approval(service, first, second);
    decision.request.work = work((procedure, "decide"), 1);
    decision.request.subject.digest = ContentDigest::for_bytes(fields.as_bytes());
    if procedure == "closing" {
        decision.request.policy = PolicySelection::current("closing-decision");
        decision.request = bind_request(service, decision.request);
    }
    decision
}

async fn two_procedures(closing_fields: &str, independent: bool) {
    let f = fixture().await;
    let service = office(&f);
    let mut decisions = Vec::new();
    for (procedure, fields) in [("filing", "fields-a"), ("closing", closing_fields)] {
        let mut proofs = Vec::new();
        for step in ["check", "inspect"] {
            let question = question_about(&service, procedure, step, fields);
            let proof = if independent {
                answer(&f, &service, &f.producer, &question).await
            } else {
                let id = submit(&f, &service, &question.request).await;
                settle_answer(&f, &service, &f.producer, id).await
            };
            proofs.push(proof);
        }
        decisions.push(decision_about(
            &service, procedure, fields, &proofs[0], &proofs[1],
        ));
    }
    // Check both decisions only after all four answers have settled.
    for decision in decisions {
        if independent {
            send(&service, &f.producer, &decision).await.unwrap();
        } else {
            submit(&f, &service, &decision.request).await;
            refused(&f, &service, &decision).await;
        }
    }
}

#[tokio::test]
async fn two_procedures_can_use_the_same_fields_of_one_revision() {
    two_procedures("fields-a", true).await;
}

#[tokio::test]
async fn two_procedures_can_select_different_fields_of_one_revision() {
    two_procedures("fields-b", true).await;
}

#[tokio::test]
async fn ordinary_reviews_can_select_different_fields_for_two_procedures() {
    two_procedures("fields-b", false).await;
}

#[tokio::test]
async fn early_question_about_fewer_fields_allows_repeated_later_steps() {
    let f = fixture().await;
    let service = office(&f);
    let question = |step, fields| question_about(&service, "filing", step, fields);
    answer(&f, &service, &f.producer, &question("triage", "few-fields")).await;
    let mut admitted = Vec::new();
    for _ in 0..3 {
        let first = answer(&f, &service, &f.producer, &question("check", "all-fields")).await;
        let second = answer(
            &f,
            &service,
            &f.producer,
            &question("inspect", "all-fields"),
        )
        .await;
        let decision = decision_about(&service, "filing", "all-fields", &first, &second);
        admitted.push(send(&service, &f.producer, &decision).await.is_ok());
    }
    assert_eq!(admitted, [true; 3]);
}

#[tokio::test]
async fn same_step_requires_one_digest_and_each_decision_requires_its_own_answers() {
    let f = fixture().await;
    let service = office(&f);
    let question = |procedure, step, fields| question_about(&service, procedure, step, fields);
    let first = answer(&f, &service, &f.producer, &question("filing", "check", "x")).await;
    let other = answer(
        &f,
        &service,
        &f.producer,
        &question("closing", "inspect", "y"),
    )
    .await;
    let second = answer(
        &f,
        &service,
        &f.producer,
        &question("filing", "inspect", "x"),
    )
    .await;
    assert!(matches!(
        send(&service, &f.producer, &question("filing", "check", "y")).await,
        Err(ReviewRuntimeError::SubmissionConflict)
    ));
    for (procedure, fields, proof) in [
        ("filing", "x", &other),
        ("filing", "y", &second),
        ("closing", "x", &second),
    ] {
        refused(
            &f,
            &service,
            &decision_about(&service, procedure, fields, &first, proof),
        )
        .await;
    }
}

#[tokio::test]
async fn each_role_needs_the_exact_work_answer_and_filing_from_the_same_producer() {
    let f = fixture().await;
    let service = office(&f);
    let check = initial(&service, "check", 1);
    let inspect = initial(&service, "inspect", 1);
    let first = answer(&f, &service, &f.producer, &check).await;
    let second = answer(&f, &service, &f.producer, &inspect).await;
    let other = answer(
        &f,
        &service,
        &other_producer(),
        &initial(&service, "inspect", 1),
    )
    .await;
    for (a, b) in [(&second, &first), (&first, &first), (&first, &other)] {
        refused(&f, &service, &approval(&service, a, b)).await;
    }
    let valid = approval(&service, &first, &second);
    for (path, changed) in [
        ("/subject/id", json!("two")),
        ("/subject/type", json!("different")),
        ("/subject/version", json!("2")),
        ("/subject/digest", json!(ContentDigest::for_bytes(b"other"))),
        ("/initiator/subject", json!("another")),
        ("/firstSubmittedAt", json!("2025-01-01T00:00:01Z")),
        ("/context/snapshot/answers", json!({"first":first})),
        (
            "/context/snapshot/answers/second/resultId",
            json!(Uuid::new_v4()),
        ),
        (
            "/context/snapshot/answers/second/submissionDigest",
            json!(first.submission_digest),
        ),
        ("/context/snapshot/display/checked", json!("altered")),
    ] {
        let mut bad = valid.clone();
        let mut request = json!(bad.request);
        *request.pointer_mut(path).unwrap() = changed;
        bad.request = serde_json::from_value(request).unwrap();
        refused(&f, &service, &bad).await;
    }
    let accepted = send(&service, &f.producer, &valid).await.unwrap();
    let id = accepted.accepted.request_id;
    c2_sod2_claim_and_decide(
        &service,
        &f.reviewer_b,
        task_id(&f, id, 0).await,
        c2_sod2_approve(),
        "approve",
    )
    .await;
    assert_eq!(lifecycles(&f, &[id]).await, ["approved"]);
    let digest = work_submission_digest("registry", "registry", &valid).unwrap();
    let key = valid.work_id.to_string();
    let replay = send(&service, &f.producer, &valid).await.unwrap();
    assert_eq!(replay.accepted, accepted.accepted);
    assert_eq!(
        service
            .lookup_review_acceptance(&f.producer, &key, &digest)
            .await
            .unwrap()
            .1,
        replay
    );
    expire_review_results(&f, &[id]).await;
    service.erase_expired_reviews().await.unwrap();
    assert_eq!(c2_result_erased(&f, id).await, Some(true));
    assert!(matches!(
        send(&service, &f.producer, &valid).await,
        Err(ReviewRuntimeError::IdempotencyExpired)
    ));
    assert_eq!(f.database.query_one("SELECT count(*) FROM casework_review_requests WHERE policy_id='registry-correction'",&[]).await.unwrap().get::<_,i64>(0),1);
}

#[tokio::test]
async fn a_delayed_or_incomparable_revision_cannot_supply_a_work_answer() {
    let f = fixture().await;
    let service = office(&f);
    let question = |version| initial(&service, "inspect", version);
    let first = answer(&f, &service, &f.producer, &initial(&service, "check", 1)).await;
    let second = answer(&f, &service, &f.producer, &question(1)).await;
    send(&service, &f.producer, &approval(&service, &first, &second))
        .await
        .unwrap();
    let newer = question(2);
    let inspection = answer(&f, &service, &f.producer, &newer).await;
    refused(&f, &service, &approval(&service, &first, &second)).await;
    let check = answer(&f, &service, &f.producer, &initial(&service, "check", 2)).await;
    let late_check = answer(&f, &service, &f.producer, &initial(&service, "check", 1)).await;
    let late_visit = answer(&f, &service, &f.producer, &question(1)).await;
    refused(&f, &service, &approval(&service, &late_check, &late_visit)).await;
    let mut current = approval(&service, &check, &inspection);
    current.request.subject = newer.request.subject;
    send(&service, &f.producer, &current).await.unwrap();

    let mut opaque_check = initial(&service, "check", 1);
    let mut opaque_visit = question(1);
    opaque_check.request.subject.version = "opaque".into();
    opaque_visit.request.subject.version = "opaque".into();
    let a = answer(&f, &service, &f.producer, &opaque_check).await;
    let b = answer(&f, &service, &f.producer, &opaque_visit).await;
    let mut opaque = approval(&service, &a, &b);
    opaque.request.subject = opaque_visit.request.subject;
    refused(&f, &service, &opaque).await;
    current.work_id = Uuid::new_v4();
    refused(&f, &service, &current).await;
}

#[tokio::test]
async fn racing_questions_for_one_step_leave_only_one_usable_answer() {
    let f = fixture().await;
    let service = office(&f);
    let first = answer(&f, &service, &f.producer, &initial(&service, "check", 1)).await;
    let a = initial(&service, "inspect", 1);
    let b = initial(&service, "inspect", 1);
    let (left, right) = tokio::join!(
        send(&service, &f.producer, &a),
        send(&service, &f.producer, &b)
    );
    let left = left.unwrap().accepted.request_id;
    let right = right.unwrap().accepted.request_id;
    assert_ne!(left, right);
    // Both tasks can finish, even in reverse order. Exactly one supplies evidence.
    let current: Uuid = f
        .database
        .query_one(
            "SELECT request_id FROM casework_review_requests
         WHERE work_step='inspect' AND answer_current",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    let (latest, earlier) = if current == left {
        (&a, &b)
    } else {
        assert_eq!(current, right);
        (&b, &a)
    };
    let usable = answer(&f, &service, &f.producer, latest).await;
    let stale = answer(&f, &service, &f.producer, earlier).await;
    refused(&f, &service, &approval(&service, &first, &stale)).await;
    send(&service, &f.producer, &approval(&service, &first, &usable))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_fresh_question_displaces_only_its_step_even_after_erasure() {
    let f = fixture().await;
    let service = office(&f);
    let first = answer(&f, &service, &f.producer, &initial(&service, "check", 1)).await;
    let original = initial(&service, "inspect", 1);
    let second = answer(&f, &service, &f.producer, &original).await;
    let waiting = send(&service, &f.producer, &approval(&service, &first, &second))
        .await
        .unwrap()
        .accepted
        .request_id;
    let task = task_id(&f, waiting, 0).await;
    service
        .claim_review_task(&f.reviewer_b, task, None, "", 1, "claim")
        .await
        .unwrap();
    let fresh = initial(&service, "inspect", 1);
    send(&service, &f.producer, &fresh).await.unwrap();
    refused(&f, &service, &approval(&service, &first, &second)).await;
    let decide = || {
        service.decide_review_task(
            &f.reviewer_b,
            task,
            ReviewTaskDecisionRequest {
                decision: c2_sod2_approve(),
            },
            None,
            "",
            2,
            "approve",
        )
    };
    assert!(matches!(
        decide().await,
        Err(ReviewRuntimeError::Blocked(_))
    ));
    let latest = answer(&f, &service, &f.producer, &fresh).await;
    assert_eq!(
        send(&service, &f.producer, &original)
            .await
            .unwrap()
            .accepted
            .request_id,
        second.request_id
    );
    refused(&f, &service, &approval(&service, &first, &second)).await;
    send(&service, &f.producer, &approval(&service, &first, &latest))
        .await
        .unwrap();
    expire_review_results(&f, &[latest.request_id]).await;
    refused(&f, &service, &approval(&service, &first, &latest)).await;
    service.erase_expired_reviews().await.unwrap();
    assert_eq!(c2_result_erased(&f, latest.request_id).await, Some(true));
    for proof in [&second, &latest] {
        refused(&f, &service, &approval(&service, &first, proof)).await;
    }
    assert!(matches!(
        decide().await,
        Err(ReviewRuntimeError::Blocked(_))
    ));
    assert_eq!(
        count_for_request(&f, "casework_review_decisions", waiting).await,
        0
    );
}

#[tokio::test]
async fn a_work_decision_waits_for_a_concurrent_correction_of_the_filing() {
    let f = fixture().await;
    let service = office(&f);
    // Advisory locks span the test schemas. Isolate this blocking chain.
    let question = |step, version| {
        let mut work = initial(&service, step, version);
        work.request.subject.id = "racing-filing".into();
        work
    };
    let first = answer(&f, &service, &f.producer, &question("check", 1)).await;
    let second = answer(&f, &service, &f.producer, &question("inspect", 1)).await;
    let mut stale = approval(&service, &first, &second);
    stale.request.subject.id = "racing-filing".into();
    let correction = question("inspect", 2);
    correction_during_admission(
        &f,
        second.request_id,
        send(&service, &f.producer, &correction),
        send(&service, &f.producer, &stale),
    )
    .await;
    assert_eq!(
        lifecycles(&f, &[first.request_id, second.request_id]).await,
        ["answered", "answered"]
    );
}

#[tokio::test]
async fn upgrading_keeps_prior_work_readable_without_assuming_its_admission_order() {
    let f = fixture().await;
    let service = office(&f);
    let inspect = initial(&service, "inspect", 1);
    let prior = answer(&f, &service, &f.producer, &inspect).await;
    // Restore the 0217 shape around a real answer and its retained receipt.
    f.database
        .batch_execute(
            "ALTER TABLE casework_review_requests DROP COLUMN answer_current;
         DELETE FROM casework_schema_migrations WHERE version=218;",
        )
        .await
        .unwrap();
    f.split.migration_store().migrate().await.unwrap();
    let replay = send(&service, &f.producer, &inspect).await.unwrap();
    assert_eq!(prior.request_id, replay.accepted.request_id);
    assert_eq!(prior.submission_digest, replay.accepted.submission_digest);
    let first = answer(&f, &service, &f.producer, &initial(&service, "check", 1)).await;
    refused(&f, &service, &approval(&service, &first, &prior)).await;
    let replacement = answer(&f, &service, &f.producer, &initial(&service, "inspect", 1)).await;
    send(
        &service,
        &f.producer,
        &approval(&service, &first, &replacement),
    )
    .await
    .unwrap();
}
