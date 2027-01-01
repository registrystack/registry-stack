// SPDX-License-Identifier: Apache-2.0
//! A review can stay open longer than the recovery window of its submission.
//! When the applicant then withdraws or corrects the application, the office
//! is still told to close the review.
use super::review_long_outage::{request_of, withdraw};
use super::review_refused_sign_in::Run;
use super::*;

/// Make the hand-off `days` older. Its recovery window is 7 days.
async fn age(run: &Run, id: Uuid, days: i32) {
    run.fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET created_at=created_at-make_interval(days=>$2),
                    recovery_deadline=recovery_deadline-make_interval(days=>$2)
              WHERE proposal_id=$1",
            &[&id, &days],
        )
        .await
        .unwrap();
}

/// The state, the error and the deadline of each round of a Proposal.
async fn rounds(
    run: &Run,
    id: Uuid,
) -> Vec<(String, Option<String>, chrono::DateTime<chrono::Utc>)> {
    run.fixture
        .database
        .admin
        .query(
            "SELECT state,last_error_code,recovery_deadline
               FROM registry_internal.registry_proposal_review_submissions
              WHERE proposal_id=$1 ORDER BY submission_version",
            &[&id],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

async fn schedule_again(run: &Run, id: Uuid) {
    let (mut admin, task) = run.fixture.database.connect_admin().await;
    let transaction = admin.transaction().await.unwrap();
    registry_breg::review_store::schedule_cancellation_for_test(
        &transaction,
        "correct-name",
        id,
        1,
    )
    .await
    .unwrap();
    transaction.commit().await.unwrap();
    drop(admin);
    task.await.unwrap();
}

async fn expire(run: &Run, id: Uuid) {
    run.fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET recovery_deadline=transaction_timestamp()-interval '1 second'
              WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_late_withdrawal_closes_the_open_review_once() {
    let run = Run::start().await;
    let proposal = submitted_proposal(&run.fixture, "late-withdrawal").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    run.work().await;
    age(&run, id, 35).await;
    run.work().await;
    assert_eq!(rounds(&run, id).await[0].0, "accepted");

    let before = chrono::Utc::now();
    withdraw(&run, &proposal, "late-withdrawal-cancel").await;
    let (state, _, deadline) = rounds(&run, id).await.remove(0);
    assert_eq!(state, "cancelling");
    let window = deadline - before;
    assert!(
        window > chrono::Duration::days(6) && window < chrono::Duration::days(8),
        "the window starts again at the withdrawal: {window}"
    );
    run.work().await;
    assert_eq!(rounds(&run, id).await[0].0, "cancelled");
    run.after(3600).await;
    assert_eq!(
        *run.office.cancelled.lock().unwrap(),
        [request_of(&run, id)]
    );
    run.finish().await;
}

#[tokio::test]
async fn a_cancellation_under_way_keeps_its_deadline_and_an_ended_one_stays_ended() {
    let run = Run::start().await;
    let proposal = submitted_proposal(&run.fixture, "one-window").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    run.work().await;
    age(&run, id, 35).await;
    *run.office.answering.lock().unwrap() = Some(StatusCode::SERVICE_UNAVAILABLE);
    withdraw(&run, &proposal, "one-window-cancel").await;
    let first = rounds(&run, id).await;
    age(&run, id, 1).await;
    let aged = rounds(&run, id).await;
    assert!(aged[0].2 < first[0].2);
    schedule_again(&run, id).await;
    assert_eq!(rounds(&run, id).await, aged);

    expire(&run, id).await;
    run.work().await;
    let ended = rounds(&run, id).await;
    assert_eq!(ended[0].0, "failed");
    assert_eq!(ended[0].1.as_deref(), Some("cancellation-recovery-expired"));
    schedule_again(&run, id).await;
    *run.office.answering.lock().unwrap() = None;
    run.after(5).await;
    assert_eq!(rounds(&run, id).await, ended);
    assert!(run.office.cancelled.lock().unwrap().is_empty());
    run.finish().await;
}

/// The same registry, where the applicant can also correct an application.
fn correctable() -> registry_breg::CompiledRegistry {
    let mut source = registry_source(json!(policy()));
    let grant = &mut source["accessProfiles"]["clerk"]["permissions"]["proposals"][0];
    grant["operations"] = json!(["get", "list", "submit", "revise", "rebase", "cancel"]);
    grant["readableInputs"] = json!(["target", "value"]);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

/// Correct the application and submit it again.
async fn correct(
    run: &Run,
    proposal: &registry_breg_client::BRegProposal,
    operation: &str,
    during_draft: impl AsyncFnOnce(),
) {
    let client = &run.fixture.http.client;
    let current = client.read_proposal(proposal).await.unwrap().value;
    let input = json!({"input":current.input().unwrap()});
    let correction = client
        .prepare_proposal(
            &current,
            operation,
            input,
            &BRegIdempotencyKey::parse(format!("late-{operation}")).unwrap(),
        )
        .unwrap();
    let draft = client.execute_proposal(&correction).await.unwrap().value;
    during_draft().await;
    let submit = client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse(format!("late-{operation}-submit")).unwrap(),
        )
        .unwrap();
    client.execute_proposal(&submit).await.unwrap();
}

#[tokio::test]
async fn a_late_correction_closes_the_open_review_before_the_next_one() {
    for operation in ["revise", "rebase"] {
        let run = Run::start_serving(correctable()).await;
        let proposal = submitted_proposal(&run.fixture, &format!("late-{operation}-first")).await;
        let id = Uuid::parse_str(proposal.id()).unwrap();
        run.work().await;
        let first = request_of(&run, id);
        age(&run, id, 35).await;
        correct(&run, &proposal, operation, async || {
            // The applicant is still writing. Nobody at the office decides
            // the version that is being replaced.
            run.work().await;
            assert_eq!(
                *run.office.cancelled.lock().unwrap(),
                [first],
                "{operation}"
            );
        })
        .await;
        run.work().await;
        let states = rounds(&run, id).await;
        assert_eq!(states.len(), 2);
        assert_eq!(states[0].0, "cancelled", "{operation}");
        assert_eq!(states[1].0, "accepted", "{operation}");
        assert_eq!(run.office.cancelled.lock().unwrap().len(), 1);
        assert_eq!(run.office.reviews.lock().unwrap().len(), 2);
        run.finish().await;
    }
}

/// A decided review is not open. Its office may have erased it since, so a
/// late correction does not wait for an answer about it.
#[tokio::test]
async fn a_late_correction_of_a_decided_review_goes_to_the_office_at_once() {
    let run = Run::start_serving(correctable()).await;
    let proposal = submitted_proposal(&run.fixture, "late-decided").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    run.work().await;
    let decided = request_of(&run, id);
    run.office.decided.lock().unwrap().insert(
        decided,
        (Uuid::new_v4(), ReviewResultStatus::ChangesRequested),
    );
    run.after(60).await;
    assert_eq!(result_count(&run.fixture).await, 1);
    age(&run, id, 35).await;
    correct(&run, &proposal, "revise", async || {}).await;
    run.work().await;
    let states = rounds(&run, id).await;
    assert_eq!(states[0].0, "cancelled");
    assert_eq!(states[1].0, "accepted");
    assert!(run.office.cancelled.lock().unwrap().is_empty());
    run.finish().await;
}
