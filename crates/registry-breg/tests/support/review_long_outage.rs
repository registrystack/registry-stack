// SPDX-License-Identifier: Apache-2.0
//! A review authority that is away for a long time. The time it is away does
//! not use up the attempts that bound an authority with unusable answers.
use super::review_refused_sign_in::Run;
use super::*;

/// More attempts than any of the budgets allows.
const ATTEMPTS: usize = 1005;

/// What an authority that cannot answer now says.
const AWAY: [StatusCode; 5] = [
    StatusCode::UNAUTHORIZED,
    StatusCode::REQUEST_TIMEOUT,
    StatusCode::TOO_MANY_REQUESTS,
    StatusCode::INTERNAL_SERVER_ERROR,
    StatusCode::SERVICE_UNAVAILABLE,
];

pub(super) fn request_of(run: &Run, id: Uuid) -> Uuid {
    run.office
        .reviews
        .lock()
        .unwrap()
        .values()
        .find(|review| review.subject.id == id.to_string())
        .unwrap()
        .request_id
}

pub(super) async fn withdraw(run: &Run, proposal: &registry_breg_client::BRegProposal, key: &str) {
    let client = &run.fixture.http.client;
    let command = client
        .prepare_proposal(
            proposal,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse(key).unwrap(),
        )
        .unwrap();
    client.execute_proposal(&command).await.unwrap();
}

async fn attempts_spent(run: &Run, id: Uuid, attempts: i32) {
    run.fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET attempt_count=$2,result_poll_attempts=$2 WHERE proposal_id=$1",
            &[&id, &attempts],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn an_open_review_and_a_cancellation_outlast_an_authority_that_is_away() {
    let mut run = Run::start().await;
    let open = submitted(&run.fixture, "outage-open").await;
    let withdrawn = submitted_proposal(&run.fixture, "outage-withdrawn").await;
    let closing = Uuid::parse_str(withdrawn.id()).unwrap();
    run.work().await;
    assert_eq!(job(&run.fixture, open).await["state"], "accepted");
    assert_eq!(job(&run.fixture, closing).await["state"], "accepted");
    withdraw(&run, &withdrawn, "outage-withdrawn-cancel").await;

    // Nothing listens at first, then a proxy or the authority itself refuses.
    let connected = run.disconnect().await;
    for _ in 0..ATTEMPTS / 2 {
        run.after(60).await;
    }
    run.registry = connected;
    for round in ATTEMPTS / 2..ATTEMPTS {
        *run.office.answering.lock().unwrap() = Some(AWAY[round % AWAY.len()]);
        run.after(60).await;
    }
    let waiting = job(&run.fixture, open).await;
    assert_eq!(waiting["state"], "accepted", "{waiting}");
    assert_eq!(waiting["error"], "result-lookup-uncertain");
    let waiting = job(&run.fixture, closing).await;
    assert_eq!(waiting["state"], "cancelling", "{waiting}");
    assert_eq!(waiting["error"], "cancellation-uncertain");
    assert_eq!(
        review_status(&run.fixture, open).await["result"],
        json!({"state":"pending"})
    );

    // The authority is back and decides. Nobody does anything in BReg.
    *run.office.answering.lock().unwrap() = None;
    let decided = request_of(&run, open);
    let result = Uuid::new_v4();
    run.office
        .decided
        .lock()
        .unwrap()
        .insert(decided, (result, ReviewResultStatus::Approved));
    run.after(60).await;
    let status = review_status(&run.fixture, open).await;
    assert_eq!(status["handoff"], json!({"state":"accepted"}));
    assert_eq!(status["requestId"], decided.to_string());
    assert_eq!(status["result"]["state"], "approved", "{status}");
    assert_eq!(status["result"]["resultId"], result.to_string());
    assert_eq!(job(&run.fixture, closing).await["state"], "cancelled");
    assert_eq!(
        *run.office.cancelled.lock().unwrap(),
        [request_of(&run, closing)]
    );
    assert_eq!(run.office.reviews.lock().unwrap().len(), 2);
    run.finish().await;
}

#[tokio::test]
async fn unusable_answers_still_use_up_the_attempts_of_a_review_and_a_cancellation() {
    let run = Run::start().await;
    let open = submitted(&run.fixture, "unusable-open").await;
    let withdrawn = submitted_proposal(&run.fixture, "unusable-withdrawn").await;
    let closing = Uuid::parse_str(withdrawn.id()).unwrap();
    run.work().await;
    withdraw(&run, &withdrawn, "unusable-withdrawn-cancel").await;
    for id in [open, closing] {
        attempts_spent(&run, id, 998).await;
    }
    // An outage in between neither spends an attempt nor gives one back.
    for status in AWAY {
        *run.office.answering.lock().unwrap() = Some(status);
        run.after(60).await;
    }
    *run.office.answering.lock().unwrap() = Some(StatusCode::OK);
    run.after(60).await;
    assert_eq!(job(&run.fixture, open).await["state"], "accepted");
    assert_eq!(job(&run.fixture, closing).await["state"], "cancelling");
    run.after(60).await;
    run.after(60).await;
    for (id, cause) in [
        (open, "result-poll-attempts-exhausted"),
        (closing, "cancellation-attempts-exhausted"),
    ] {
        let ended = job(&run.fixture, id).await;
        assert_eq!(ended["state"], "failed", "{ended}");
        assert_eq!(ended["error"], cause);
    }
    run.finish().await;
}
