// SPDX-License-Identifier: Apache-2.0
//! Native Casework client, service and PostgreSQL. Only the identity provider
//! and the independent Registry Record endpoint are loopback test fixtures.
use super::*;

fn application(idp: &MockIdp) -> CaseworkProject {
    let mut project = CaseworkProject::read(
        "casework.yaml",
        include_bytes!("../../../../products/casework/fixtures/formal-return/casework.yaml"),
    )
    .unwrap()
    .value;
    project.check().expect("signed formal return policy");
    let producer = &mut project.trusted_producers[0];
    producer.issuer = idp.issuer();
    producer.trusted_initiator_issuer = Some(idp.issuer());
    project
}

fn initial(idp: &MockIdp, project: &CaseworkProject) -> ReviewWorkSubmission {
    let mut work = independent_work(idp, None);
    work.request.policy = project
        .compile_policy("application")
        .unwrap()
        .binding()
        .into();
    work.request.first_submitted_at =
        Some(chrono::DateTime::from_timestamp(1_750_000_000, 0).unwrap());
    work.request.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"venue":"Hall","day":"2027-06-01","category":"open"},"returnReview":{"version":1}}),
    };
    work
}

#[tokio::test]
async fn formal_return_without_an_owner_read_admits_no_ordinary_or_opaque_work() {
    let idp = MockIdp::start().await;
    let project = application(&idp);
    let work = initial(&idp, &project);
    let (app, _, _, _, _, _, db) = app_with_project(&idp, project).await;
    let (client, server) = native_review_client(app.clone()).await;
    let producer = BearerToken::new(token(&idp)).unwrap();
    let auth = || CaseworkAuth::new(&producer, "producer");
    let digest = work_submission_digest("registry", "events", &work).unwrap();
    assert!(client
        .work_review_policy(auth(), "application")
        .await
        .is_err());
    assert!(client
        .create_or_recover_review_work(auth(), "work", &work, &digest)
        .await
        .is_err());
    let mut plain = work.request;
    let ReviewContext::Submitted { snapshot } = &mut plain.context else {
        unreachable!()
    };
    *snapshot = snapshot["display"].take();
    assert!(
        post(&app, &idp, REVIEW_REQUESTS_PATH, "plain", &json!(plain))
            .await
            .status()
            .is_client_error()
    );
    assert_eq!(
        db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    server.abort();
}
