// SPDX-License-Identifier: Apache-2.0
//! Office work: procedures that share one policy ask one office about the same
//! record, and each closes, repeats and resumes only its own requests.
//!
//! The record is a small event in a public place. One office decides about it.
use super::*;

const CHECK_PLACE: (&str, &str) = ("small-event-permit", "check-place");
const CHECK_DATE: (&str, &str) = ("small-event-permit", "check-date");
const CLOSE_STREET: (&str, &str) = ("street-closure", "check-place");

fn work((procedure, step): (&str, &str), round: u32) -> Option<ReviewWork> {
    Some(ReviewWork {
        procedure: procedure.to_owned(),
        step: step.to_owned(),
        round,
    })
}

/// One general policy with one stage, an answer and a way to say that the
/// office could not do it.
fn office_service(fixture: &Fixture) -> CaseworkService {
    let mut project = answer_project(false);
    let policy = &mut project.review_policies[0];
    policy.id = "office-question".to_owned();
    let mut could_not_do = policy.outcomes[0].clone();
    policy.outcomes[0].id = "done".to_owned();
    policy.outcomes[0].label = "Done".to_owned();
    could_not_do.id = "could-not-do".to_owned();
    could_not_do.label = "Could not do it".to_owned();
    could_not_do.public_reason = ReviewPublicReasonRule::Required;
    could_not_do.result_required = false;
    policy.outcomes.push(could_not_do);
    project.trusted_producers[0].review_policies = vec!["office-question".to_owned()];
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).expect("office service")
}

/// Version `version` of `event`, sent to the policy `policy`.
fn event(policy: &str, event: &str, version: u32, work: Option<ReviewWork>) -> ReviewCreateRequest {
    let mut create = request(event, &format!("ref-{event}"));
    create.policy = PolicySelection::current(policy);
    create.title = Some("Is the place free on that day?".to_owned());
    create.subject.version = version.to_string();
    create.subject.digest = ContentDigest::for_bytes(format!("{event}-{version}").as_bytes());
    create.work = work;
    create
}

fn question(name: &str, version: u32, work: Option<ReviewWork>) -> ReviewCreateRequest {
    event("office-question", name, version, work)
}

/// A request to the two-stage policy that resumes a returned round. With
/// `compared`, it reports only a correctable change since that submission.
fn decision(
    name: &str,
    version: u32,
    work: Option<ReviewWork>,
    compared: Option<&ContentDigest>,
) -> ReviewCreateRequest {
    let mut create = event("registry-correction", name, version, work);
    if let Some(compared) = compared {
        c2_changed_since(&mut create, &["name"], compared);
    }
    create
}

async fn submit_as(
    service: &CaseworkService,
    producer: &ActorContext,
    create: &ReviewCreateRequest,
) -> ReviewCreateOutcome {
    service
        .create_review_request(producer, create.clone(), &Uuid::new_v4().to_string())
        .await
        .unwrap_or_else(|error| panic!("{:?}: {error:?}", create.work))
}

/// Submit a request that Casework has not seen, and return its identifier.
async fn submit(
    fixture: &Fixture,
    service: &CaseworkService,
    create: &ReviewCreateRequest,
) -> Uuid {
    let outcome = submit_as(service, &fixture.producer, create).await;
    assert!(!outcome.recovered, "{:?}", create.work);
    outcome.accepted.request_id
}

/// A round that reviewer A approves at the first stage and reviewer B returns
/// at the second, with the submission digest that a correction names.
async fn returned(
    fixture: &Fixture,
    service: &CaseworkService,
    name: &str,
    work: Option<ReviewWork>,
) -> (Uuid, ContentDigest) {
    let request_id = submit(fixture, service, &decision(name, 1, work, None)).await;
    for (stage, reviewer, decision) in [
        (0, &fixture.reviewer_a, c2_sod2_approve()),
        (1, &fixture.reviewer_b, c2_sod2_return()),
    ] {
        let task = task_id(fixture, request_id, stage).await;
        c2_sod2_claim_and_decide(service, reviewer, task, decision, &task.to_string()).await;
    }
    let digest = c2_submission_digest(fixture, request_id).await;
    (request_id, digest)
}

/// Submit `create`, cancel it, and erase it as retention does once its result
/// has expired.
async fn submit_and_erase(
    fixture: &Fixture,
    service: &CaseworkService,
    create: &ReviewCreateRequest,
) -> Uuid {
    let request_id = submit(fixture, service, create).await;
    service
        .cancel_review_request(
            &fixture.producer,
            request_id,
            ReviewCancelRequest {
                subject: create.subject.clone(),
                reason: "No longer needed".to_owned(),
            },
            &Uuid::new_v4().to_string(),
        )
        .await
        .expect("cancel");
    expire_review_results(fixture, &[request_id]).await;
    service.erase_expired_reviews().await.expect("erase");
    assert_eq!(c2_result_erased(fixture, request_id).await, Some(true));
    request_id
}

async fn assert_resumed(fixture: &Fixture, request_id: Uuid, from: Uuid, case: &str) {
    assert_eq!(c2_sod2_active_stage(fixture, request_id).await, 1, "{case}");
    let carried = c2_carried_approvals(fixture, request_id).await;
    assert_eq!(carried.len(), 1, "{case}");
    assert_eq!(carried[0].2, from, "{case}");
}

/// The lifecycle of each request, in the order given.
async fn lifecycles(fixture: &Fixture, requests: &[Uuid]) -> Vec<String> {
    let mut found = Vec::new();
    for request_id in requests {
        found.push(
            fixture
                .database
                .query_one(
                    "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
                    &[request_id],
                )
                .await
                .expect("stored request")
                .get(0),
        );
    }
    found
}

#[tokio::test]
async fn procedures_and_steps_that_share_a_policy_keep_their_own_open_task() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let mut requests = Vec::new();
    for piece in [CHECK_PLACE, CHECK_DATE, CLOSE_STREET] {
        requests.push(submit(&fixture, &service, &question("market", 1, work(piece, 1))).await);
    }
    assert_eq!(lifecycles(&fixture, &requests).await, ["reviewing"; 3]);
    let mut tasks = std::collections::BTreeSet::new();
    for request_id in &requests {
        assert_eq!(
            count_for_request(&fixture, "casework_review_tasks", *request_id).await,
            1
        );
        tasks.insert(task_id(&fixture, *request_id, 0).await);
    }
    assert_eq!(tasks.len(), 3);

    // An answer to one of them leaves the others waiting.
    c2_sod2_claim_and_decide(
        &service,
        &fixture.reviewer_a,
        task_id(&fixture, requests[0], 0).await,
        DecisionKind::Answer {
            outcome: "done".to_owned(),
            public_reason: None,
            reason: None,
            result: Some(json!({"correction": "The place is free"})),
        },
        "answer-check-place",
    )
    .await;
    assert_eq!(
        lifecycles(&fixture, &requests).await,
        ["answered", "reviewing", "reviewing"]
    );
}

#[tokio::test]
async fn a_new_version_or_a_later_round_closes_only_its_own_work() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let place = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_PLACE, 1)),
    )
    .await;
    let date = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_DATE, 1)),
    )
    .await;
    let first_round = question("market", 1, work(CLOSE_STREET, 1));
    let street = submit(&fixture, &service, &first_round).await;

    let place_again = submit(
        &fixture,
        &service,
        &question("market", 2, work(CHECK_PLACE, 1)),
    )
    .await;
    assert_eq!(
        lifecycles(&fixture, &[place, date, street, place_again]).await,
        ["superseded", "reviewing", "reviewing", "reviewing"]
    );
    assert!(matches!(
        service.review_result(&fixture.producer, place).await,
        Ok(ReviewResultRead::Available(result))
            if result.status == ReviewResultStatus::Superseded
    ));

    let street_again = submit(
        &fixture,
        &service,
        &question("market", 1, work(CLOSE_STREET, 2)),
    )
    .await;
    let all = [place, date, street, place_again, street_again];
    let expected = [
        "superseded",
        "reviewing",
        "superseded",
        "reviewing",
        "reviewing",
    ];
    assert_eq!(lifecycles(&fixture, &all).await, expected);

    // The first round is a repeat now. It returns the closed request and
    // closes nothing.
    let repeated = submit_as(&service, &fixture.producer, &first_round).await;
    assert!(repeated.recovered);
    assert_eq!(repeated.accepted.request_id, street);
    assert_eq!(lifecycles(&fixture, &all).await, expected);
}

/// Casework goes by the order it receives requests in, for rounds as for
/// versions. It does not compare round numbers.
#[tokio::test]
async fn an_earlier_round_that_arrives_late_closes_the_later_one() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let second = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_PLACE, 2)),
    )
    .await;
    let first = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_PLACE, 1)),
    )
    .await;
    assert_eq!(
        lifecycles(&fixture, &[second, first]).await,
        ["superseded", "reviewing"]
    );
}

/// Two versions of one piece of work that arrive together must not both stay
/// open. Several events give the race more than one chance to go wrong.
#[tokio::test]
async fn requests_that_arrive_together_leave_one_open_for_each_piece_of_work() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    for index in 0..5 {
        let name = format!("market-{index}");
        let (first, second, street) = (
            question(&name, 1, work(CHECK_PLACE, 1)),
            question(&name, 2, work(CHECK_PLACE, 1)),
            question(&name, 1, work(CLOSE_STREET, 1)),
        );
        let (first, second, street) = tokio::join!(
            submit_as(&service, &fixture.producer, &first),
            submit_as(&service, &fixture.producer, &second),
            submit_as(&service, &fixture.producer, &street),
        );
        let mut place = lifecycles(
            &fixture,
            &[first.accepted.request_id, second.accepted.request_id],
        )
        .await;
        place.sort();
        assert_eq!(place, ["reviewing", "superseded"], "{name}");
        assert_eq!(
            lifecycles(&fixture, &[street.accepted.request_id]).await,
            ["reviewing"],
            "{name}"
        );
    }
}

#[tokio::test]
async fn a_return_in_one_piece_of_work_never_lets_another_skip_a_stage() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let (place, compared) = returned(&fixture, &service, "market", work(CHECK_PLACE, 1)).await;

    // Each names the returned round and reports only a correctable change, so
    // nothing but its own work stops it from resuming that round.
    for (other, case) in [
        (work(CLOSE_STREET, 1), "another procedure"),
        (work(CHECK_DATE, 1), "another step"),
        (None, "no work"),
    ] {
        let create = decision("market", 2, other, Some(&compared));
        let request_id = submit(&fixture, &service, &create).await;
        c2_assert_restarted(&fixture, request_id, case).await;
    }

    // The requests above are later than the returned round and still open.
    // The procedure that was returned resumes past them.
    let create = decision("market", 2, work(CHECK_PLACE, 1), Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    assert_resumed(&fixture, corrected, place, "its own work").await;

    // So does a later round of the same work on the same version.
    let (street, compared) = returned(&fixture, &service, "parade", work(CLOSE_STREET, 1)).await;
    let create = decision("parade", 1, work(CLOSE_STREET, 2), Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    assert_resumed(&fixture, corrected, street, "a later round").await;
}

#[tokio::test]
async fn an_erased_later_request_stops_only_its_own_work_from_resuming() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);

    // The later request of the same work was erased. The producer compares
    // with the older round, which must not look like the latest one.
    let (_, compared) = returned(&fixture, &service, "market", work(CHECK_PLACE, 1)).await;
    let erased = submit_and_erase(
        &fixture,
        &service,
        &decision("market", 2, work(CHECK_PLACE, 1), None),
    )
    .await;
    let row = fixture
        .database
        .query_one(
            "SELECT work_procedure,work_step,work_round,subject_id=submission_digest,title
               FROM casework_review_requests WHERE request_id=$1",
            &[&erased],
        )
        .await
        .unwrap();
    assert_eq!(
        (
            row.get::<_, String>(0).as_str(),
            row.get::<_, String>(1).as_str()
        ),
        CHECK_PLACE,
        "erasure keeps the work, or this rule could not find the request"
    );
    assert_eq!(row.get::<_, i64>(2), 1);
    assert!(row.get::<_, bool>(3));
    assert_eq!(row.get::<_, Option<String>>(4), None);
    let create = decision("market", 3, work(CHECK_PLACE, 1), Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    c2_assert_restarted(&fixture, corrected, "an erased later request of its own").await;

    // An erased request of any other work says nothing about this one.
    let (street, compared) = returned(&fixture, &service, "parade", work(CLOSE_STREET, 1)).await;
    for other in [
        work(CHECK_PLACE, 1),
        work(CHECK_DATE, 1),
        work(("street-closure", "check-date"), 1),
        None,
    ] {
        submit_and_erase(&fixture, &service, &decision("parade", 2, other, None)).await;
    }
    let create = decision("parade", 2, work(CLOSE_STREET, 1), Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    assert_resumed(&fixture, corrected, street, "erased requests of other work").await;
}

#[tokio::test]
async fn pieces_of_work_have_separate_clocks() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let place = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_PLACE, 1)),
    )
    .await;
    let street = submit(
        &fixture,
        &service,
        &question("market", 1, work(CLOSE_STREET, 1)),
    )
    .await;
    let clock = |request_id: Uuid| {
        let database = &fixture.database;
        async move {
            let row = database
                .query_one(
                    "SELECT clock_occurrence_id,state,anchor_at,due_at
                       FROM casework_review_clock_occurrences WHERE request_id=$1",
                    &[&request_id],
                )
                .await
                .expect("one clock for each request");
            (
                row.get::<_, Uuid>(0),
                row.get::<_, String>(1),
                row.get::<_, chrono::DateTime<Utc>>(2),
                row.get::<_, Option<chrono::DateTime<Utc>>>(3),
            )
        }
    };
    let (place_clock, street_clock) = (clock(place).await, clock(street).await);
    assert_ne!(place_clock.0, street_clock.0);
    assert_eq!(
        (place_clock.1.as_str(), street_clock.1.as_str()),
        ("running", "running")
    );
    assert!(place_clock.2 < street_clock.2);

    submit(
        &fixture,
        &service,
        &question("market", 2, work(CHECK_PLACE, 1)),
    )
    .await;
    assert_eq!(clock(place).await.1, "cancelled");
    assert_eq!(clock(street).await, street_clock);
}

#[tokio::test]
async fn requests_with_and_without_work_never_meet() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let plain = submit(&fixture, &service, &question("market", 1, None)).await;
    let named = submit(
        &fixture,
        &service,
        &question("market", 1, work(CHECK_PLACE, 1)),
    )
    .await;
    assert_eq!(
        lifecycles(&fixture, &[plain, named]).await,
        ["reviewing", "reviewing"]
    );
    let plain_again = submit(&fixture, &service, &question("market", 2, None)).await;
    assert_eq!(
        lifecycles(&fixture, &[plain, named, plain_again]).await,
        ["superseded", "reviewing", "reviewing"]
    );
    submit(
        &fixture,
        &service,
        &question("market", 2, work(CHECK_PLACE, 1)),
    )
    .await;
    assert_eq!(
        lifecycles(&fixture, &[named, plain_again]).await,
        ["superseded", "reviewing"]
    );

    // A returned request without work is resumed only without work.
    let service = c2_resumption_service(&fixture);
    let (plain, compared) = returned(&fixture, &service, "parade", None).await;
    let create = decision("parade", 2, work(CHECK_PLACE, 1), Some(&compared));
    let named = submit(&fixture, &service, &create).await;
    c2_assert_restarted(&fixture, named, "with work after a return without").await;
    let create = decision("parade", 2, None, Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    assert_resumed(&fixture, corrected, plain, "without work").await;
}

#[tokio::test]
async fn the_same_work_with_other_content_is_a_conflict_and_a_repeat_is_recovered() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let create = question("market", 1, work(CHECK_PLACE, 1));
    let accepted = service
        .create_review_request(&fixture.producer, create.clone(), "ask-check-place")
        .await
        .expect("create")
        .accepted;
    for key in ["ask-check-place", "ask-check-place-again"] {
        let repeated = service
            .create_review_request(&fixture.producer, create.clone(), key)
            .await
            .expect("repeat");
        assert!(repeated.recovered, "{key}");
        assert_eq!(repeated.accepted, accepted, "{key}");
    }

    let mut title = create.clone();
    title.title = Some("Is the square free on that day?".to_owned());
    let mut value = create.clone();
    value.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "A market in another place"}),
    };
    // The first submission time is part of what is submitted.
    let mut time = create.clone();
    time.first_submitted_at = Some("2026-01-05T08:00:00Z".parse().unwrap());
    for (changed, case) in [(title, "title"), (value, "value"), (time, "time")] {
        let reused_key = service
            .create_review_request(&fixture.producer, changed.clone(), "ask-check-place")
            .await;
        assert!(
            matches!(reused_key, Err(ReviewRuntimeError::IdempotencyConflict)),
            "{case}: {reused_key:?}"
        );
        let conflict = service
            .create_review_request(&fixture.producer, changed, &format!("ask-{case}"))
            .await;
        assert!(
            matches!(conflict, Err(ReviewRuntimeError::SubmissionConflict)),
            "{case}: {conflict:?}"
        );
    }
    let stored: i64 = fixture
        .database
        .query_one("SELECT count(*) FROM casework_review_requests", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored, 1);
    assert_eq!(
        lifecycles(&fixture, &[accepted.request_id]).await,
        ["reviewing"]
    );
}

/// `work` is text the producer chooses, so naming another producer's
/// procedure gives no hold on its requests.
#[tokio::test]
async fn no_producer_closes_or_resumes_the_work_of_another() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let piece = || work(CHECK_PLACE, 1);
    let (_, compared) = returned(&fixture, &service, "market", piece()).await;
    let open = submit(&fixture, &service, &decision("parade", 1, piece(), None)).await;

    let create = decision("market", 2, piece(), Some(&compared));
    let foreign = submit_as(&service, &other_producer(), &create).await;
    c2_assert_restarted(&fixture, foreign.accepted.request_id, "another producer").await;
    let create = decision("parade", 2, piece(), None);
    submit_as(&service, &other_producer(), &create).await;
    assert_eq!(lifecycles(&fixture, &[open]).await, ["reviewing"]);
}

/// A producer's service identity changes, so one producer id stands for two
/// subjects, or for one subject at two issuers. A request belongs to the
/// identity that sent it, with and without `work`.
#[tokio::test]
async fn two_identities_of_one_producer_never_close_or_resume_each_others_requests() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let mut renamed = fixture.producer.clone();
    renamed.principal.subject = "renamed-service".to_owned();
    let mut moved = fixture.producer.clone();
    moved.principal.issuer = "https://other-issuer.test".to_owned();

    for (identity, other) in [("subject", renamed), ("issuer", moved)] {
        let mut project = c2_resumption_project();
        project.trusted_producers[0].issuer = other.principal.issuer.clone();
        project.trusted_producers[0].subject = other.principal.subject.clone();
        let other_service =
            CaseworkService::new(fixture.store.clone(), project, Vec::new()).expect(identity);

        for (index, (mine, theirs)) in [
            (work(CHECK_PLACE, 1), None),
            (None, work(CHECK_PLACE, 1)),
            (work(CHECK_PLACE, 1), work(CHECK_PLACE, 1)),
        ]
        .into_iter()
        .enumerate()
        {
            let case = format!("another {identity}: {mine:?} then {theirs:?}");
            let left = format!("open-{identity}-{index}");
            let right = format!("returned-{identity}-{index}");
            let open = submit(&fixture, &service, &decision(&left, 1, mine.clone(), None)).await;
            let create = decision(&left, 2, theirs.clone(), None);
            let sent = submit_as(&other_service, &other, &create).await;
            assert_eq!(
                lifecycles(&fixture, &[open, sent.accepted.request_id]).await,
                ["reviewing", "reviewing"],
                "{case}"
            );

            let (_, compared) = returned(&fixture, &service, &right, mine).await;
            let create = decision(&right, 2, theirs, Some(&compared));
            let sent = submit_as(&other_service, &other, &create).await;
            c2_assert_restarted(&fixture, sent.accepted.request_id, &case).await;
        }
    }
}

/// The schema as the previous release left it, with its rows. Dropping the
/// columns also drops every index and key that names them.
const PREVIOUS_SCHEMA: &str = "
    ALTER TABLE casework_review_requests
        DROP COLUMN work_procedure, DROP COLUMN work_step, DROP COLUMN work_round;
    ALTER TABLE casework_review_submission_reservations
        DROP COLUMN work_procedure, DROP COLUMN work_step, DROP COLUMN work_round;
    CREATE UNIQUE INDEX casework_review_request_subject_idx
        ON casework_review_requests(producer_id,source_namespace,subject_source,subject_type,
            subject_id,subject_version,policy_id);
    CREATE INDEX casework_review_requests_erased_later_idx
        ON casework_review_requests(producer_id,policy_id,created_at DESC,request_id DESC)
        WHERE result_erased_at IS NOT NULL;
    ALTER TABLE casework_review_submission_reservations
        ADD PRIMARY KEY (producer_id,source_namespace,subject_source,subject_type,
            subject_id,subject_version,policy_id);";

#[tokio::test]
async fn requests_stored_before_the_upgrade_are_repeated_closed_resumed_and_erased() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let open = decision("market", 1, None, None);
    let open_id = submit(&fixture, &service, &open).await;
    let (returned_id, compared) = returned(&fixture, &service, "parade", None).await;
    let expired = decision("concert", 1, None, None);
    let expired_id = submit(&fixture, &service, &expired).await;
    service
        .cancel_review_request(
            &fixture.producer,
            expired_id,
            ReviewCancelRequest {
                subject: expired.subject.clone(),
                reason: "No longer needed".to_owned(),
            },
            "cancel-concert",
        )
        .await
        .expect("cancel");

    fixture
        .database
        .batch_execute(&format!(
            "{PREVIOUS_SCHEMA} BEGIN; {} COMMIT;",
            include_str!("../../migrations/0208_review_work.sql")
        ))
        .await
        .expect("apply the migration over stored requests");
    for table in [
        "casework_review_requests",
        "casework_review_submission_reservations",
    ] {
        let unnamed: bool = fixture
            .database
            .query_one(
                &format!(
                    "SELECT count(*)=3 AND bool_and(work_procedure='' AND work_step='' AND work_round=1)
                       FROM {table}"
                ),
                &[],
            )
            .await
            .unwrap()
            .get(0);
        assert!(unnamed, "{table}");
    }

    let repeated = submit_as(&service, &fixture.producer, &open).await;
    assert!(repeated.recovered);
    assert_eq!(repeated.accepted.request_id, open_id);
    let mut changed = open.clone();
    changed.title = Some("Another question".to_owned());
    assert!(matches!(
        service
            .create_review_request(&fixture.producer, changed, "changed-market")
            .await,
        Err(ReviewRuntimeError::SubmissionConflict)
    ));
    submit(
        &fixture,
        &service,
        &decision("market", 2, work(CHECK_PLACE, 1), None),
    )
    .await;
    assert_eq!(lifecycles(&fixture, &[open_id]).await, ["reviewing"]);
    submit(&fixture, &service, &decision("market", 2, None, None)).await;
    assert_eq!(lifecycles(&fixture, &[open_id]).await, ["superseded"]);

    let create = decision("parade", 2, None, Some(&compared));
    let corrected = submit(&fixture, &service, &create).await;
    assert_resumed(
        &fixture,
        corrected,
        returned_id,
        "returned before the upgrade",
    )
    .await;

    expire_review_results(&fixture, &[expired_id]).await;
    service.erase_expired_reviews().await.expect("erase");
    assert_eq!(c2_result_erased(&fixture, expired_id).await, Some(true));
    assert!(matches!(
        service
            .create_review_request(&fixture.producer, expired, "repeat-concert")
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}
