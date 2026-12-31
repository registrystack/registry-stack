// SPDX-License-Identifier: Apache-2.0
//! Office work: procedures that share one policy ask one office about the same
//! record, and each closes, repeats and resumes only its own requests.
//!
//! The record is a small event in a public place. One office decides about it.
use super::*;

#[path = "required_work.rs"]
mod required_work;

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

/// A slow first submission has no admission receipt yet. Arrival order
/// cannot give it authority to close a later filing, even after settlement.
#[tokio::test]
async fn delayed_filing_and_earlier_round_never_displace_newer_work() {
    let fixture = fixture().await;
    let service = office_service(&fixture);
    let active = question("market", 10, work(CHECK_PLACE, 2));
    let current = submit(&fixture, &service, &active).await;
    let mut conflicting = question("market", 10, work(CHECK_PLACE, 3));
    conflicting.subject.digest = ContentDigest::for_bytes(b"other content");
    let mut opaque = question("market", 11, work(CHECK_PLACE, 1));
    opaque.subject.version = "opaque".into();
    let mut ambiguous = opaque.clone();
    ambiguous.subject.version = "011".into();

    for stale in [
        question("market", 9, work(CHECK_PLACE, 7)),
        question("market", 10, work(CHECK_PLACE, 1)),
        conflicting,
        opaque,
        ambiguous,
    ] {
        let reply = service
            .create_review_request(&fixture.producer, stale, &Uuid::new_v4().to_string())
            .await;
        assert!(
            matches!(reply, Err(ReviewRuntimeError::SubmissionConflict)),
            "{reply:?}"
        );
        assert_eq!(lifecycles(&fixture, &[current]).await, ["reviewing"]);
    }
    let next = submit(
        &fixture,
        &service,
        &question("market", 11, work(CHECK_PLACE, 1)),
    )
    .await;
    let retry = submit_as(&service, &fixture.producer, &active).await;
    assert!(retry.recovered);
    assert_eq!(retry.accepted.request_id, current);
    assert_eq!(
        lifecycles(&fixture, &[current, next]).await,
        ["superseded", "reviewing"]
    );
    c2_sod2_claim_and_decide(
        &service,
        &fixture.reviewer_a,
        task_id(&fixture, next, 0).await,
        DecisionKind::Answer {
            outcome: "done".to_owned(),
            public_reason: None,
            reason: None,
            result: Some(json!({"correction": "The place is free"})),
        },
        "answer-after-correction",
    )
    .await;
    let reply = service
        .create_review_request(
            &fixture.producer,
            question("market", 10, work(CHECK_PLACE, 9)),
            "after-settlement",
        )
        .await;
    assert!(matches!(reply, Err(ReviewRuntimeError::SubmissionConflict)));
    assert_eq!(lifecycles(&fixture, &[next]).await, ["answered"]);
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
            service.create_review_request(&fixture.producer, first, &name),
            submit_as(&service, &fixture.producer, &second),
            submit_as(&service, &fixture.producer, &street),
        );
        match first {
            Ok(older) => assert_eq!(
                lifecycles(&fixture, &[older.accepted.request_id]).await,
                ["superseded"],
                "{name}"
            ),
            Err(ReviewRuntimeError::SubmissionConflict) => (),
            Err(e) => panic!("unexpected admission error {e:?}"),
        }
        assert_eq!(
            lifecycles(&fixture, &[second.accepted.request_id]).await,
            ["reviewing"],
            "{name}"
        );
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

#[tokio::test]
async fn structured_approval_requires_two_signatures_on_one_exact_result() {
    let fixture = fixture().await;
    let mut model = project("1");
    let policy = &mut model.review_policies[0];
    policy.stages.truncate(1);
    policy.stages[0].required_approvals = 2;
    policy.outcomes[0].result_required = true;
    policy.result_schema = Some(json!({"type":"object","additionalProperties":false,
    "required":["expires","number"],"properties":{
       "expires":{"type":"string","format":"date"},"number":{"type":"integer","minimum":1,"maximum":99}
    }}));
    let service =
        CaseworkService::new(fixture.store.clone(), model, Vec::new()).expect("form policy");
    let create = bind_request(&service, request("work-seven", "work-seven"));
    let id = submit(&fixture, &service, &create).await;
    let tasks = fixture
        .database
        .query(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY slot",
            &[&id],
        )
        .await
        .unwrap();
    let form = |number| {
        serde_json::from_value::<DecisionKind>(json!({"type":"approve-form","outcome":"approved","result":{"number":number,"expires":"2028-07-14"}})).unwrap()
    };
    c2_sod2_claim_and_decide(
        &service,
        &fixture.reviewer_a,
        tasks[0].get(0),
        form(47),
        "sign-1",
    )
    .await;
    let second: Uuid = tasks[1].get(0);
    service
        .claim_review_task(&fixture.reviewer_b, second, None, "", 1, "claim-sign-2")
        .await
        .unwrap();
    for (index, decision) in [c2_sod2_approve(), form(48), form(100)]
        .into_iter()
        .enumerate()
    {
        let refusal = service
            .decide_review_task(
                &fixture.reviewer_b,
                second,
                ReviewTaskDecisionRequest { decision },
                None,
                "",
                2,
                &format!("wrong-form-{index}"),
            )
            .await;
        assert!(refusal.is_err());
        assert_eq!(
            count_for_request(&fixture, "casework_review_decisions", id).await,
            1
        );
        assert_eq!(lifecycles(&fixture, &[id]).await, ["reviewing"]);
    }
    for _ in 0..2 {
        service
            .decide_review_task(
                &fixture.reviewer_b,
                second,
                ReviewTaskDecisionRequest { decision: form(47) },
                None,
                "",
                2,
                "sign-2",
            )
            .await
            .unwrap();
    }
    let ReviewResultRead::Available(result) =
        service.review_result(&fixture.producer, id).await.unwrap()
    else {
        panic!("confirmed result")
    };
    assert_eq!(result.status, ReviewResultStatus::Approved);
    assert_eq!(
        result.result,
        Some(json!({"number":47,"expires":"2028-07-14"}))
    );
    assert_eq!(
        count_for_request(&fixture, "casework_review_decisions", id).await,
        2
    );
}

#[tokio::test]
async fn role_proofs_require_each_exact_step_and_only_selected_facts() {
    check_role_proofs(TimeDelta::minutes(-1)).await;
}

#[tokio::test]
async fn required_answers_keep_the_producer_time_when_the_queue_clamps_it() {
    check_role_proofs(TimeDelta::seconds(30)).await;
}

fn role_project(mut model: CaseworkProject) -> CaseworkProject {
    let mut answer = answer_project(false).review_policies.remove(0);
    let result_schema = answer.result_schema.as_mut().unwrap();
    result_schema["properties"]["internal"] = json!({"type":"string","maxLength":160});
    model.review_policies.push(answer);
    for producer in &mut model.trusted_producers {
        producer.review_policies.push("registry-answer".into());
    }
    let pin = model.compile_policy("registry-answer").unwrap().binding();
    let policy = &mut model.review_policies[0];
    policy.stages.truncate(1);
    let role = |step: &str, name: &str| {
        json!({
            "version":pin.version, "digest":pin.digest, "outcome":"found",
            "from":{"policy":pin.id, "procedure":"filing", "step":step, "untimed":true,
                    "question":{"summary":"summary"}, "result":{"correction":name}}
        })
    };
    policy.required_answers = serde_json::from_value(json!({
        "first":role("check","checked"),"second":role("inspect","inspected")
    }))
    .unwrap();
    policy.display_schema = json!({"type":"object","additionalProperties":false,
    "required":["summary","checked","inspected"],"properties":{
       "summary":{"type":"string","maxLength":160},
       "checked":{"type":"string","maxLength":160},
       "inspected":{"type":"string","maxLength":160}
    }});
    model
}

async fn check_role_proofs(offset: TimeDelta) {
    let fixture = fixture().await;
    let service = CaseworkService::new(
        fixture.store.clone(),
        role_project(project("1")),
        Vec::new(),
    )
    .unwrap();
    let first = Utc::now() + offset;
    let mut proofs = json!({});
    for (name, step, answer) in [("first", "check", "ok"), ("second", "inspect", "clear")] {
        let mut create = event("registry-answer", "one", 1, work(("filing", step), 1));
        create.first_submitted_at = Some(first);
        let id = submit(&fixture, &service, &create).await;
        if offset < TimeDelta::zero() && name == "first" {
            // Mix an older retained answer (only the queue column) with a new one.
            assert_eq!(
                fixture
                    .database
                    .execute(
                        "UPDATE casework_review_history SET detail=detail-'producerFirstSubmittedAt'
                         WHERE request_id=$1 AND kind='review-created'",
                        &[&id],
                    )
                    .await
                    .unwrap(),
                1
            );
        }
        c2_sod2_claim_and_decide(
            &service,
            &fixture.reviewer_a,
            task_id(&fixture, id, 0).await,
            DecisionKind::Answer {
                outcome: "found".into(),
                reason: None,
                public_reason: None,
                result: Some(json!({"correction":answer,"internal":"not for the deciding team"})),
            },
            &format!("answer-{step}"),
        )
        .await;
        let ReviewResultRead::Available(result) =
            service.review_result(&fixture.producer, id).await.unwrap()
        else {
            panic!("missing result")
        };
        proofs[name] = json!({"requestId":id,"resultId":result.result_id,"submissionDigest":result.submission_digest});
    }
    let display = json!({"summary":"Review one","checked":"ok","inspected":"clear"});
    let valid = json!({"display":display,"answers":proofs});
    let mut swapped = valid.clone();
    swapped["answers"] = json!({"first":proofs["second"],"second":proofs["first"]});
    swapped["display"] = json!({"summary":"Review one","checked":"clear","inspected":"ok"});
    let mut repeated = valid.clone();
    repeated["answers"]["second"] = proofs["first"].clone();
    repeated["display"]["inspected"] = json!("ok");
    let mut wrong = valid.clone();
    wrong["display"]["checked"] = json!("clear");
    let mut extra = valid.clone();
    extra["display"]["internal"] = json!("not for the deciding team");
    let mut create = event(
        "registry-correction",
        "one",
        1,
        work(("filing", "decide"), 1),
    );
    create.first_submitted_at = Some(first);
    for snapshot in [swapped, repeated, wrong, extra] {
        create.context = ReviewContext::Submitted { snapshot };
        assert!(service
            .create_review_request(
                &fixture.producer,
                create.clone(),
                &Uuid::new_v4().to_string()
            )
            .await
            .is_err());
    }
    create.context = ReviewContext::Submitted { snapshot: valid };
    let mut wrong_time = create.clone();
    wrong_time.first_submitted_at = Some(first + TimeDelta::nanoseconds(1));
    assert!(matches!(
        service
            .create_review_request(&fixture.producer, wrong_time, "wrong-time")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
    let id = submit(&fixture, &service, &create).await;
    c2_sod2_claim_and_decide(
        &service,
        &fixture.reviewer_b,
        task_id(&fixture, id, 0).await,
        c2_sod2_approve(),
        "approve",
    )
    .await;
    assert_eq!(lifecycles(&fixture, &[id]).await, ["approved"]);

    // Another review of the same original proof is already waiting.
    // Once the office receives the corrected filing that proof is stale,
    // even if the deciding officer raced with a fresh answer request.
    create.work = work(("filing", "decide"), 2);
    let waiting = submit(&fixture, &service, &create).await;
    let task = task_id(&fixture, waiting, 0).await;
    service
        .claim_review_task(&fixture.reviewer_b, task, None, "", 1, "claim-waiting")
        .await
        .unwrap();
    let mut correction = event("registry-answer", "one", 2, work(("filing", "inspect"), 1));
    correction.first_submitted_at = Some(first);
    submit(&fixture, &service, &correction).await;
    let approval = service
        .decide_review_task(
            &fixture.reviewer_b,
            task,
            ReviewTaskDecisionRequest {
                decision: c2_sod2_approve(),
            },
            None,
            "",
            2,
            "stale-answer",
        )
        .await;
    assert!(
        matches!(approval, Err(ReviewRuntimeError::Blocked(_))),
        "{approval:?}"
    );
    assert_eq!(
        lifecycles(&fixture, &[id, waiting]).await,
        ["approved", "reviewing"]
    );
    assert_eq!(
        count_for_request(&fixture, "casework_review_decisions", waiting).await,
        0
    );
    create.work = work(("filing", "decide"), 3);
    assert!(matches!(
        service
            .create_review_request(&fixture.producer, create, "stale-evidence")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
}

#[tokio::test]
async fn correction_keeps_the_producer_time_when_the_queue_clamps_it() {
    let f = fixture().await;
    let mut model = answer_project(false);
    model.review_policies[0].display_schema["x-registry-office"] =
        json!({"procedure":"filing","step":"inspect","corrections":true});
    let service = CaseworkService::new(f.store.clone(), model, Vec::new()).unwrap();
    let first = Utc::now() + TimeDelta::seconds(30);
    let filing = |version| {
        let mut create = event(
            "registry-answer",
            "one",
            version,
            work(("filing", "inspect"), version),
        );
        create.first_submitted_at = Some(first);
        bind_request(&service, create)
    };
    let id = submit(&f, &service, &filing(1)).await;
    let received: chrono::DateTime<Utc> = f.database.query_one(
        "SELECT r.created_at FROM casework_review_requests r
         JOIN casework_review_tasks t USING (request_id)
         WHERE r.request_id=$1 AND r.first_submitted_at=r.created_at AND t.waiting_since=r.created_at",
        &[&id],
    ).await.unwrap().get(0);
    assert!(received < first);
    c2_sod2_claim_and_decide(
        &service,
        &f.reviewer_a,
        task_id(&f, id, 0).await,
        DecisionKind::Answer {
            outcome: "found".into(),
            reason: None,
            public_reason: None,
            result: Some(json!({"correction":"original"})),
        },
        "answer-original",
    )
    .await;
    let ReviewResultRead::Available(result) = service.review_result(&f.producer, id).await.unwrap()
    else {
        panic!("missing result")
    };
    let correction = ReviewCorrection {
        previous: PreviousReviewResult {
            result_id: result.result_id,
            submission_digest: result.submission_digest.clone(),
        },
        request: filing(2),
        expires_after_seconds: None,
    };
    let mut wrong = correction.clone();
    wrong.request.first_submitted_at = Some(received);
    let receipt = service
        .correct_review(&f.producer, id, wrong, "receipt")
        .await;
    assert!(matches!(
        receipt,
        Err(ReviewRuntimeError::SubmissionConflict)
    ));
    let successor = service
        .correct_review(&f.producer, id, correction, "original")
        .await
        .unwrap();
    assert_eq!(
        lifecycles(&f, &[id, successor.accepted.accepted.request_id]).await,
        ["answered", "reviewing"]
    );
    let history = service
        .review_history(&f.reviewer_a, id, None, "", None, 100)
        .await
        .unwrap();
    let created = history
        .items
        .iter()
        .find(|e| e.kind == "review-created")
        .unwrap();
    assert_eq!(created.detail, json!({"completion":null}));
}

#[tokio::test]
async fn explicit_material_answer_successor_blocks_approval_without_delivery() {
    // Older policies can name a whole policy as the answer source. They must
    // also respect a correction made at the owner without a notification.
    let f = fixture().await;
    let mut model = project("1");
    let mut answer = answer_project(false).review_policies.remove(0);
    answer.display_schema["x-registry-office"] =
        json!({"procedure":"filing","step":"inspect","corrections":true});
    model.review_policies.push(answer);
    model.trusted_producers[0]
        .review_policies
        .push("registry-answer".into());
    let pin = model.compile_policy("registry-answer").unwrap().binding();
    let policy = &mut model.review_policies[0];
    policy.stages.truncate(1);
    policy.required_answers = serde_json::from_value(json!({"registry-answer":{
        "version":pin.version, "digest":pin.digest, "outcome":"found", "expiresAfterSeconds":[3600]
    }}))
    .unwrap();
    policy.display_schema = json!({"type":"object","additionalProperties":false,
    "required":["summary","correction"],"properties":{
      "summary":{"type":"string","maxLength":160},"correction":{"type":"string","maxLength":160}
    }});
    let service = CaseworkService::new(f.store.clone(), model, Vec::new()).unwrap();
    let first = Utc::now() - chrono::TimeDelta::minutes(1);
    let filing = |version| {
        let mut create = event(
            "registry-answer",
            "one",
            version,
            work(("filing", "inspect"), version),
        );
        create.policy = pin.clone().into();
        create.subject.id = "racing-successor".into();
        create.first_submitted_at = Some(first);
        create
    };
    let timed = TimedReviewCreateRequest {
        request: filing(1),
        expires_after_seconds: 3600,
    };
    let prior = service
        .create_timed_review_request(&f.producer, timed, "first")
        .await
        .unwrap()
        .accepted
        .accepted;
    c2_sod2_claim_and_decide(
        &service,
        &f.reviewer_a,
        task_id(&f, prior.request_id, 0).await,
        DecisionKind::Answer {
            outcome: "found".into(),
            reason: None,
            public_reason: None,
            result: Some(json!({"correction":"original"})),
        },
        "answer-original",
    )
    .await;
    let ReviewResultRead::Available(result) = service
        .review_result(&f.producer, prior.request_id)
        .await
        .unwrap()
    else {
        panic!("missing result")
    };
    let previous = PreviousReviewResult {
        result_id: result.result_id,
        submission_digest: result.submission_digest.clone(),
    };
    let mut approval = event(
        "registry-correction",
        "one",
        1,
        work(("filing", "decide"), 1),
    );
    approval.subject.id = "racing-successor".into();
    approval.first_submitted_at = Some(first);
    approval.context = ReviewContext::Submitted {
        snapshot: json!({"display":{"summary":"Review one","correction":"original"},
     "answers":{"registry-answer":{"requestId":prior.request_id,"resultId":previous.result_id,"submissionDigest":previous.submission_digest}}}),
    };
    let waiting = submit(&f, &service, &approval).await;
    let task = task_id(&f, waiting, 0).await;
    service
        .claim_review_task(&f.reviewer_b, task, None, "", 1, "claim")
        .await
        .unwrap();
    let correction = ReviewCorrection {
        previous,
        request: filing(2),
        expires_after_seconds: Some(3600),
    };
    approval.work = work(("filing", "decide"), 2);
    let successor = correction_during_admission(
        &f,
        prior.request_id,
        service.correct_review(&f.producer, prior.request_id, correction, "second"),
        service.create_review_request(&f.producer, approval.clone(), "racing"),
    )
    .await;
    let decided = service
        .decide_review_task(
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
        .await;
    assert!(
        matches!(decided, Err(ReviewRuntimeError::Blocked(_))),
        "{decided:?}"
    );
    assert_eq!(
        lifecycles(
            &f,
            &[
                prior.request_id,
                successor.accepted.accepted.request_id,
                waiting
            ]
        )
        .await,
        ["answered", "reviewing", "reviewing"]
    );
    assert_eq!(
        count_for_request(&f, "casework_review_decisions", waiting).await,
        0
    );
    assert!(matches!(
        service
            .create_review_request(&f.producer, approval, "stale")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
}

// Hold the answer until both transactions are running. Observe the actual
// blocking chain, so a scheduling delay cannot make this test pass.
async fn correction_during_admission<C, A: std::fmt::Debug>(
    f: &Fixture,
    answer: Uuid,
    change: impl std::future::Future<Output = Result<C, ReviewRuntimeError>>,
    admission: impl std::future::Future<Output = Result<A, ReviewRuntimeError>>,
) -> C {
    let holder = c2_backend_pid(f).await;
    f.database.batch_execute("BEGIN").await.unwrap();
    f.database
        .query_one(
            "SELECT request_id FROM casework_review_requests WHERE request_id=$1 FOR UPDATE",
            &[&answer],
        )
        .await
        .unwrap();
    tokio::pin!(change, admission);
    let writer = tokio::select! {
        result = &mut change => panic!("replacement must wait for the answer: {:?}", result.err()),
        pid = c2_wait_for_blocked_session(f,holder,"replacement on answer") => pid,
    };
    tokio::select! {
        result = &mut admission => panic!("admission must wait for the replacement: {result:?}"),
        _ = c2_wait_for_blocked_session(f,writer,"decision on replacement") => {}
    }
    release_lock(f).await;
    let (change, decision) = tokio::join!(change, admission);
    assert!(
        matches!(decision, Err(ReviewRuntimeError::Invalid)),
        "{decision:?}"
    );
    change.unwrap()
}
