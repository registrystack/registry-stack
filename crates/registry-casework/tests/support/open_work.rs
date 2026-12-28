//! Open work across an upgrade: a stored review is read as it was stored,
//! stranded work is blocked one item at a time, and an operator can end what
//! nobody can finish.
use super::*;
use registry_casework::{
    report_open_work, ActivationCandidate, ActivationError, ActivationPlan, ApplyRequest,
    AuditCapture, CancelBlockedReviewError, CaseworkAudit, OpenWork,
};

/// The closure v0.60.0 compiled from `casework.yaml` beside it, as
/// PostgreSQL stored it. It is never regenerated.
const RELEASED_CLOSURE: &str =
    include_str!("../fixtures/v0.60.0-stored-closure/policy-snapshot.json");
/// The same project, as the v0.62.0 runtime stored it for a review it accepted.
/// It is never regenerated.
const RELEASED_CLOSURE_V062: &str =
    include_str!("../fixtures/v0.62.0-stored-closure/policy-snapshot.json");
const DATABASE: &str = "casework-review-test";
const DESTINATION: &str = "registry-completion";

fn digest(fill: char) -> String {
    format!("sha256:{}", fill.to_string().repeat(64))
}

fn candidate<'a>(project: &'a CaseworkProject, digest: &'a str) -> ActivationCandidate<'a> {
    project.check().expect("candidate project");
    ActivationCandidate {
        posture: registry_platform_config::Posture::Production,
        database_id: DATABASE,
        package_digest: digest,
        project,
        providers: &[],
        completion_destinations: &[],
        document_store: false,
    }
}

fn service(fixture: &Fixture, project: &CaseworkProject) -> CaseworkService {
    CaseworkService::new(
        fixture.store.clone(),
        project.clone(),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("service")
}

async fn open(fixture: &Fixture, service: &CaseworkService, subject: &str) -> Uuid {
    service
        .create_review_request(
            &fixture.producer,
            bind_request(service, request(subject, subject)),
            subject,
        )
        .await
        .expect("create review")
        .accepted
        .request_id
}

/// The fixture's registry as a context provider.
fn registry(fixture: &Fixture) -> Arc<ReviewSource> {
    Arc::new(ReviewSource {
        revoked: Arc::clone(&fixture.source_revoked),
        state: Arc::clone(&fixture.source_state),
        read_blocked: Arc::clone(&fixture.source_read_blocked),
        read_started: Arc::clone(&fixture.source_read_started),
        read_continue: Arc::clone(&fixture.source_read_continue),
        advanced: Arc::clone(&fixture.source_advanced),
    })
}

/// Open a review whose context the registry holds.
async fn open_from_registry(fixture: &Fixture, project: &CaseworkProject, subject: &str) -> Uuid {
    let service = CaseworkService::new(
        fixture.store.clone(),
        project.clone(),
        [registry(fixture) as Arc<dyn ReviewContextProvider>],
    )
    .expect("service with a provider");
    let mut input = request(subject, subject);
    input.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: format!("registry:record:{subject}"),
        },
    };
    service
        .create_review_request(&fixture.producer, bind_request(&service, input), subject)
        .await
        .expect("create a review the registry holds")
        .accepted
        .request_id
}

async fn plan(
    fixture: &Fixture,
    project: &CaseworkProject,
    completion_destinations: &[String],
) -> ActivationPlan {
    let digest = digest('c');
    fixture
        .store
        .plan_activation(&ActivationCandidate {
            completion_destinations,
            ..candidate(project, &digest)
        })
        .await
        .expect("plan")
}

fn open_work(plan: &ActivationPlan) -> &OpenWork {
    &plan.effects.as_ref().expect("effects").open_work
}

async fn apply(
    fixture: &Fixture,
    candidate: &ActivationCandidate<'_>,
    accept_blocked: u64,
) -> Result<OpenWork, ActivationError> {
    let runtime_user = fixture.store.current_user().await.unwrap();
    fixture
        .split
        .migration_store()
        .with_audit(registry_casework::CaseworkAudit::capture().0)
        .apply_activation(
            &runtime_user,
            candidate,
            &ApplyRequest {
                accept_blocked,
                ..ApplyRequest::default()
            },
        )
        .await
        .map(|applied| applied.effects.open_work)
}

async fn approve(
    fixture: &Fixture,
    service: &CaseworkService,
    reviewer: &ActorContext,
    request_id: Uuid,
    stage: i32,
) -> Result<(), ReviewRuntimeError> {
    let task = task_id(fixture, request_id, stage).await;
    service
        .claim_review_task(reviewer, task, None, "", 1, &format!("claim-{task}"))
        .await?;
    service
        .decide_review_task(
            reviewer,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            &format!("decide-{task}"),
        )
        .await?;
    Ok(())
}

async fn lifecycle(fixture: &Fixture, request_id: Uuid) -> String {
    fixture
        .database
        .query_one(
            "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0)
}

/// Put the previous release's stored policy on an open review, as an upgrade
/// finds it.
async fn store_released_policy(fixture: &Fixture, request_id: Uuid) {
    store_policy(fixture, request_id, RELEASED_CLOSURE).await;
}

async fn store_policy(fixture: &Fixture, request_id: Uuid, closure: &str) {
    let closure: serde_json::Value = serde_json::from_str(closure).unwrap();
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
                SET policy_snapshot=$2,policy_id=$3,policy_version=$4,policy_digest=$5
              WHERE request_id=$1",
            &[
                &request_id,
                &closure,
                &closure["identity"]["id"].as_str().unwrap(),
                &closure["identity"]["version"].as_str().unwrap(),
                &closure["identity"]["digest"].as_str().unwrap(),
            ],
        )
        .await
        .unwrap();
}

/// Add a control a later release invented to the first stage.
async fn store_unknown_member(fixture: &Fixture, request_id: Uuid) {
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
                SET policy_snapshot=jsonb_set(policy_snapshot,'{stages,0,excludeColleagues}','true')
              WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap();
}

/// The project with its first stage in a queue of its own.
fn intake_project(version: &str) -> CaseworkProject {
    let mut project = project(version);
    project.queues.push(QueuePolicy {
        id: "intake".into(),
        label: "Intake".into(),
    });
    project.teams[0].serves.push("intake".into());
    project.review_policies[0].stages[0].queue = "intake".into();
    project
}

async fn serve_intake(fixture: &Fixture) {
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('intake','review-team',1)",
            &[],
        )
        .await
        .unwrap();
}

#[tokio::test]
async fn a_review_the_previous_release_stored_is_decided_after_the_upgrade() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "stored-by-v0.60.0").await;
    store_released_policy(&fixture, request_id).await;

    let plan = plan(&fixture, &project("1"), &[DESTINATION.into()]).await;
    assert_eq!(open_work(&plan).reviews.continues, 1);
    assert_eq!(open_work(&plan).blocked(), 0);

    // The frozen rules still bind: stage two excludes the stage one reviewer.
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await
    .expect("decide stage one under the stored policy");
    assert!(
        approve(
            &fixture,
            &fixture.service_v1,
            &fixture.reviewer_a,
            request_id,
            1
        )
        .await
        .is_err(),
        "the stored separation rule still holds"
    );
    assert_eq!(lifecycle(&fixture, request_id).await, "reviewing");
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_b,
        request_id,
        1,
    )
    .await
    .expect("decide stage two under the stored policy");
    assert_eq!(lifecycle(&fixture, request_id).await, "approved");
    let result = fixture
        .service_v1
        .review_result(&fixture.producer, request_id)
        .await
        .expect("read the result");
    let ReviewResultRead::Available(result) = result else {
        panic!("the result is available");
    };
    let closure: serde_json::Value = serde_json::from_str(RELEASED_CLOSURE).unwrap();
    assert_eq!(json!(result.policy.digest), closure["identity"]["digest"]);
}

#[tokio::test]
async fn an_unknown_member_blocks_its_own_review_and_no_other() {
    let fixture = fixture().await;
    let blocked = open(&fixture, &fixture.service_v1, "unknown-member").await;
    let other = open(&fixture, &fixture.service_v1, "readable").await;
    store_unknown_member(&fixture, blocked).await;

    let started = report_open_work(&fixture.store, &project("1"), &[], &[DESTINATION.into()])
        .await
        .expect("open work never refuses a start");
    assert_eq!(started.reviews.continues, 1);
    let [group] = started.reviews.blocked_by.as_slice() else {
        panic!("one group: {started:?}");
    };
    assert_eq!(group.request_ids, [blocked]);
    assert!(
        group.reasons[0].contains("excludeColleagues"),
        "the reason names the member: {:?}",
        group.reasons
    );

    // Every way to move the review answers that it is blocked.
    let task = task_id(&fixture, blocked, 0).await;
    let service = &fixture.service_v1;
    let refused = [
        service
            .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim-blocked")
            .await
            .map(|_| ()),
        service
            .assign_review_task(
                &fixture.supervisor,
                task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: None,
                },
                "assign-blocked",
            )
            .await
            .map(|_| ()),
        service
            .review_task_context(&fixture.reviewer_a, task, None, "")
            .await
            .map(|_| ()),
    ];
    for refusal in refused {
        assert!(
            matches!(refusal, Err(ReviewRuntimeError::Blocked(_))),
            "{refusal:?}"
        );
    }

    // It is still listed, and the producer still finds it open.
    let listed = service
        .review_tasks(&fixture.reviewer_a, None, "", None, None, 50)
        .await
        .expect("a blocked review never fails the list");
    assert_eq!(listed.items.len(), 2);
    let producer = service
        .review_request(&fixture.producer, blocked)
        .await
        .expect("the producer reads the open review");
    assert_eq!(producer.lifecycle, ReviewRequestLifecycle::Reviewing);

    approve(&fixture, service, &fixture.reviewer_a, other, 0)
        .await
        .expect("the other review is decided");
    approve(&fixture, service, &fixture.reviewer_b, other, 1)
        .await
        .expect("the other review settles");
    assert_eq!(lifecycle(&fixture, other).await, "approved");
    assert_eq!(lifecycle(&fixture, blocked).await, "reviewing");
}

#[tokio::test]
async fn a_changed_control_in_a_stored_policy_blocks_the_review() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "tampered").await;
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
                SET policy_snapshot=jsonb_set(policy_snapshot,'{stages,0,excludeInitiator}','false')
              WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap();
    let refusal = approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await;
    assert!(
        matches!(refusal, Err(ReviewRuntimeError::Blocked(_))),
        "{refusal:?}"
    );
}

#[tokio::test]
async fn a_settled_review_is_shown_without_a_policy_this_release_can_run() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "settled").await;
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await
    .unwrap();
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_b,
        request_id,
        1,
    )
    .await
    .unwrap();
    store_unknown_member(&fixture, request_id).await;

    let plan = plan(&fixture, &project("1"), &[DESTINATION.into()]).await;
    assert_eq!(open_work(&plan).reviews, Default::default());
    let task = task_id(&fixture, request_id, 0).await;
    let service = &fixture.service_v1;
    let shown = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("show the task");
    assert_eq!(
        shown.decision_receipt.unwrap().outcome_label.as_deref(),
        Some("Approved")
    );
    let context = service
        .review_task_context(&fixture.reviewer_a, task, None, "")
        .await
        .expect("show what was decided");
    assert!(context.policy_closure.is_none());
    assert!(matches!(
        context.context,
        ReviewTaskContextData::Submitted { .. }
    ));
    assert!(matches!(
        service.review_result(&fixture.producer, request_id).await,
        Ok(ReviewResultRead::Available(_))
    ));
}

#[tokio::test]
async fn an_upgrade_with_unchanged_configuration_blocks_nothing() {
    let fixture = fixture().await;
    let first = digest('a');
    let active = project("1");
    apply(&fixture, &candidate(&active, &first), 0)
        .await
        .expect("first package");
    for subject in ["unchanged-one", "unchanged-two"] {
        open(&fixture, &fixture.service_v1, subject).await;
    }
    settle_review_for_completion(&fixture, "unchanged-delivery").await;
    let second = digest('b');
    let destinations = [DESTINATION.to_owned()];
    let effects = apply(
        &fixture,
        &ActivationCandidate {
            completion_destinations: &destinations,
            ..candidate(&active, &second)
        },
        0,
    )
    .await
    .expect("the same configuration in a new package");
    assert_eq!(effects.reviews.continues, 2);
    assert_eq!(effects.completion_deliveries.continues, 1);
    assert_eq!(effects.blocked(), 0);
    assert!(effects.reviews.stalled_by.is_empty());
}

/// A package that removes a queue an open review needs: planned, refused
/// without the count, applied with it, and ended by the operator.
#[tokio::test]
async fn removing_a_queue_blocks_its_reviews_until_an_operator_cancels_them() {
    let fixture = fixture().await;
    serve_intake(&fixture).await;
    let before = intake_project("1");
    let working = service(&fixture, &before);
    let blocked = open(&fixture, &working, "in-intake").await;
    let advanced = open(&fixture, &working, "past-intake").await;
    approve(&fixture, &working, &fixture.reviewer_a, advanced, 0)
        .await
        .unwrap();

    let without = project("1");
    let digest = digest('d');
    let package = candidate(&without, &digest);
    let planned = plan(&fixture, &without, &[]).await;
    assert!(planned.refusals.is_empty(), "{:?}", planned.refusals);
    assert!(planned.changes_pending);
    let work = open_work(&planned);
    assert_eq!((work.reviews.continues, work.reviews.blocked), (1, 1));
    let [group] = work.reviews.blocked_by.as_slice() else {
        panic!("one group: {work:?}");
    };
    assert_eq!(
        (group.policy.as_str(), group.version.as_str(), group.reviews),
        ("registry-correction", "1", 1)
    );
    assert!(group.reasons[0].contains("queue intake"), "{group:?}");
    assert!(
        group.exit.contains("put back queue intake") && group.exit.contains("cancel-review"),
        "{group:?}"
    );
    assert_eq!(work.reviews.oldest_blocked_at, Some(group.oldest_at));

    let activations = || async {
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM information_schema.tables t
                  WHERE t.table_schema=current_schema() AND t.table_name='casework_activations'",
                &[],
            )
            .await
            .unwrap()
            .get::<_, i64>(0)
    };
    let tables = activations().await;
    let refusal = apply(&fixture, &package, 0)
        .await
        .expect_err("more blocked items than accepted must refuse");
    assert!(
        matches!(&refusal, ActivationError::OpenWorkBlocked { open_work, accepted: 0 } if open_work.blocked() == 1),
        "{refusal}"
    );
    assert_eq!(activations().await, tables);
    assert!(fixture.store.active_activation().await.unwrap().is_none());

    // Fewer blocked items than accepted is fine.
    let applied = apply(&fixture, &package, 2).await.expect("apply");
    assert_eq!(applied.blocked(), 1);

    let service = service(&fixture, &without);
    let refusal = approve(&fixture, &service, &fixture.reviewer_a, blocked, 0).await;
    assert!(
        matches!(&refusal, Err(ReviewRuntimeError::Blocked(reason)) if reason.contains("intake")),
        "{refusal:?}"
    );

    let (audit, capture) = CaseworkAudit::capture();
    let operator = fixture.store.clone().with_audit(audit);
    // A review that can continue is not the operator's to end.
    assert!(matches!(
        operator
            .cancel_blocked_review(&package, advanced, "OPS-1042")
            .await,
        Err(CancelBlockedReviewError::NotBlocked)
    ));
    assert_eq!(lifecycle(&fixture, advanced).await, "reviewing");
    assert_eq!(
        capture.responses("review-cancelled").last().unwrap()["outcome"],
        "refused"
    );
    approve(&fixture, &service, &fixture.reviewer_b, advanced, 1)
        .await
        .expect("the other review is decided");

    let cancelled = operator
        .cancel_blocked_review(&package, blocked, "OPS-1042")
        .await
        .expect("cancel the blocked review");
    assert_eq!(cancelled.review_status, ReviewResultStatus::Cancelled);
    assert_eq!(cancelled.blocked_by, group.reasons);
    assert_cancelled_for_the_producer(&fixture, &service, blocked, cancelled.result_id).await;
    assert_operator_audited(&capture, blocked, "OPS-1042");
    // The requester can read this history. It names neither the operator nor
    // the configuration.
    let detail: String = fixture
        .database
        .query_one(
            "SELECT detail::text FROM casework_review_history
              WHERE request_id=$1 AND kind='review-cancelled'",
            &[&blocked],
        )
        .await
        .unwrap()
        .get(0);
    assert!(!detail.contains("OPS-1042") && !detail.contains("intake"));

    assert!(matches!(
        operator
            .cancel_blocked_review(&package, blocked, "OPS-1042")
            .await,
        Err(CancelBlockedReviewError::Settled)
    ));
    assert!(matches!(
        operator
            .cancel_blocked_review(&package, Uuid::new_v4(), "OPS-1042")
            .await,
        Err(CancelBlockedReviewError::NotFound)
    ));
}

async fn assert_cancelled_for_the_producer(
    fixture: &Fixture,
    service: &CaseworkService,
    request_id: Uuid,
    result_id: Uuid,
) {
    let feed = service
        .review_result_feed(&fixture.producer, None, 50)
        .await
        .expect("result feed");
    assert!(feed
        .items
        .iter()
        .any(|entry| entry.request_id == request_id && entry.result_id == result_id));
    let ReviewResultRead::Available(result) = service
        .review_result(&fixture.producer, request_id)
        .await
        .expect("result")
    else {
        panic!("the result is available");
    };
    assert_eq!(result.status, ReviewResultStatus::Cancelled);
    assert_eq!(result.outcome, None);
    assert_terminal_atomic(fixture, request_id, 1).await;
    let open_tasks: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_tasks
              WHERE request_id=$1 AND state IN ('open','claimed')",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(open_tasks, 0);
}

fn assert_operator_audited(capture: &AuditCapture, request_id: Uuid, reference: &str) {
    let named = registry_platform_audit::AuditKeyHasher::unkeyed_dev_only()
        .audit_reference_hash(
            "casework-operator-reference-v1",
            &request_id.to_string(),
            reference,
        )
        .unwrap();
    let entries: Vec<_> = capture
        .entries()
        .into_iter()
        .filter(|entry| entry["record"]["operatorReferenceHash"] == json!(named))
        .collect();
    assert_eq!(
        entries
            .iter()
            .map(|entry| entry["phase"].as_str().unwrap())
            .collect::<Vec<_>>(),
        ["request", "response"]
    );
    for entry in &entries {
        assert_eq!(entry["schema"], "casework-review-recovery-audit/v1");
        assert_eq!(entry["record"]["profileId"], "system:operator");
        assert_eq!(
            entry["record"]["reviewRequestPseudonym"],
            capture.reference("reviewRequestId", &request_id.to_string())
        );
    }
    assert_eq!(entries[1]["record"]["blockedBy"], json!(["queue-removed"]));
    assert!(!serde_json::to_string(&capture.entries())
        .unwrap()
        .contains(reference));
}

#[tokio::test]
async fn an_operator_cannot_cancel_with_a_configuration_that_is_not_active() {
    let fixture = fixture().await;
    serve_intake(&fixture).await;
    let active = intake_project("1");
    let active_digest = digest('a');
    apply(&fixture, &candidate(&active, &active_digest), 0)
        .await
        .unwrap();
    let request_id = open(&fixture, &service(&fixture, &active), "not-active").await;
    // This package would make the review look blocked, but it does not run.
    let other = project("1");
    let other_digest = digest('b');
    let not_active = candidate(&other, &other_digest);
    let elsewhere = ActivationCandidate {
        database_id: "another-database",
        ..candidate(&other, &active_digest)
    };
    let development = ActivationCandidate {
        posture: registry_platform_config::Posture::Development,
        ..candidate(&other, &active_digest)
    };
    for candidate in [&not_active, &elsewhere, &development] {
        assert!(matches!(
            fixture
                .store
                .cancel_blocked_review(candidate, request_id, "OPS-1")
                .await,
            Err(CancelBlockedReviewError::NotActive(_))
        ));
    }
    for reference in ["", "someone@example.test", "two words"] {
        assert!(matches!(
            fixture
                .store
                .cancel_blocked_review(&candidate(&active, &active_digest), request_id, reference)
                .await,
            Err(CancelBlockedReviewError::OperatorReference)
        ));
    }
    assert_eq!(lifecycle(&fixture, request_id).await, "reviewing");

    // The operator's runtime file binds no deployment for a provider the
    // active package declares. The serving process binds it, and decides the
    // review meanwhile.
    let mut sourced = intake_project("2");
    current_source(&mut sourced);
    let sourced_digest = digest('e');
    let provider = registry(&fixture);
    let providers: [&dyn ReviewContextProvider; 1] = [provider.as_ref()];
    let bound = ActivationCandidate {
        providers: &providers,
        ..candidate(&sourced, &sourced_digest)
    };
    apply(&fixture, &bound, 0).await.unwrap();
    let from_registry = open_from_registry(&fixture, &sourced, "unbound-provider").await;
    let unbound = candidate(&sourced, &sourced_digest);
    let planned = fixture.store.plan_activation(&unbound).await.unwrap();
    let [group] = open_work(&planned).reviews.blocked_by.as_slice() else {
        panic!("only the review that reads the registry: {planned:?}");
    };
    assert_eq!(group.request_ids, [from_registry]);
    assert!(
        group.exit.contains("contextProviders.registry") && !group.exit.contains("cancel-review"),
        "{group:?}"
    );
    let groups = open_work(&planned).blocked_groups();
    assert_eq!(groups.len(), 1);
    assert!(groups[0].missing_binding, "{groups:?}");
    let refusal = fixture
        .store
        .cancel_blocked_review(&unbound, from_registry, "OPS-1")
        .await;
    assert!(
        matches!(&refusal, Err(CancelBlockedReviewError::NotActive(message))
            if message.contains("contextProviders.registry")),
        "{refusal:?}"
    );
    assert_eq!(lifecycle(&fixture, from_registry).await, "reviewing");

    // With the provider bound the review continues, as it does for reviewers.
    assert!(matches!(
        fixture
            .store
            .cancel_blocked_review(&bound, from_registry, "OPS-1")
            .await,
        Err(CancelBlockedReviewError::NotBlocked)
    ));

    // A review the active package blocks for another reason is still the
    // operator's to end, with or without the binding.
    let mut without_intake = project("2");
    current_source(&mut without_intake);
    let without_digest = digest('f');
    let package = candidate(&without_intake, &without_digest);
    apply(&fixture, &package, 2).await.unwrap();
    fixture
        .store
        .cancel_blocked_review(&package, from_registry, "OPS-1")
        .await
        .expect("its queue is gone whatever the runtime file binds");
}

/// A producer that signs in as somebody else cannot read what its old identity
/// submitted, so the exit says how the result still reaches it.
#[tokio::test]
async fn a_cancelled_result_waits_for_the_producers_old_identity() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "producer-moved").await;
    let mut moved = project("1");
    moved.trusted_producers[0].subject = "replacement-service".into();
    let package_digest = digest('b');
    let package = candidate(&moved, &package_digest);
    let applied = apply(&fixture, &package, 1).await.unwrap();
    assert!(
        applied.reviews.blocked_by[0]
            .exit
            .contains("put the old identity back until it has read it"),
        "{applied:?}"
    );
    let cancelled = fixture
        .store
        .cancel_blocked_review(&package, request_id, "OPS-1")
        .await
        .expect("cancel");
    let mut replacement = fixture.producer.clone();
    replacement.principal.subject = "replacement-service".into();
    let read = service(&fixture, &moved)
        .review_result(&replacement, request_id)
        .await;
    assert!(
        matches!(read, Err(ReviewRuntimeError::NotFound)),
        "{read:?}"
    );
    assert_cancelled_for_the_producer(
        &fixture,
        &service(&fixture, &project("1")),
        request_id,
        cancelled.result_id,
    )
    .await;
}

/// Wait until `count` sessions of the store wait for a row. A cancel first
/// takes the migration lock of the whole database, which another test can hold,
/// and a session waiting for that one is not in the queue yet.
async fn wait_for_lock_waiters(
    observer: &tokio_postgres::Client,
    application_name: &str,
    count: i64,
) {
    tokio::time::timeout(std::time::Duration::from_secs(20), async {
        loop {
            let waiting: i64 = observer
                .query_one(
                    "SELECT count(*) FROM pg_stat_activity
                      WHERE application_name=$1 AND wait_event_type='Lock'
                        AND wait_event IN ('transactionid','tuple')",
                    &[&application_name],
                )
                .await
                .unwrap()
                .get(0);
            if waiting >= count {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{count} sessions wait for the review"));
}

/// A review that stops being blocked while the cancel waits is not cancelled.
#[tokio::test]
async fn an_operator_cancel_decides_on_the_review_as_it_is_once_locked() {
    let mut fixture = fixture().await;
    serve_intake(&fixture).await;
    let request_id = open(
        &fixture,
        &service(&fixture, &intake_project("1")),
        "cancel-race",
    )
    .await;
    let without = project("1");
    let package_digest = digest('d');
    apply(&fixture, &candidate(&without, &package_digest), 1)
        .await
        .unwrap();

    // Another transaction holds the review and moves it past the stage whose
    // queue is gone.
    let transaction = fixture.database.transaction().await.unwrap();
    transaction
        .execute(
            "UPDATE casework_review_requests SET active_stage_index=1 WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap();
    let store = fixture.store.clone();
    let cancel = tokio::spawn(async move {
        store
            .cancel_blocked_review(&candidate(&without, &package_digest), request_id, "OPS-1")
            .await
    });
    let observer = connect_review_test_database(&review_test_database_url()).await;
    wait_for_lock_waiters(&observer, &fixture.application_name, 1).await;
    transaction.commit().await.unwrap();
    assert!(matches!(
        cancel.await.unwrap(),
        Err(CancelBlockedReviewError::NotBlocked)
    ));
    assert_eq!(lifecycle(&fixture, request_id).await, "reviewing");
    assert_eq!(
        count_for_request(&fixture, "casework_review_results", request_id).await,
        0
    );
}

/// An operator's cancel and a reviewer's decision that both wait for one
/// review end it once, whichever comes first. A process that still serves the
/// earlier configuration takes the decision, because the active one refuses it.
#[tokio::test]
async fn an_operator_cancel_and_a_decision_settle_a_review_once() {
    for decision_first in [true, false] {
        let mut fixture = fixture().await;
        serve_intake(&fixture).await;
        let serving = service(&fixture, &intake_project("1"));
        let request_id = open(&fixture, &serving, "cancel-or-decide").await;
        let task = task_id(&fixture, request_id, 0).await;
        serving
            .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim")
            .await
            .unwrap();
        let without = project("1");
        let package_digest = digest('d');
        apply(&fixture, &candidate(&without, &package_digest), 1)
            .await
            .unwrap();

        let store = fixture.store.clone();
        let cancel = async move {
            store
                .cancel_blocked_review(&candidate(&without, &package_digest), request_id, "OPS-1")
                .await
        };
        let reviewer = fixture.reviewer_a.clone();
        let decide = async move {
            serving
                .decide_review_task(
                    &reviewer,
                    task,
                    ReviewTaskDecisionRequest {
                        decision: DecisionKind::Reject {
                            outcome: "incorrect".into(),
                            public_reason: Some("The record could not be matched.".into()),
                            reason: Some("private reason".into()),
                            result: Some(json!({"correction": "bounded correction"})),
                        },
                    },
                    None,
                    "",
                    2,
                    "decide",
                )
                .await
        };

        // Row locks are granted in the order they were asked for, so the two
        // queue behind this one in the order under test.
        let observer = connect_review_test_database(&review_test_database_url()).await;
        let transaction = fixture.database.transaction().await.unwrap();
        transaction
            .execute(
                "SELECT 1 FROM casework_review_requests WHERE request_id=$1 FOR UPDATE",
                &[&request_id],
            )
            .await
            .unwrap();
        let (cancel, decide) = if decision_first {
            let decide = tokio::spawn(decide);
            wait_for_lock_waiters(&observer, &fixture.application_name, 1).await;
            (tokio::spawn(cancel), decide)
        } else {
            let cancel = tokio::spawn(cancel);
            wait_for_lock_waiters(&observer, &fixture.application_name, 1).await;
            (cancel, tokio::spawn(decide))
        };
        wait_for_lock_waiters(&observer, &fixture.application_name, 2).await;
        transaction.commit().await.unwrap();

        let cancelled = cancel.await.unwrap();
        let decided = decide.await.unwrap();
        let (status, decisions) = if decision_first {
            decided.expect("the decision came first");
            assert!(
                matches!(cancelled, Err(CancelBlockedReviewError::Settled)),
                "{cancelled:?}"
            );
            (ReviewResultStatus::Rejected, 1)
        } else {
            cancelled.expect("the cancel came first");
            assert!(
                matches!(decided, Err(ReviewRuntimeError::NotFound)),
                "{decided:?}"
            );
            (ReviewResultStatus::Cancelled, 0)
        };
        let ReviewResultRead::Available(result) = fixture
            .service_v1
            .review_result(&fixture.producer, request_id)
            .await
            .expect("result")
        else {
            panic!("the result is available");
        };
        assert_eq!(result.status, status);
        assert_terminal_atomic(&fixture, request_id, 1).await;
        assert_eq!(
            count_for_request(&fixture, "casework_review_decisions", request_id).await,
            decisions
        );
    }
}

/// Reviews with the same reasons can come from separate groups of the count,
/// here because they wait at different stages. The report still names the
/// oldest of them all first.
#[tokio::test]
async fn blocked_reviews_are_named_oldest_first_across_stages() {
    let fixture = fixture().await;
    let mut expected = Vec::new();
    for (minute, stage) in [(0_i64, 0_i32), (1, 1), (2, 0)] {
        let subject = format!("interleaved-{minute}");
        let request_id = open(&fixture, &fixture.service_v1, &subject).await;
        fixture
            .database
            .execute(
                "UPDATE casework_review_requests
                    SET created_at=TIMESTAMPTZ '2026-01-01 00:00:00Z'+($2::bigint * interval '1 minute'),
                        active_stage_index=$3
                  WHERE request_id=$1",
                &[&request_id, &minute, &stage],
            )
            .await
            .unwrap();
        expected.push(request_id);
    }
    let mut moved = project("1");
    moved.trusted_producers[0].subject = "replacement-service".into();
    let planned = plan(&fixture, &moved, &[]).await;
    let [group] = open_work(&planned).reviews.blocked_by.as_slice() else {
        panic!("one group: {planned:?}");
    };
    assert_eq!(group.request_ids, expected);
}

/// What a package change does to open reviews, one change at a time.
#[tokio::test]
async fn only_what_an_open_review_still_needs_blocks_it() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "needs").await;

    let mut edited = project("1");
    edited.review_policies[0].stages[1].deciding_profiles = vec!["supervisor".into()];
    let mut renamed = project("2");
    renamed.access_profiles[0].id = "clerk".into();
    renamed.teams[0].member_profiles = vec!["clerk".into()];
    for stage in &mut renamed.review_policies[0].stages {
        stage.deciding_profiles = vec!["clerk".into()];
    }
    let mut requester = project("1");
    requester.trusted_producers[0].id = "registry-service".into();
    let mut rebound = project("1");
    rebound.trusted_producers[0].subject = "replacement-service".into();

    for (change, project, reason) in [
        ("another stage rule", edited, None),
        (
            "the only deciding profile",
            renamed,
            Some("no access profile that may decide its stage primary"),
        ),
        ("the producer", requester, Some("producer registry")),
        (
            "the producer's identity",
            rebound,
            Some("producer registry"),
        ),
    ] {
        let plan = plan(&fixture, &project, &[]).await;
        let work = open_work(&plan);
        assert!(plan.refusals.is_empty(), "{change}: {:?}", plan.refusals);
        match reason {
            None => assert_eq!(work.blocked(), 0, "{change}: {work:?}"),
            Some(reason) => {
                assert_eq!(work.reviews.blocked, 1, "{change}");
                assert_eq!(work.reviews.blocked_by[0].request_ids, [request_id]);
                assert!(
                    work.reviews.blocked_by[0]
                        .reasons
                        .iter()
                        .any(|found| found.contains(reason)),
                    "{change}: {work:?}"
                );
            }
        }
    }
}

fn changed_claim() -> CaseworkProject {
    let mut changed = project("2");
    for profile in &mut changed.access_profiles {
        if profile.id != "producer" {
            profile.principal_claim = "registry_principal".into();
        }
    }
    changed.trusted_producers[0].trusted_initiator_principal_claim =
        Some("registry_principal".into());
    changed
}

#[tokio::test]
async fn a_claim_change_blocks_open_reviews_and_no_settled_one() {
    let fixture = fixture().await;
    settle_review_for_completion(&fixture, "settled-initiator").await;
    let changed = changed_claim();
    let first = digest('a');
    let destinations = [DESTINATION.to_owned()];
    let package = ActivationCandidate {
        completion_destinations: &destinations,
        ..candidate(&changed, &first)
    };
    assert_eq!(
        apply(&fixture, &package, 0)
            .await
            .expect("only settled reviews name an initiator")
            .blocked(),
        0
    );

    let request_id = open(&fixture, &fixture.service_v1, "open-initiator").await;
    let planned = plan(&fixture, &changed, &destinations).await;
    let [group] = open_work(&planned).reviews.blocked_by.as_slice() else {
        panic!("one group: {planned:?}");
    };
    assert_eq!(group.request_ids, [request_id]);
    assert!(
        group
            .reasons
            .iter()
            .any(|reason| reason.contains("its initiator was recorded under")),
        "{group:?}"
    );
    // Under the other claim nobody can be shown not to be the initiator.
    let refusal = approve(
        &fixture,
        &service(&fixture, &changed),
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await;
    assert!(
        matches!(refusal, Err(ReviewRuntimeError::Blocked(_))),
        "{refusal:?}"
    );
}

/// An initiator is recorded with the address they sign in at. When the package
/// names another one, their review waits as it does after a claim change.
#[tokio::test]
async fn another_initiator_issuer_blocks_the_open_reviews_that_exclude_their_initiator() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "open-initiator-issuer").await;
    let mut changed = project("2");
    changed.trusted_producers[0].trusted_initiator_issuer = Some("https://staff.test".into());
    let destinations = [DESTINATION.to_owned()];
    let planned = plan(&fixture, &changed, &destinations).await;
    let [group] = open_work(&planned).reviews.blocked_by.as_slice() else {
        panic!("one group: {planned:?}");
    };
    assert_eq!(group.request_ids, [request_id]);
    let [reason] = group.reasons.as_slice() else {
        panic!("one reason: {group:?}");
    };
    assert!(reason.contains("trustedInitiatorIssuer"), "{reason}");
    assert!(group.exit.contains("trustedInitiatorIssuer"), "{group:?}");

    let refusal = approve(
        &fixture,
        &service(&fixture, &changed),
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await;
    assert!(
        matches!(refusal, Err(ReviewRuntimeError::Blocked(_))),
        "{refusal:?}"
    );
    // The review goes on once the package names the recorded address again.
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await
    .expect("the address the initiator was recorded with");
}

/// The stored form of v0.62.0 names the address, so a review that is open
/// during an upgrade is found too.
#[tokio::test]
async fn a_review_that_a_release_stored_waits_for_its_initiator_issuer() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "stored-by-v0.62.0").await;
    store_policy(&fixture, request_id, RELEASED_CLOSURE_V062).await;
    let mut changed = project("2");
    changed.trusted_producers[0].trusted_initiator_issuer = Some("https://staff.test".into());
    let destinations = [DESTINATION.to_owned()];

    let planned = plan(&fixture, &changed, &destinations).await;
    let [group] = open_work(&planned).reviews.blocked_by.as_slice() else {
        panic!("one group: {planned:?}");
    };
    assert_eq!(group.request_ids, [request_id]);
    let [reason] = group.reasons.as_slice() else {
        panic!("one reason: {group:?}");
    };
    assert!(reason.contains("trustedInitiatorIssuer"), "{reason}");

    let planned = plan(&fixture, &project("1"), &destinations).await;
    assert_eq!(open_work(&planned).blocked(), 0, "{planned:?}");
    approve(
        &fixture,
        &fixture.service_v1,
        &fixture.reviewer_a,
        request_id,
        0,
    )
    .await
    .expect("the address the initiator was recorded with");
}

/// The address counts only while a remaining stage excludes the initiator.
#[tokio::test]
async fn another_initiator_issuer_leaves_a_review_that_excludes_nobody_any_more() {
    let fixture = fixture().await;
    let mut reviewed = project("1");
    reviewed.review_policies[0].stages[1].exclude_initiator = false;
    let accepted = service(&fixture, &reviewed);
    let request_id = open(&fixture, &accepted, "open-second-stage").await;
    let mut changed = reviewed.clone();
    changed.trusted_producers[0].trusted_initiator_issuer = Some("https://staff.test".into());
    let destinations = [DESTINATION.to_owned()];

    // Its first stage excludes the initiator.
    let planned = plan(&fixture, &changed, &destinations).await;
    assert_eq!(open_work(&planned).blocked(), 1, "{planned:?}");

    approve(&fixture, &accepted, &fixture.reviewer_a, request_id, 0)
        .await
        .expect("the first stage");
    let planned = plan(&fixture, &changed, &destinations).await;
    assert_eq!(open_work(&planned).blocked(), 0, "{planned:?}");
    approve(
        &fixture,
        &service(&fixture, &changed),
        &fixture.reviewer_b,
        request_id,
        1,
    )
    .await
    .expect("the second stage excludes nobody");
}

/// One person's value under the new claim may be another person's value under
/// the claim the initiator was recorded with, so nobody reads a review as its
/// initiator across the change.
#[tokio::test]
async fn nobody_reads_a_review_as_its_initiator_after_a_claim_change() {
    let fixture = fixture().await;
    let readable_by_initiator = |mut project: CaseworkProject, claim: &str| {
        let mut initiators = profile("initiator", CaseworkActsAs::Requester);
        initiators.principal_claim = claim.into();
        project.access_profiles.push(initiators);
        project.trusted_producers[0].initiator_profile = Some("initiator".into());
        project.trusted_producers[0].completion = None;
        project.check().expect("initiator project");
        project
    };
    let before = service(&fixture, &readable_by_initiator(project("1"), "sub"));
    // This person's `registry_principal` equals the initiator's `sub`.
    let caller = actor("initiator", CaseworkActsAs::Requester, "initiator");
    let open_review = open(&fixture, &before, "open-history").await;
    let settled = open(&fixture, &before, "settled-history").await;
    approve(&fixture, &before, &fixture.reviewer_a, settled, 0)
        .await
        .unwrap();
    approve(&fixture, &before, &fixture.reviewer_b, settled, 1)
        .await
        .unwrap();
    for request_id in [open_review, settled] {
        assert!(!before
            .review_history(&caller, request_id, None, "", None, 10)
            .await
            .expect("the initiator reads under the claim they were recorded with")
            .items
            .is_empty());
    }

    let after = service(
        &fixture,
        &readable_by_initiator(changed_claim(), "registry_principal"),
    );
    let concealed = |phase: &'static str| {
        let (after, caller) = (&after, &caller);
        async move {
            for request_id in [open_review, settled] {
                let read = after
                    .review_history(caller, request_id, None, "", None, 10)
                    .await;
                assert!(
                    matches!(read, Err(ReviewRuntimeError::NotFound)),
                    "{phase}: {read:?}"
                );
            }
        }
    };
    concealed("after the claim change").await;

    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
                SET terminal_at=now()-interval '2 days',
                    result_available_until=now()-interval '1 day'
              WHERE request_id=$1",
            &[&settled],
        )
        .await
        .unwrap();
    concealed("once the result expired").await;
    after.erase_expired_reviews().await.expect("erase");
    concealed("after erasure").await;
    assert!(matches!(
        before
            .review_history(&caller, settled, None, "", None, 10)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));

    // The claim is unknown when the stored policy cannot be read.
    store_unknown_member(&fixture, open_review).await;
    let unreadable = before
        .review_history(&caller, open_review, None, "", None, 10)
        .await;
    assert!(
        matches!(unreadable, Err(ReviewRuntimeError::NotFound)),
        "{unreadable:?}"
    );
}

/// A blocked review moves nowhere, but its holder can let it go and both
/// sides can still write on it.
#[tokio::test]
async fn a_blocked_review_can_be_released_and_noted() {
    let fixture = fixture().await;
    let service = &fixture.service_v1;
    let request_id = open(&fixture, service, "blocked-release").await;
    let task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim-before")
        .await
        .expect("claim before the block");
    store_unknown_member(&fixture, request_id).await;

    for (author, audience, note) in [
        (
            &fixture.reviewer_a,
            ReviewHistoryAudience::Reviewers,
            "staff",
        ),
        (
            &fixture.producer,
            ReviewHistoryAudience::Requester,
            "producer",
        ),
    ] {
        service
            .add_review_note(
                author,
                request_id,
                None,
                "",
                ReviewNoteRequest {
                    audience,
                    note: format!("note from {note}"),
                },
                &format!("note-{note}"),
            )
            .await
            .unwrap_or_else(|error| panic!("{note}: {error}"));
    }
    assert_eq!(
        service
            .review_history(&fixture.reviewer_a, request_id, None, "", None, 50)
            .await
            .expect("staff read the history of a blocked review")
            .items
            .iter()
            .filter(|entry| entry.kind == "note")
            .count(),
        2
    );

    let released = service
        .release_review_task(&fixture.reviewer_a, task, 2, "release-blocked")
        .await
        .expect("the holder lets a blocked review go");
    assert!(matches!(released.state, ReviewTaskState::Open));
    let claimed = service
        .claim_review_task(&fixture.reviewer_b, task, None, "", 3, "claim-after")
        .await;
    assert!(
        matches!(claimed, Err(ReviewRuntimeError::Blocked(_))),
        "{claimed:?}"
    );
    assert_eq!(lifecycle(&fixture, request_id).await, "reviewing");
}

/// The source of such a review is not the one it was accepted with, so no
/// list shows it and nothing is read or drafted from it. The operator's
/// report still names it.
#[tokio::test]
async fn a_review_whose_provider_changed_is_named_to_the_operator_only() {
    let fixture = fixture().await;
    let mut before = project("1");
    current_source(&mut before);
    let request_id = open_from_registry(&fixture, &before, "provider-changed").await;
    let task = task_id(&fixture, request_id, 0).await;
    let mut after = before.clone();
    after.context_providers[0].deployment_ref = "another-registry".into();
    let service = CaseworkService::new(
        fixture.store.clone(),
        after.clone(),
        [registry(&fixture) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();

    let started = report_open_work(
        &fixture.store,
        &after,
        &[registry(&fixture).as_ref()],
        &[DESTINATION.into()],
    )
    .await
    .unwrap();
    let [group] = started.reviews.blocked_by.as_slice() else {
        panic!("one group: {started:?}");
    };
    assert_eq!(group.request_ids, [request_id]);
    assert!(!started.blocked_groups()[0].missing_binding);

    let listed = service
        .review_tasks(&fixture.reviewer_a, Some("staff"), "token", None, None, 50)
        .await
        .expect("the list is served");
    assert!(listed.items.is_empty(), "{listed:?}");
    let draft = service
        .save_review_task_draft(
            &fixture.reviewer_a,
            task,
            Some("staff"),
            "token",
            1,
            ReviewTaskDraftInput {
                body: json!({"private": "draft"}),
            },
            "draft-blocked",
        )
        .await;
    assert!(
        matches!(draft, Err(ReviewRuntimeError::Blocked(_))),
        "{draft:?}"
    );
}

/// No list can show such a review, so it must not use up what one request may
/// examine either: the work behind it stays within reach.
#[tokio::test]
async fn reviews_no_list_can_show_leave_the_work_behind_them_in_reach() {
    let fixture = fixture().await;
    let mut before = project("1");
    current_source(&mut before);
    for subject in ["hidden-1", "hidden-2", "hidden-3"] {
        open_from_registry(&fixture, &before, subject).await;
    }
    let mut after = before.clone();
    after.context_providers[0].deployment_ref = "another-registry".into();
    after.inbox.default_page_size = 2;
    after.inbox.maximum_candidate_scan = 2;
    after.inbox.maximum_source_reads = 2;
    let mut healthy = Vec::new();
    for subject in ["healthy-1", "healthy-2"] {
        let request_id = open_from_registry(&fixture, &after, subject).await;
        healthy.push(task_id(&fixture, request_id, 0).await);
    }
    let service = CaseworkService::new(
        fixture.store.clone(),
        after,
        [registry(&fixture) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let ids = |page: &ReviewTaskPage| {
        page.items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>()
    };

    let next = service
        .next_review_task(
            &fixture.reviewer_a,
            Some("staff"),
            "token",
            ReviewStaffingQuery::default(),
        )
        .await
        .expect("the next task")
        .expect("a task is waiting");
    assert_eq!(next.task_id, healthy[0]);

    for sort in [ReviewTaskSort::Due, ReviewTaskSort::Reference] {
        let mut cursor = None;
        for (position, expected) in healthy.iter().enumerate() {
            let page = service
                .review_staffing_tasks(
                    &fixture.reviewer_a,
                    Some("staff"),
                    "token",
                    ReviewStaffingQuery {
                        sort,
                        limit: Some(1),
                        cursor,
                        ..Default::default()
                    },
                )
                .await
                .unwrap_or_else(|error| panic!("{sort:?} page {position}: {error}"));
            assert_eq!(ids(&page), [*expected], "{sort:?} page {position}");
            cursor = page.next_cursor;
            assert_eq!(cursor.is_some(), position == 0, "{sort:?} page {position}");
        }
    }

    let listed = service
        .review_tasks(&fixture.reviewer_a, Some("staff"), "token", None, None, 2)
        .await
        .expect("the reviewer page");
    assert_eq!(ids(&listed), healthy);
    let supervised = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "token",
            None,
            None,
            None,
            2,
        )
        .await
        .expect("the supervisory page");
    assert_eq!(
        supervised
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        healthy,
        "{supervised:?}"
    );
}

/// Read the staffing list of `project` while its tasks are locked until the
/// deadline of the page has passed.
async fn staffing_past_the_deadline(
    fixture: &mut Fixture,
    mut project: CaseworkProject,
    sort: ReviewTaskSort,
) -> Result<ReviewTaskPage, ReviewRuntimeError> {
    project.inbox.page_deadline_milliseconds = 100;
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        [registry(fixture) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let observer = connect_review_test_database(&review_test_database_url()).await;
    let transaction = fixture.database.transaction().await.unwrap();
    transaction
        .batch_execute("LOCK TABLE casework_review_tasks IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    let release = async {
        tokio::time::timeout(std::time::Duration::from_secs(20), async {
            loop {
                let waiting: i64 = observer
                    .query_one(
                        "SELECT count(*) FROM pg_stat_activity
                          WHERE application_name=$1 AND wait_event_type='Lock'
                            AND wait_event='relation'",
                        &[&fixture.application_name],
                    )
                    .await
                    .unwrap()
                    .get(0);
                if waiting >= 1 {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the read waits for the tasks");
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        transaction.commit().await.unwrap();
    };
    let (answer, ()) = tokio::join!(
        service.review_staffing_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "token",
            ReviewStaffingQuery {
                sort,
                ..Default::default()
            },
        ),
        release
    );
    answer
}

/// A page that spends its time on such reviews has read no source, so it asks
/// for a narrower query and blames no source.
#[tokio::test]
async fn time_spent_on_reviews_no_list_can_show_asks_for_a_narrower_query() {
    let mut fixture = fixture().await;
    let mut project = project("1");
    current_source(&mut project);
    // More than the first round of a page of one looks at.
    for subject in ["hidden-1", "hidden-2", "hidden-3"] {
        open_from_registry(&fixture, &project, subject).await;
    }
    project.context_providers[0].deployment_ref = "another-registry".into();
    project.inbox.default_page_size = 1;
    for sort in [ReviewTaskSort::Due, ReviewTaskSort::Reference] {
        let answer = staffing_past_the_deadline(&mut fixture, project.clone(), sort).await;
        assert!(
            matches!(answer, Err(ReviewRuntimeError::QueryTooBroad)),
            "{sort:?}: {answer:?}"
        );
    }
}

/// No narrower query helps where no review was passed over: the service itself
/// is slow. The work list still shows the reviews it found. A sort by reference
/// shows all or nothing.
#[tokio::test]
async fn a_slow_database_is_not_a_query_too_broad() {
    let mut fixture = fixture().await;
    let project = project("1");
    open(&fixture, &service(&fixture, &project), "submitted").await;
    let listed = staffing_past_the_deadline(&mut fixture, project.clone(), ReviewTaskSort::Due)
        .await
        .expect("the list shows what it found");
    assert_eq!(listed.items.len(), 1);
    assert_eq!(listed.status, PageStatus::Complete);
    let answer = staffing_past_the_deadline(&mut fixture, project, ReviewTaskSort::Reference).await;
    assert!(
        matches!(answer, Err(ReviewRuntimeError::SourceUnavailable)),
        "{answer:?}"
    );
}

#[tokio::test]
async fn an_unrelated_producers_profile_is_no_human_claim() {
    let fixture = fixture().await;
    open(
        &fixture,
        &service(&fixture, &multi_producer_project("1")),
        "multi-producer",
    )
    .await;
    let plan = plan(&fixture, &multi_producer_project("2"), &[]).await;
    assert_eq!(open_work(&plan).blocked(), 0, "{plan:?}");
}

/// The frozen policy says which profiles may decide. What a profile demands
/// of a person is read from the configuration that runs now.
#[tokio::test]
async fn a_deciding_profile_that_asks_for_more_stalls_its_people_only() {
    let fixture = fixture().await;
    let mut before = project("1");
    for stage in &mut before.review_policies[0].stages {
        stage.deciding_profiles.push("supervisor".into());
    }
    let request_id = open(&fixture, &service(&fixture, &before), "stalled").await;
    let mut after = before.clone();
    after.access_profiles[0]
        .required_scopes
        .push("casework:extra".into());
    let planned = plan(&fixture, &after, &[]).await;
    let work = open_work(&planned);
    assert!(planned.refusals.is_empty());
    assert_eq!((work.reviews.continues, work.blocked()), (1, 0));
    let [stalled] = work.reviews.stalled_by.as_slice() else {
        panic!("one stalled profile: {work:?}");
    };
    assert_eq!(
        (stalled.access_profile.as_str(), stalled.reviews),
        ("staff", 1)
    );
    approve(
        &fixture,
        &service(&fixture, &after),
        &fixture.supervisor,
        request_id,
        0,
    )
    .await
    .expect("another deciding profile still decides");
}

#[tokio::test]
async fn deliveries_to_an_unconfigured_destination_wait_for_it() {
    let fixture = fixture().await;
    let pending = settle_review_for_completion(&fixture, "blocked-delivery").await;
    let leased = settle_review_for_completion(&fixture, "blocked-lease").await;
    let configured = [DESTINATION.to_owned()];

    // The lease of an attempt that was interrupted before the change.
    let lease = claim_review_completion_for_test(fixture.store.clone(), DESTINATION, 3)
        .await
        .unwrap()
        .expect("a due delivery");
    let (interrupted, waiting) = if lease.event().request_id == leased {
        (leased, pending)
    } else {
        (pending, leased)
    };
    lapse_completion_lease(&fixture, interrupted).await;

    let started = report_open_work(&fixture.store, &project("1"), &[], &[])
        .await
        .expect("a removed destination never refuses a start");
    let work = &started.completion_deliveries;
    assert_eq!((work.continues, work.blocked), (0, 2));
    assert_eq!(work.blocked_by[0].destination, DESTINATION);
    assert!(work.blocked_by[0].exit.contains(DESTINATION), "{work:?}");

    for _ in 0..2 {
        assert!(
            claim_review_completion_for_test(fixture.store.clone(), "another-destination", 3)
                .await
                .expect("a blocked delivery stalls no pass")
                .is_none()
        );
    }
    let before = completion_outbox_row(&fixture, waiting).await;
    assert_eq!((before.0.as_str(), before.1), ("pending", 0));
    assert_eq!(
        completion_outbox_row(&fixture, interrupted).await.0,
        "leased"
    );

    // Configured again, both are delivered from where they stood.
    let resumed = report_open_work(&fixture.store, &project("1"), &[], &configured)
        .await
        .unwrap();
    assert_eq!(resumed.completion_deliveries.continues, 2);
    let lease = claim_review_completion_for_test(fixture.store.clone(), DESTINATION, 3)
        .await
        .unwrap()
        .expect("the waiting delivery");
    assert_eq!(lease.event().request_id, waiting);
    assert_eq!(
        completion_outbox_row(&fixture, interrupted).await.0,
        "pending",
        "the interrupted attempt is scheduled again"
    );
}

/// `--accept-blocked` counts reviews and deliveries together.
#[tokio::test]
async fn a_blocked_delivery_counts_toward_what_apply_must_accept() {
    let fixture = fixture().await;
    settle_review_for_completion(&fixture, "counted-delivery").await;
    let project = project("1");
    let digest = digest('a');
    let package = candidate(&project, &digest);
    assert!(matches!(
        apply(&fixture, &package, 0).await,
        Err(ActivationError::OpenWorkBlocked { .. })
    ));
    assert_eq!(apply(&fixture, &package, 1).await.unwrap().blocked(), 1);
}

/// The due clocks of a blocked review wait. They neither fail the pass for
/// the reviews behind them nor act for a review nobody can decide.
#[tokio::test]
async fn background_work_passes_over_a_blocked_review() {
    let fixture = fixture().await;
    let mut before = activity_clock_project();
    before.queues.push(QueuePolicy {
        id: "intake".into(),
        label: "Intake".into(),
    });
    before.teams[0].serves = vec!["review".into(), "overdue-review".into(), "intake".into()];
    fixture
        .database
        .batch_execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
        )
        .await
        .unwrap();
    let service = service(&fixture, &before);
    let blocked = open(&fixture, &service, "blocked-clock").await;
    let other = open(&fixture, &service, "other-clock").await;
    for request_id in [blocked, other] {
        let task = task_id(&fixture, request_id, 0).await;
        service
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                1,
                &format!("claim-{task}"),
            )
            .await
            .expect("start the activity clock");
    }
    store_unknown_member(&fixture, blocked).await;
    // Both clocks are long overdue once the holidays are known.
    service
        .create_holiday_revision(
            &actor("admin", CaseworkActsAs::Administrator, "administrator"),
            &HolidaySetDocument {
                holiday_set: "office-holidays".to_owned(),
                revision: 1,
                dates: Vec::new(),
            },
            "publish-office-holidays",
        )
        .await
        .expect("publish holiday revision");
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
                SET anchor_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z',
                    next_action_at='2020-01-06T09:00:00Z'
              WHERE task_id IS NOT NULL",
            &[],
        )
        .await
        .unwrap();
    service
        .process_due_review_clocks(10)
        .await
        .expect("the pass goes on");
    let queue = |request_id: Uuid| {
        let database = &fixture.database;
        async move {
            database
                .query_one(
                    "SELECT queue_id FROM casework_review_tasks WHERE request_id=$1",
                    &[&request_id],
                )
                .await
                .unwrap()
                .get::<_, String>(0)
        }
    };
    assert_eq!(queue(blocked).await, "review");
    assert_eq!(queue(other).await, "overdue-review");
    service
        .reconcile_review_absences(10)
        .await
        .expect("absence reconciliation goes on");
}

/// v0.60.0 kept the task it answered with, and that task had no `receivedAt`.
/// A retry of the same command after the upgrade gets the same answer.
#[tokio::test]
async fn a_retry_across_the_upgrade_gets_the_answer_the_previous_release_stored() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let held = task_id(&fixture, open(&fixture, &service, "retry-held").await, 0).await;
    let other = task_id(&fixture, open(&fixture, &service, "retry-other").await, 0).await;
    let third = task_id(&fixture, open(&fixture, &service, "retry-third").await, 0).await;
    service
        .claim_review_task(&fixture.reviewer_a, third, None, "", 1, "retry-third")
        .await
        .expect("hold the task to delegate");
    let commands = || async {
        let assignment = AssignmentRequest {
            assignee: fixture.reviewer_b.principal.clone(),
            reason: None,
        };
        let answer = |command: &str, task: Result<serde_json::Value, ReviewRuntimeError>| {
            task.unwrap_or_else(|error| panic!("{command}: {error}"))
        };
        let value = |task: ReviewTask| json!(task);
        [
            answer(
                "claim",
                service
                    .claim_review_task(&fixture.reviewer_a, held, None, "", 1, "retry-claim")
                    .await
                    .map(value),
            ),
            answer(
                "ask",
                service
                    .ask_applicant(
                        &fixture.reviewer_a,
                        held,
                        ask_request("Which year?"),
                        None,
                        "",
                        2,
                        "retry-ask",
                    )
                    .await
                    .map(|asked| json!(asked)),
            ),
            answer(
                "release",
                service
                    .release_review_task(&fixture.reviewer_a, held, 3, "retry-release")
                    .await
                    .map(value),
            ),
            answer(
                "assign",
                service
                    .assign_review_task(
                        &fixture.supervisor,
                        other,
                        None,
                        "",
                        1,
                        assignment.clone(),
                        "retry-assign",
                    )
                    .await
                    .map(value),
            ),
            answer(
                "delegate",
                service
                    .delegate_review_task(
                        &fixture.reviewer_a,
                        third,
                        None,
                        "",
                        2,
                        DelegateRequest {
                            delegate: fixture.reviewer_b.principal.clone(),
                            reason: None,
                        },
                        "retry-delegate",
                    )
                    .await
                    .map(value),
            ),
        ]
    };
    let answered = commands().await;
    let rewritten = fixture
        .database
        .execute(
            "UPDATE casework_idempotency
                SET response=response #- '{receivedAt}' #- '{task,receivedAt}'
              WHERE operation LIKE 'review.task.%'
                AND (response ? 'receivedAt' OR response->'task' ? 'receivedAt')",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rewritten, 6);
    assert_eq!(commands().await, answered);
}

/// A revised application keeps its place in the queue.
#[tokio::test]
async fn a_queue_is_read_by_first_submission_and_shows_both_times() {
    let fixture = fixture().await;
    let service = &fixture.service_v1;
    let first = open(&fixture, service, "received-first").await;
    let second = open(&fixture, service, "received-second").await;
    let revised = open(&fixture, service, "submitted-long-ago").await;
    fixture
        .database
        .batch_execute(&format!(
            "UPDATE casework_review_requests SET first_submitted_at='2026-01-05T08:00:00Z'
              WHERE request_id='{revised}';
             UPDATE casework_review_tasks SET waiting_since='2026-01-05T08:00:00Z'
              WHERE request_id='{revised}';"
        ))
        .await
        .unwrap();
    let mut seen = Vec::new();
    let mut cursor = None;
    loop {
        let page = service
            .review_tasks(&fixture.reviewer_a, None, "", None, cursor, 1)
            .await
            .expect("read the queue");
        seen.extend(page.items);
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(
        seen.iter().map(|task| task.request_id).collect::<Vec<_>>(),
        [revised, first, second]
    );
    assert_eq!(
        seen[0].first_submitted_at,
        Some("2026-01-05T08:00:00Z".parse().unwrap())
    );
    assert!(seen[0].received_at > seen[2].received_at);
    assert_eq!(seen[1].first_submitted_at, None);
    // The deadline still runs from the receipt.
    assert_eq!(
        seen[0].deadline_at,
        Some(seen[0].received_at + chrono::TimeDelta::hours(1))
    );

    // A later stage keeps the place too.
    approve(&fixture, service, &fixture.reviewer_a, revised, 0)
        .await
        .unwrap();
    let next = service
        .review_tasks(&fixture.reviewer_b, None, "", None, None, 1)
        .await
        .unwrap();
    assert_eq!(next.items[0].request_id, revised);
    assert_eq!(next.items[0].stage_index, 1);
}

/// The time a producer gives reaches the queue through its own request.
#[tokio::test]
async fn a_producers_first_submission_time_orders_the_queue() {
    let fixture = fixture().await;
    let service = &fixture.service_v1;
    let submit = |subject: &'static str, first_submitted_at: String| {
        let bound = bind_request(service, request(subject, subject));
        let mut body = serde_json::to_value(bound).unwrap();
        body["firstSubmittedAt"] = json!(first_submitted_at);
        let timed: ReviewCreateRequest =
            serde_json::from_value(body).expect("the protocol carries the time");
        service.create_review_request(&fixture.producer, timed, subject)
    };
    let first = open(&fixture, service, "received-first").await;
    let revised = submit("submitted-long-ago", "2026-01-05T08:00:00Z".to_owned())
        .await
        .expect("create review")
        .accepted
        .request_id;
    let page = service
        .review_tasks(&fixture.reviewer_a, None, "", None, None, 10)
        .await
        .expect("read the queue");
    assert_eq!(
        page.items
            .iter()
            .map(|task| task.request_id)
            .collect::<Vec<_>>(),
        [revised, first]
    );
    assert_eq!(
        page.items[0].first_submitted_at,
        Some("2026-01-05T08:00:00Z".parse().unwrap())
    );
    let ahead = (chrono::Utc::now() + chrono::TimeDelta::hours(1)).to_rfc3339();
    let ahead = submit("submitted-ahead", ahead)
        .await
        .expect("a wrong producer clock never refuses a review")
        .accepted
        .request_id;
    let page = service
        .review_tasks(&fixture.reviewer_a, None, "", None, None, 10)
        .await
        .expect("read the queue");
    let last = page.items.last().expect("the queue holds the review");
    assert_eq!(last.request_id, ahead);
    assert_eq!(last.first_submitted_at, Some(last.received_at));
}

/// A producer that names a policy with its digest is refused when the digest
/// moves. Only what the policy uses may move it.
#[tokio::test]
async fn a_producer_keeps_its_policy_digest_until_the_policy_changes() {
    type Change = (&'static str, fn(&mut CaseworkProject));
    let fixture = fixture().await;
    let submit = |project: CaseworkProject, change: &'static str| {
        let service = service(&fixture, &project);
        let pinned = bind_request(&fixture.service_v1, request(change, change));
        let producer = &fixture.producer;
        async move {
            service
                .create_review_request(producer, pinned, change)
                .await
                .map(|_| ())
        }
    };

    // Each addition stays in place for the next, as an office is added.
    let mut project = project("1");
    let unrelated: [Change; 4] = [
        ("queue", |project| {
            project.queues.push(QueuePolicy {
                id: "another-office".into(),
                label: "Another office".into(),
            });
        }),
        ("access profile", |project| {
            project
                .access_profiles
                .push(profile("another-staff", CaseworkActsAs::Staff));
        }),
        ("team", |project| {
            let mut team = project.teams[0].clone();
            team.id = "another-team".into();
            team.serves = vec!["another-office".into()];
            team.member_profiles = vec!["another-staff".into()];
            project.teams.push(team);
        }),
        ("inbox", |project| {
            project.inbox.page_deadline_milliseconds += 1;
        }),
    ];
    for (change, edit) in unrelated {
        edit(&mut project);
        submit(project.clone(), change)
            .await
            .unwrap_or_else(|error| panic!("an unrelated {change} refused a producer: {error}"));
    }

    let used: [Change; 7] = [
        ("used queue", |project| {
            project.review_policies[0].stages[0].queue = "another-office".into();
        }),
        ("used team", |project| {
            project.teams[0]
                .member_profiles
                .push("another-staff".into());
        }),
        ("used access profile", |project| {
            project.access_profiles[0]
                .required_scopes
                .push("casework:extra".into());
        }),
        ("who may approve", |project| {
            project.review_policies[0].stages[0]
                .deciding_profiles
                .push("another-staff".into());
        }),
        ("how many approvals", |project| {
            project.review_policies[0].stages[0].required_approvals += 1;
        }),
        ("the initiator rule", |project| {
            project.review_policies[0].stages[0].exclude_initiator = false;
        }),
        ("the previous stage rule", |project| {
            project.review_policies[0].stages[1].exclude_previous_stage_reviewers = false;
        }),
    ];
    for (change, edit) in used {
        let mut project = project.clone();
        edit(&mut project);
        let refusal = submit(project, change).await;
        assert!(
            matches!(refusal, Err(ReviewRuntimeError::PolicyMismatch)),
            "a change to {change} must move the digest: {refusal:?}"
        );
    }
}

/// A returned review resumes under its own policy digest only, and v0.60.0
/// computed that digest over another document. The correction names the
/// submission it was compared with, and still starts at the first stage.
#[tokio::test]
async fn a_review_returned_under_the_previous_release_restarts_after_the_upgrade() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let returned = c2_returning_stage_round(&fixture, &service, "returned-by-v0.60.0").await;
    store_released_policy(&fixture, returned).await;

    let corrected = c2_sod2_round(&fixture, &service, "returned-by-v0.60.0", 2).await;
    c2_assert_restarted(&fixture, corrected, "a round v0.60.0 returned").await;
}

/// Configuration the policy does not use leaves its digest alone, so a
/// correction keeps the stage and the approvals its review had reached.
#[tokio::test]
async fn an_unrelated_queue_does_not_stop_a_returned_review_resuming() {
    let fixture = fixture().await;
    let mut project = c2_resumption_project();
    c2_returning_stage_round(&fixture, &service(&fixture, &project), "corrected").await;

    project.queues.push(QueuePolicy {
        id: "another-office".into(),
        label: "Another office".into(),
    });
    let corrected = c2_sod2_round(&fixture, &service(&fixture, &project), "corrected", 2).await;
    assert_eq!(c2_sod2_active_stage(&fixture, corrected).await, 1);
    assert_eq!(c2_carried_approvals(&fixture, corrected).await.len(), 1);
}

/// Open work an earlier schema holds waits since Casework received it.
#[tokio::test]
async fn the_upgrade_orders_open_work_by_its_receipt() {
    let fixture = fixture().await;
    let request_id = open(&fixture, &fixture.service_v1, "opened-before").await;
    fixture
        .database
        .batch_execute(&format!(
            "UPDATE casework_review_tasks SET created_at=created_at + interval '1 hour';
             ALTER TABLE casework_review_tasks DROP COLUMN waiting_since;
             ALTER TABLE casework_review_requests DROP COLUMN first_submitted_at;
             CREATE INDEX casework_review_task_queue_position_idx
                 ON casework_review_tasks(queue_id,created_at,task_id);
             CREATE INDEX casework_review_task_assigned_position_idx
                 ON casework_review_tasks(holder_issuer,holder_subject,created_at,task_id);
             BEGIN; {} COMMIT;",
            include_str!("../../migrations/0206_review_waiting_since.sql")
        ))
        .await
        .expect("apply 0206 over open work");
    let row = fixture
        .database
        .query_one(
            "SELECT t.waiting_since=r.created_at,r.first_submitted_at IS NULL
               FROM casework_review_tasks t JOIN casework_review_requests r USING (request_id)
              WHERE r.request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap();
    assert!(row.get::<_, bool>(0) && row.get::<_, bool>(1));
}
