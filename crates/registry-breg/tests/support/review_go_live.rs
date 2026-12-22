// SPDX-License-Identifier: Apache-2.0
//! Real package activation closes superseded review and application work.
use super::*;
use registry_breg::{
    postgres::{
        ExpectedManagedCatalog, ExpectedRegistryIdentity, PostgresRecordMutationService,
        RegistryLockKey,
    },
    proposal_retention::ProposalRetentionOperatorService,
    review_recovery::{
        ProposalCancellationScope, ReviewRecoveryError, ReviewRecoveryOperatorService,
        ReviewRecoveryRefusal, ReviewRecoveryScope,
    },
};

async fn automatic_fixture(authority: &Authority) -> (client_http::ClientFixture, Value) {
    reviewed_fixture(authority, true).await
}

async fn reviewed_fixture(
    authority: &Authority,
    automatic: bool,
) -> (client_http::ClientFixture, Value) {
    reviewed_fixture_with_recovery(authority, automatic, false).await
}

async fn reviewed_fixture_with_recovery(
    authority: &Authority,
    automatic: bool,
    recovery_contract: bool,
) -> (client_http::ClientFixture, Value) {
    reviewed_fixture_options(authority, automatic, recovery_contract, false).await
}

async fn reviewed_fixture_options(
    authority: &Authority,
    automatic: bool,
    recovery_contract: bool,
    competing_action: bool,
) -> (client_http::ClientFixture, Value) {
    let source = reviewed_source(automatic, recovery_contract, competing_action);
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let bindings = authority.registry.clone();
    let fixture =
        client_http::ClientFixture::start_with_mutations(registry, claims(), move |service| {
            service.with_review_result_source(bindings)
        })
        .await;
    (fixture, source)
}

fn reviewed_source(automatic: bool, recovery_contract: bool, competing_action: bool) -> Value {
    let mut source = registry_source(json!(policy()));
    source["actions"]["correct-name"]["execution"]["proposal"]["application"] =
        json!({"mode":if automatic { "automatic" } else { "manual" }});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] =
        json!(["get", "list", "submit", "cancel", "rebase"]);
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"] =
        json!(["target", "value"]);
    if recovery_contract {
        source["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"] = json!({
            "id":"review-name",
            "fields":{"proposedName":{"type":"input","input":"value"}}
        });
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"] = json!([
            "get",
            "list",
            "edit",
            "submit",
            "revise",
            "cancel",
            "rebase",
            "retry",
            "get-review-status",
            "get-review-context"
        ]);
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableContextFields"] =
            json!(["proposedName"]);
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]
            ["readableReviewProgress"] = json!(true);
    }
    if !automatic {
        source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("apply"));
    }
    if competing_action {
        let mut competing = source["actions"]["correct-name"].clone();
        competing["execution"]["proposal"]["review"] = json!({"type":"none"});
        competing["execution"]["proposal"]["application"] = json!({"mode":"manual"});
        source["actions"]["competing-name"] = competing;
        let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
        for member in ["actions", "proposals"] {
            let mut grant = permissions[member][0].clone();
            grant["action"] = json!("competing-name");
            if member == "proposals" {
                grant["operations"] = json!(["get", "submit", "apply"]);
            }
            permissions[member].as_array_mut().unwrap().push(grant);
        }
    }
    source
}

async fn activate(
    fixture: &client_http::ClientFixture,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    let mut successor = source.clone();
    successor["recordTypes"]["target"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"extra","type":"boolean","required":false,"classification":"internal"}));
    proposal_activation::activate_unverified(
        fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await
}

fn recovery(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
) -> ReviewRecoveryOperatorService {
    ReviewRecoveryOperatorService::over_retention_service_for_test(retention(
        fixture, registry, identity,
    ))
}

fn retention(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
) -> ProposalRetentionOperatorService {
    ProposalRetentionOperatorService::new_for_test(
        registry.clone(),
        identity.clone(),
        ExpectedManagedCatalog::compiled(registry),
        RegistryLockKey::derive(registry.registry_id()).unwrap(),
        fixture.database.migration_config.clone(),
        fixture.database.migration_role.clone(),
        fixture.database.runtime_role.clone(),
        fixture.database.activation_audit(),
    )
}

fn scope(id: Uuid) -> ReviewRecoveryScope<'static> {
    ReviewRecoveryScope {
        action_id: "correct-name",
        proposal_id: id,
        submission_version: 1,
    }
}

fn blocked_refusal(
    result: Result<registry_breg::review_recovery::ReviewRecovery, ReviewRecoveryError>,
) {
    let ReviewRecoveryError::Ineligible { reason, .. } =
        result.expect_err("blocked work cannot be retried")
    else {
        panic!("the package-change block must be named");
    };
    assert_eq!(reason.as_str(), "package-changed");
}

async fn send(fixture: &client_http::ClientFixture, authority: &Authority) {
    assert!(run_one_submission(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &fixture.mutations,
    )
    .await
    .unwrap());
}

async fn approve(
    fixture: &client_http::ClientFixture,
    authority: &Authority,
) -> ReviewRequestAccepted {
    send(fixture, authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    reconcile(fixture, &accepted).await;
    accepted
}

async fn reconcile(fixture: &client_http::ClientFixture, accepted: &ReviewRequestAccepted) {
    reconcile_with_result_id(fixture, accepted, Uuid::new_v4()).await;
}

async fn reconcile_with_result_id(
    fixture: &client_http::ClientFixture,
    accepted: &ReviewRequestAccepted,
    result_id: Uuid,
) {
    reconcile_as(fixture, accepted, result_id, ReviewResultStatus::Approved).await;
}

async fn reconcile_as(
    fixture: &client_http::ClientFixture,
    accepted: &ReviewRequestAccepted,
    result_id: Uuid,
    status: ReviewResultStatus,
) {
    reconcile_exact(fixture, accepted, &result(accepted, result_id, status)).await;
}

async fn reconcile_exact(
    fixture: &client_http::ClientFixture,
    accepted: &ReviewRequestAccepted,
    result: &ReviewResult,
) {
    let mut client = fixture.pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    reconcile_result(&tx, AUTHORITY, accepted, result, &fixture.mutations)
        .await
        .unwrap();
    tx.commit().await.unwrap();
}

async fn application_jobs(fixture: &client_http::ClientFixture, id: Uuid) -> Vec<String> {
    fixture.database.admin.query(
        "SELECT state FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=$1 ORDER BY submission_version",
        &[&id],
    ).await.unwrap().into_iter().map(|row| row.get(0)).collect()
}

async fn draft(fixture: &client_http::ClientFixture, key_name: &str) -> Uuid {
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let BRegDirectWrite::Create(create) = metadata
        .value
        .select_direct_write("records.target.create", "clerk")
        .unwrap()
    else {
        panic!("create")
    };
    let record = client
        .create_record(
            &create,
            &BRegCreateRequest::new(
                json!({"name":"Before","jurisdiction":"zone-a"})
                    .as_object()
                    .unwrap()
                    .clone(),
            )
            .unwrap(),
            &BRegIdempotencyKey::parse(format!("{key_name}-record")).unwrap(),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap();
    let action = metadata
        .value
        .select_action("correct-name", "clerk")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        json!({"target":record.value.data.record_id,"value":"After"})
            .as_object()
            .unwrap()
            .clone(),
        None,
    )
    .unwrap();
    let proposal = client
        .start_proposal(
            &action,
            &input,
            &BRegIdempotencyKey::parse(format!("{key_name}-start")).unwrap(),
        )
        .await
        .unwrap()
        .value;
    Uuid::parse_str(proposal.id()).unwrap()
}

#[tokio::test]
async fn go_live_blocked_proposals_name_rebase_and_hide_stale_review_context() {
    for automatic in [false, true] {
        assert_go_live_blocked_proposals(automatic).await;
    }
}

async fn assert_go_live_blocked_proposals(automatic: bool) {
    use registry_breg_client::BRegProposalState;

    let mode = if automatic { "automatic" } else { "manual" };
    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture_with_recovery(&authority, automatic, true).await;
    let approved = submitted(&fixture, &format!("{mode}-approved")).await;
    approve(&fixture, &authority).await;
    let awaiting_review = submitted(&fixture, &format!("{mode}-awaiting-review")).await;
    let draft = draft(&fixture, &format!("{mode}-draft")).await;

    let (package, active) = activate(&fixture, &source).await;
    let (http, mutations) =
        active_package_client(&fixture, package.registry(), &active, &authority, claims()).await;
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let mut fresh_application = None;

    // A draft is saved input: activation never blocks it.
    let unblocked = http
        .client
        .get_proposal(&get, &draft.to_string())
        .await
        .unwrap()
        .value;
    assert_eq!(unblocked.state(), BRegProposalState::Draft, "{mode}/draft");
    assert_eq!(unblocked.blocked_reason(), None, "{mode}/draft");

    for (label, id, state, blocked_operations) in [
        (
            "awaiting-review",
            awaiting_review,
            BRegProposalState::Submitted,
            if automatic {
                &["revise"][..]
            } else {
                &["revise", "retry", "apply"][..]
            },
        ),
        (
            "approved",
            approved,
            BRegProposalState::Submitted,
            if automatic {
                &["revise"][..]
            } else {
                &["revise", "retry", "apply"][..]
            },
        ),
    ] {
        let proposal = http
            .client
            .get_proposal(&get, &id.to_string())
            .await
            .unwrap()
            .value;
        assert_eq!(proposal.state(), state, "{mode}/{label}");
        assert_eq!(
            proposal.blocked_reason(),
            Some("package-changed"),
            "{mode}/{label}"
        );
        for operation in blocked_operations {
            let availability = serde_json::to_value(
                proposal
                    .link(operation)
                    .unwrap_or_else(|| panic!("{mode}/{label}/{operation}"))
                    .availability()
                    .unwrap(),
            )
            .unwrap();
            assert_eq!(
                availability["available"], false,
                "{mode}/{label}/{operation}"
            );
            assert_eq!(
                availability["reason"], "package-changed",
                "{mode}/{label}/{operation}"
            );
            assert_eq!(
                availability["recovery"], "rebase",
                "{mode}/{label}/{operation}"
            );
        }
        for operation in ["rebase", "cancel"] {
            assert!(
                proposal
                    .link(operation)
                    .unwrap_or_else(|| panic!("{mode}/{label}/{operation}"))
                    .availability()
                    .unwrap()
                    .available,
                "{mode}/{label}/{operation}"
            );
        }

        if state == BRegProposalState::Submitted {
            if automatic {
                assert!(proposal.link("retry").is_none(), "{mode}/{label}");
                assert!(proposal.link("apply").is_none(), "{mode}/{label}");
            }
            let status = serde_json::to_value(proposal.application_status().unwrap()).unwrap();
            assert_eq!(status["state"], "blocked", "{mode}/{label}");
            assert_eq!(status["reason"], "package-changed", "{mode}/{label}");
            assert_eq!(status["recovery"], "rebase", "{mode}/{label}");
            assert!(proposal.link("reviewContext").is_none(), "{mode}/{label}");
            assert!(
                proposal
                    .link("reviewStatus")
                    .unwrap()
                    .availability()
                    .unwrap()
                    .available,
                "{mode}/{label}"
            );
            let review = http
                .client
                .read_proposal_review_status(&proposal)
                .await
                .unwrap()
                .value;
            assert!(!review.reviewable, "{mode}/{label}");
        } else {
            assert!(proposal.application_status().is_none(), "{mode}/{label}");
        }

        let rebase = http
            .client
            .prepare_proposal(
                &proposal,
                "rebase",
                json!({"input":proposal.input().unwrap()}),
                &BRegIdempotencyKey::parse(format!("{mode}-{label}-rebase")).unwrap(),
            )
            .unwrap();
        let rebased = http.client.execute_proposal(&rebase).await.unwrap().value;
        assert_eq!(rebased.state(), BRegProposalState::Draft, "{mode}/{label}");
        assert_eq!(rebased.blocked_reason(), None, "{mode}/{label}");
        assert!(
            rebased
                .link("submit")
                .unwrap()
                .availability()
                .unwrap()
                .available,
            "{mode}/{label}"
        );
        if id == approved {
            fresh_application = Some(rebased);
        }
    }

    let fresh_application = fresh_application.unwrap();
    let submit = http
        .client
        .prepare_proposal(
            &fresh_application,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse(format!("{mode}-fresh-submit")).unwrap(),
        )
        .unwrap();
    let submitted = http.client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    assert_eq!(submitted.blocked_reason(), None);
    let review = http
        .client
        .read_proposal_review_status(&submitted)
        .await
        .unwrap()
        .value;
    assert_eq!(
        review.result.as_ref().map(|result| result.state.as_str()),
        Some("pending"),
        "{mode}: verified compatibility permits a fresh review submission"
    );
    if automatic {
        assert!(submitted.link("apply").is_none(), "{mode}");
        assert_eq!(
            serde_json::to_value(submitted.application_status().unwrap()).unwrap()["state"],
            "awaiting-review",
            "{mode}: automatic application waits for fresh review"
        );
    } else {
        let apply = submitted.link("apply").unwrap().availability().unwrap();
        assert!(!apply.available, "{mode}");
        assert_eq!(
            serde_json::to_value(apply).unwrap(),
            json!({
                "available":false,
                "observedRevision":submitted.revision(),
                "reason":"pending-review",
                "recovery":"refresh"
            }),
            "{mode}: Apply waits for the fresh review"
        );
    }

    drop(mutations);
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn activation_cancels_unsent_review_before_worker_delivery() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-pending-canary").await;
    let _ = activate(&fixture, &source).await;
    let ran = run_one_submission(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &fixture.mutations,
    )
    .await
    .unwrap();
    assert!(!ran, "activation-blocked work must never be submitted");
    assert!(authority.state.creates.lock().unwrap().is_empty());
    assert_eq!(job(&fixture, id).await["state"], "cancelled");
    assert!(application_jobs(&fixture, id).await.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn activation_closes_queued_application_jobs() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-queued-canary").await;
    approve(&fixture, &authority).await;
    assert_eq!(application_jobs(&fixture, id).await, ["queued"]);
    let _ = activate(&fixture, &source).await;
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    assert_eq!(job(&fixture, id).await["state"], "cancelling");
    fixture.finish().await;
}

#[tokio::test]
async fn activation_blocked_application_remains_counted_without_queue_age() {
    use tower::ServiceExt;
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-metrics-canary").await;
    approve(&fixture, &authority).await;
    let _ = activate(&fixture, &source).await;
    let response = registry_breg::metrics::metrics_app(
        Arc::new(registry_breg::metrics::Metrics::with_pool_for_test(
            fixture.pool.clone(),
        )),
        registry_platform_config::Posture::Production,
    )
    .oneshot(
        axum::http::Request::builder()
            .uri("/metrics")
            .body(axum::body::Body::empty())
            .unwrap(),
    )
    .await
    .unwrap();
    let body = axum::body::to_bytes(response.into_body(), 128 * 1024)
        .await
        .unwrap();
    let text = std::str::from_utf8(&body).unwrap();
    assert!(
        text.contains("breg_proposal_application_blocked_jobs 1\n"),
        "closed package-blocked jobs remain observable: {text}"
    );
    assert!(
        text.contains("breg_queue_oldest_pending_age_seconds{queue=\"review-application\"} 0\n")
    );
    assert!(!text.contains(&id.to_string()));
    fixture.finish().await;
}

#[tokio::test]
async fn activation_blocked_retry_names_package_change() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-recovery-canary").await;
    approve(&fixture, &authority).await;
    let (package, active) = activate(&fixture, &source).await;
    let operator = recovery(&fixture, package.registry(), &active);
    blocked_refusal(operator.retry_application(scope(id)).await);
    fixture.finish().await;
}

#[tokio::test]
async fn late_approval_after_activation_retains_evidence_without_application() {
    late_approval_after_activation(true, false).await;
}

#[tokio::test]
async fn manual_late_approval_after_activation_remains_readable_without_apply_authority() {
    late_approval_after_activation(false, false).await;
}

#[tokio::test]
async fn already_terminal_approval_after_activation_remains_readable_without_a_job() {
    late_approval_after_activation(true, true).await;
}

async fn late_approval_after_activation(automatic: bool, already_terminal: bool) {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture(&authority, automatic).await;
    let id = submitted(&fixture, "activation-late-result-canary").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    let (package, active) = activate(&fixture, &source).await;
    if already_terminal {
        authority
            .state
            .cancel_already_terminal
            .store(true, Ordering::SeqCst);
        assert!(run_one_cancellation(
            &fixture.pool,
            AUTHORITY,
            &authority.client,
            "producer",
            &BearerToken::new(OUTGOING_TOKEN).unwrap(),
            30,
            &fixture.mutations,
        )
        .await
        .unwrap());
    } else {
        reconcile(&fixture, &accepted).await;
    }
    assert!(
        application_jobs(&fixture, id).await.is_empty(),
        "late approval cannot enqueue a blocked submission"
    );
    assert_eq!(
        result_count(&fixture).await,
        1,
        "historical review evidence is retained"
    );
    assert_eq!(
        job(&fixture, id).await["state"],
        if already_terminal {
            "cancelled"
        } else {
            "cancelling"
        }
    );
    assert_withdrawn_proposal_readable(
        &fixture,
        package.registry(),
        &active,
        &authority,
        id,
        automatic,
        true,
    )
    .await;
    fixture.finish().await;
}

#[tokio::test]
async fn rollback_does_not_revive_cancelled_review_or_application() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-rollback-canary").await;
    approve(&fixture, &authority).await;
    // An Action-only change makes returning to the exact frozen revision a
    // metadata migration, without destructive database-shape rollback.
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}),
    );
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    let (package, active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await;
    let (rollback, rolled_back) =
        proposal_activation::activate_unverified(&fixture, package.registry(), &active, &source)
            .await;
    assert_eq!(
        rollback.registry().actions().actions[0].definition_revision,
        fixture.registry.actions().actions[0].definition_revision
    );
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    assert!(matches!(
        job(&fixture, id).await["state"].as_str(),
        Some("cancelling" | "cancelled")
    ));
    let audit = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    )
    .0;
    let mutations = PostgresRecordMutationService::new(
        fixture.pool.clone(),
        Arc::new(rollback.registry().clone()),
        rolled_back,
        "rollback-test",
        RegistryLockKey::derive(fixture.registry.registry_id()).unwrap(),
        Duration::from_secs(2),
        audit,
    )
    .with_review_result_source(authority.registry.clone());
    assert!(!mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    fixture.finish().await;
}

#[tokio::test]
async fn activation_delivers_existing_producer_cancellation() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-cancellation-canary").await;
    send(&fixture, &authority).await;
    let _ = activate(&fixture, &source).await;
    assert!(
        run_one_cancellation(
            &fixture.pool,
            AUTHORITY,
            &authority.client,
            "producer",
            &BearerToken::new(OUTGOING_TOKEN).unwrap(),
            30,
            &fixture.mutations
        )
        .await
        .unwrap(),
        "activation must schedule the producer cancellation"
    );
    assert_eq!(job(&fixture, id).await["state"], "cancelled");
    assert_eq!(result_count(&fixture).await, 1);
    assert!(application_jobs(&fixture, id).await.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn late_approval_after_rollback_cannot_reopen_a_withdrawn_round_without_a_job() {
    late_approval_after_rollback(false, true).await;
}

#[tokio::test]
async fn late_approval_after_rollback_cannot_replace_a_completed_cancellation() {
    late_approval_after_rollback(true, true).await;
}

#[tokio::test]
async fn manual_late_approval_after_rollback_keeps_the_requester_turn() {
    late_approval_after_rollback(false, false).await;
}

async fn late_approval_after_rollback(finish_cancellation: bool, automatic: bool) {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture(&authority, automatic).await;
    let id = submitted(&fixture, "rollback-late-approval-canary").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    assert!(application_jobs(&fixture, id).await.is_empty());
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}),
    );
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    let (package, active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await;
    if finish_cancellation {
        assert!(run_one_cancellation(
            &fixture.pool,
            AUTHORITY,
            &authority.client,
            "producer",
            &BearerToken::new(OUTGOING_TOKEN).unwrap(),
            30,
            &fixture.mutations
        )
        .await
        .unwrap());
    }
    let (rollback, rolled_back) =
        proposal_activation::activate_unverified(&fixture, package.registry(), &active, &source)
            .await;
    let row = fixture.database.admin.query_one(
        "SELECT blocked_reason FROM registry_internal.registry_proposal_state WHERE proposal_id=$1", &[&id],
    ).await.unwrap();
    assert_eq!(
        row.get::<_, Option<String>>(0).as_deref(),
        Some("package-changed"),
        "restoring the Action leaves the package block in place"
    );
    let mut client = fixture.pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    let reconciled = reconcile_result(
        &tx,
        AUTHORITY,
        &accepted,
        &result(&accepted, Uuid::new_v4(), ReviewResultStatus::Approved),
        &fixture.mutations,
    )
    .await;
    if finish_cancellation {
        assert!(
            matches!(reconciled, Err(MutationError::PreconditionFailed)),
            "terminal cancellation is immutable"
        );
        tx.rollback().await.unwrap();
    } else {
        reconciled.unwrap();
        tx.commit().await.unwrap();
    }
    assert!(
        application_jobs(&fixture, id).await.is_empty(),
        "rollback must not revive a withdrawn review even without a prior job"
    );
    // The block the activation set outlives the rollback, so recovery names
    // it before the withdrawn round.
    let refusal = recovery(&fixture, rollback.registry(), &rolled_back)
        .resubmit(scope(id))
        .await
        .unwrap_err();
    assert!(matches!(
        refusal,
        ReviewRecoveryError::Ineligible {
            reason: registry_breg::review_recovery::ReviewRecoveryRefusal::PackageChanged,
            ..
        }
    ));
    assert_eq!(
        result_count(&fixture).await,
        1,
        "the historical terminal evidence remains retained"
    );
    drop(client);
    assert_withdrawn_proposal_readable(
        &fixture,
        rollback.registry(),
        &rolled_back,
        &authority,
        id,
        automatic,
        false,
    )
    .await;
    fixture.finish().await;
}

async fn assert_withdrawn_proposal_readable(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
    id: Uuid,
    automatic: bool,
    recover_by_rebase: bool,
) {
    use registry_breg_client::{BRegProposalQuery, BRegProposalState, BRegProposalTurn};
    let (http, mutations) =
        active_package_client(fixture, registry, identity, authority, claims()).await;
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let collection = metadata.value.select_proposals("clerk").unwrap();
    // Execute both reads before asserting so a failed Get cannot hide a broken List.
    let observed = http.client.get_proposal(&get, &id.to_string()).await;
    let listed = http
        .client
        .list_proposals(&collection, &BRegProposalQuery::default())
        .await;
    assert!(
        observed.is_ok() && listed.is_ok(),
        "withdrawn review must remain readable: Get={:?}, List={:?}",
        observed.as_ref().err(),
        listed.as_ref().err()
    );
    let observed = observed.unwrap().value;
    let listed = listed
        .unwrap()
        .value
        .items
        .into_iter()
        .find(|item| item.id() == id.to_string())
        .expect("the authorized List must retain the withdrawn Proposal");
    for proposal in [&observed, &listed] {
        assert_eq!(proposal.state(), BRegProposalState::Submitted);
        // The block outlives a later activation that restores the Action.
        assert_eq!(proposal.blocked_reason(), Some("package-changed"));
        assert_eq!(
            proposal.turn(),
            Some(BRegProposalTurn::Party),
            "withdrawal ends this review even if its retained result is approved"
        );
        for operation in ["rebase", "cancel"] {
            assert!(
                proposal
                    .link(operation)
                    .unwrap()
                    .availability()
                    .unwrap()
                    .available
            );
        }
        if automatic {
            let status = serde_json::to_value(proposal.application_status().unwrap()).unwrap();
            assert_eq!(status["state"], "blocked");
            assert_eq!(status["reason"], "package-changed");
            assert_eq!(status["recovery"], "rebase");
            assert_eq!(status["automaticRetry"]["scheduled"], false);
        } else {
            let apply =
                serde_json::to_value(proposal.link("apply").unwrap().availability().unwrap())
                    .unwrap();
            assert_eq!(
                apply["available"], false,
                "withdrawn approval grants no Apply authority"
            );
        }
    }
    let party_page = http
        .client
        .list_proposals(
            &collection,
            &BRegProposalQuery {
                turn: Some(BRegProposalTurn::Party),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .value;
    assert!(party_page
        .items
        .iter()
        .any(|item| item.id() == id.to_string()));
    let retained = activation_work_snapshot(&fixture.database.admin).await;
    assert!(!mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_eq!(
        activation_work_snapshot(&fixture.database.admin).await,
        retained
    );
    assert!(application_jobs(fixture, id).await.is_empty());
    for (subject, jurisdiction) in [
        ("other-author-canary", "zone-a"),
        ("author-canary", "zone-b"),
    ] {
        let caller = VerifiedRequestClaims::authenticated(
            "sub",
            subject,
            BTreeSet::from(["proposal:manage".into()]),
            Some("registry-administration".into()),
            BTreeMap::from([(
                "jurisdiction".into(),
                VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
            )]),
        )
        .unwrap();
        let (other, _) =
            active_package_client(fixture, registry, identity, authority, caller).await;
        let metadata = other.client.registry_contract(Some("clerk")).await.unwrap();
        let get = metadata.value.select_proposal_get("clerk").unwrap();
        assert!(matches!(
            other.client.get_proposal(&get, &id.to_string()).await,
            Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
        ));
        let collection = metadata.value.select_proposals("clerk").unwrap();
        assert!(other
            .client
            .list_proposals(&collection, &BRegProposalQuery::default())
            .await
            .unwrap()
            .value
            .items
            .is_empty());
    }
    if automatic {
        assert!(observed.link("apply").is_none());
        let original: String = fixture.database.admin.query_one(
            "SELECT proposal_digest FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&id],
        ).await.unwrap().get(0);
        fixture.database.admin.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions SET proposal_digest=$2 WHERE proposal_id=$1",
            &[&id, &format!("sha256:{}", "a".repeat(64))],
        ).await.unwrap();
        assert!(
            matches!(
                http.client.get_proposal(&get, &id.to_string()).await,
                Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
            ),
            "withdrawal cannot excuse a mismatched retained binding"
        );
        fixture.database.admin.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions SET proposal_digest=$2,withdrawn=false WHERE proposal_id=$1",
            &[&id, &original],
        ).await.unwrap();
        // An approved current automatic round must have a job. Only actual withdrawal
        // explains the legitimate no-job case under test.
        let status: String = fixture.database.admin.query_one(
            "SELECT status FROM registry_internal.registry_proposal_review_results WHERE proposal_id=$1", &[&id],
        ).await.unwrap().get(0);
        if status == "approved" {
            assert!(matches!(
                http.client.get_proposal(&get, &id.to_string()).await,
                Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
            ));
        }
        fixture.database.admin.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions SET withdrawn=true WHERE proposal_id=$1", &[&id],
        ).await.unwrap();
    } else {
        // Bypass the SDK's unavailable-link refusal to prove the actual runtime
        // still refuses an attempt to use the retained approval.
        let link = serde_json::to_value(observed.link("apply").unwrap()).unwrap();
        let refused = registry_platform_httputil::reqwest_client()
            .post(format!(
                "{}{}?accessProfile=clerk",
                http.base_url,
                link["path"].as_str().unwrap()
            ))
            .header("if-match", link["ifMatch"].as_str().unwrap())
            .header("idempotency-key", "withdrawn-apply-canary")
            .json(&json!({"submissionVersion":1,"effectDigest":observed.effect_digest().unwrap()}))
            .send()
            .await
            .unwrap();
        assert_eq!(refused.status(), reqwest::StatusCode::PRECONDITION_FAILED);
        assert_eq!(
            activation_work_snapshot(&fixture.database.admin).await,
            retained
        );
    }
    // Activation recovery rebases and submits for fresh Review; exact rollback
    // recovery cancels. Neither can reuse the retained approval or create an old job.
    if recover_by_rebase {
        let rebase = http
            .client
            .prepare_proposal(
                &observed,
                "rebase",
                json!({"input":observed.input().unwrap()}),
                &BRegIdempotencyKey::parse("rebase-late-approval-canary").unwrap(),
            )
            .unwrap();
        let draft = http.client.execute_proposal(&rebase).await.unwrap().value;
        assert_eq!(draft.state(), BRegProposalState::Draft);
        let submit = http
            .client
            .prepare_proposal(
                &draft,
                "submit",
                json!({}),
                &BRegIdempotencyKey::parse("submit-late-approval-canary").unwrap(),
            )
            .unwrap();
        let fresh = http.client.execute_proposal(&submit).await.unwrap().value;
        assert_eq!(fresh.submission_version(), 2);
        assert_eq!(fresh.state(), BRegProposalState::Submitted);
        let rounds = fixture.database.admin.query(
            "SELECT submission_version,state,withdrawn,accepted_binding IS NULL
             FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1 ORDER BY submission_version", &[&id],
        ).await.unwrap();
        assert_eq!(rounds.len(), 2);
        assert!(rounds[0].get::<_, bool>(2));
        assert_eq!(rounds[1].get::<_, i64>(0), 2);
        assert_eq!(rounds[1].get::<_, String>(1), "pending");
        assert!(!rounds[1].get::<_, bool>(2));
        assert!(rounds[1].get::<_, bool>(3));
        assert!(application_jobs(fixture, id).await.is_empty());
        assert_eq!(result_count(fixture).await, 1);
        return;
    }
    let cancel = http
        .client
        .prepare_proposal(
            &observed,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse("cancel-late-approval-canary").unwrap(),
        )
        .unwrap();
    let cancelled = http.client.execute_proposal(&cancel).await.unwrap().value;
    assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
    assert!(application_jobs(fixture, id).await.is_empty());
    assert_eq!(
        result_count(fixture).await,
        1,
        "Cancel preserves the historical result"
    );
}

const OPERATOR_REFERENCE: &str = "OPS-1042";

fn cancellation(id: Uuid) -> ProposalCancellationScope<'static> {
    ProposalCancellationScope {
        action_id: "correct-name",
        proposal_id: id,
        operator_reference: OPERATOR_REFERENCE,
    }
}

/// The audit records of every operator cancellation, in append order.
fn cancellation_audit(fixture: &client_http::ClientFixture) -> Vec<Value> {
    fixture
        .database
        .activation_audit_entries()
        .into_iter()
        .map(|mut entry| entry["record"].take())
        .filter(|record| record["operation"] == "cancel-proposal")
        .collect()
}

/// The stored lifecycle row and every captured lifecycle event of one
/// Proposal, so a refusal can prove it changed nothing.
async fn proposal_trace(fixture: &client_http::ClientFixture, id: Uuid) -> Value {
    fixture
        .database
        .admin
        .query_one(
            "SELECT jsonb_build_object(
                'state',p.state,'revision',p.workflow_revision,'blocked',p.blocked_reason,
                'reviews',(SELECT jsonb_agg(jsonb_build_array(state,withdrawn) ORDER BY submission_version)
                    FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=p.proposal_id),
                'jobs',(SELECT jsonb_agg(state ORDER BY submission_version)
                    FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=p.proposal_id),
                'events',(SELECT count(*) FROM registry_internal.registry_outbox
                    WHERE trigger='proposal-lifecycle' AND record_reference='/v1/proposals/'||p.proposal_id))
               FROM registry_internal.registry_proposal_state p WHERE p.proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0)
}

/// The type and data of every lifecycle event captured for one Proposal.
async fn lifecycle_events(fixture: &client_http::ClientFixture, id: Uuid) -> Vec<(String, Value)> {
    fixture
        .database
        .admin
        .query(
            "SELECT event_type,payload FROM registry_internal.registry_outbox
              WHERE trigger='proposal-lifecycle' AND record_reference=$1
              ORDER BY record_revision",
            &[&format!("/v1/proposals/{id}")],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| {
            let envelope: Value = serde_json::from_slice(&row.get::<_, Vec<u8>>(1)).unwrap();
            (row.get(0), envelope["data"].clone())
        })
        .collect()
}

fn assert_operator_cancellation_event(data: &Value, from_state: &str, revision: i64) {
    assert_eq!(data["transition"], "cancelled");
    assert_eq!(data["authorityKind"], "operator");
    assert_eq!(data["fromState"], from_state);
    assert_eq!(data["state"], "cancelled");
    assert_eq!(data["turn"], "nobody");
    assert_eq!(data["revision"], revision);
    assert_eq!(data["systemApplyGrantRevision"], Value::Null);
}

async fn read_and_command(
    fixture: &client_http::ClientFixture,
    proposal: &registry_breg_client::BRegProposal,
    operation: &str,
    body: Value,
    label: &str,
) -> registry_breg_client::BRegProposal {
    let client = &fixture.http.client;
    let current = client.read_proposal(proposal).await.unwrap().value;
    let prepared = client
        .prepare_proposal(
            &current,
            operation,
            body,
            &BRegIdempotencyKey::parse(format!("{label}-{operation}")).unwrap(),
        )
        .unwrap();
    client.execute_proposal(&prepared).await.unwrap().value
}

/// The review authority ended the review and BReg did not ask for it. Nobody
/// decided, so the Proposal stops with a reason, its applicant is told, and
/// Revise with a new Submit opens a new review.
#[tokio::test]
async fn a_review_its_authority_ended_unasked_blocks_the_proposal_until_a_new_submission() {
    use registry_breg_client::{BRegProposalState, BRegProposalTurn};
    for (automatic, status) in [
        (false, ReviewResultStatus::Cancelled),
        (true, ReviewResultStatus::Superseded),
    ] {
        let label = format!("review-ended-{automatic}");
        let authority = Authority::start(false, true).await;
        let (fixture, _) = reviewed_fixture_with_recovery(&authority, automatic, true).await;
        let id = submitted(&fixture, &label).await;
        send(&fixture, &authority).await;
        let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
        let before = proposal_trace(&fixture, id).await;
        let ended = result(&accepted, Uuid::new_v4(), status);
        reconcile_exact(&fixture, &accepted, &ended).await;

        let after = proposal_trace(&fixture, id).await;
        assert_eq!(after["state"], "submitted");
        assert_eq!(after["blocked"], "review-ended");
        let revision = before["revision"].as_i64().unwrap() + 1;
        assert_eq!(after["revision"], revision);
        assert_eq!(after["events"], before["events"].as_i64().unwrap() + 1);
        let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
        assert_eq!(event_type, "proposal.blocked");
        assert_eq!(data["authorityKind"], "review");
        assert_eq!(data["fromState"], "submitted");
        assert_eq!(data["state"], "submitted");
        assert_eq!(data["revision"], revision);
        assert_eq!(data["turn"], "party");
        assert!(data.get("fromBlockedReason").is_none(), "{data}");

        // The authority reports a result until BReg stops asking. The same
        // one again changes nothing and tells nobody twice.
        reconcile_exact(&fixture, &accepted, &ended).await;
        assert_eq!(proposal_trace(&fixture, id).await, after);

        let metadata = fixture.http.client.registry_contract(Some("clerk")).await;
        let get = metadata
            .unwrap()
            .value
            .select_proposal_get("clerk")
            .unwrap();
        let blocked = fixture
            .http
            .client
            .get_proposal(&get, &id.to_string())
            .await
            .unwrap()
            .value;
        assert_eq!(blocked.blocked_reason(), Some("review-ended"));
        assert_eq!(blocked.turn(), Some(BRegProposalTurn::Party));
        let application = serde_json::to_value(blocked.application_status().unwrap()).unwrap();
        assert_eq!(application["state"], "awaiting-review", "{application}");
        assert!(application.get("reason").is_none(), "{application}");

        let input = json!({"input":blocked.input().unwrap()});
        let draft = read_and_command(&fixture, &blocked, "revise", input, &label).await;
        assert_eq!(draft.state(), BRegProposalState::Draft);
        assert_eq!(draft.blocked_reason(), None);
        let again = format!("{label}-again");
        let again = read_and_command(&fixture, &draft, "submit", json!({}), &again).await;
        assert_eq!(again.state(), BRegProposalState::Submitted);
        assert_eq!(again.submission_version(), 2);
        assert_eq!(again.blocked_reason(), None);
        assert_eq!(again.turn(), Some(BRegProposalTurn::Official));
        fixture.finish().await;
    }
}

/// How BReg learns that the authority ended a review.
#[derive(Clone, Copy, Debug)]
enum Arrival {
    /// The lookup BReg makes on its own schedule.
    Lookup,
    /// The signed notice of the authority, which makes the lookup due.
    Wake,
    /// An entry of the result feed, which makes the lookup due.
    Feed,
}

async fn arrive(
    fixture: &client_http::ClientFixture,
    authority: &Authority,
    accepted: &ReviewRequestAccepted,
    arrival: Arrival,
) {
    let entry = ReviewResultFeedEntry {
        event_id: Uuid::new_v4(),
        request_id: accepted.request_id,
        result_id: authority.state.result_id,
        completed_at: chrono::Utc::now(),
    };
    match arrival {
        Arrival::Lookup => {
            fixture
                .database
                .admin
                .execute(
                    "UPDATE registry_internal.registry_proposal_review_submissions
                        SET next_result_poll_at=transaction_timestamp()
                      WHERE accepted_binding->>'requestId'=$1",
                    &[&accepted.request_id.to_string()],
                )
                .await
                .unwrap();
        }
        Arrival::Wake => {
            ReviewCompletionReceiver::new(fixture.pool.clone(), authority.registry.clone())
                .receive(
                    AUTHORITY,
                    &ReviewCompletion {
                        event_type: ReviewCompletionType::ReviewCompleted,
                        event_id: entry.event_id,
                        request_id: entry.request_id,
                        result_id: entry.result_id,
                        completed_at: entry.completed_at,
                    },
                )
                .await
                .unwrap();
        }
        Arrival::Feed => {
            fixture
                .database
                .admin
                .execute(
                    "DELETE FROM registry_internal.registry_proposal_review_feed_checkpoints",
                    &[],
                )
                .await
                .unwrap();
            *authority.state.results.lock().unwrap() = vec![entry];
        }
    }
    for _ in 0..10 {
        if !run_review_authority_once_for_test(
            &fixture.pool,
            &authority.registry,
            &fixture.mutations,
        )
        .await
        .unwrap()
        {
            return;
        }
    }
    panic!("the review worker finds no more work");
}

/// An operator of the review authority can end a review BReg still waits for.
/// Whichever way BReg learns it, the Proposal stops with a reason, once.
#[tokio::test]
async fn a_review_cancelled_unasked_blocks_the_proposal_whichever_way_it_is_learned() {
    for first in [Arrival::Lookup, Arrival::Wake, Arrival::Feed] {
        let authority =
            Authority::start_with_results(false, true, [ResultReply::Cancelled; 2]).await;
        let (fixture, _) = reviewed_fixture_with_recovery(&authority, false, true).await;
        let proposal = submitted_proposal(&fixture, "cancelled-unasked").await;
        let id = Uuid::parse_str(proposal.id()).unwrap();
        let accepted = retained_binding(&fixture, id).await;
        accept(&fixture, id, &accepted).await;
        *authority.state.accepted.lock().unwrap() = Some(accepted.clone());
        let before = proposal_trace(&fixture, id).await;

        arrive(&fixture, &authority, &accepted, first).await;
        let blocked = proposal_trace(&fixture, id).await;
        assert_eq!(blocked["state"], "submitted", "{first:?}");
        assert_eq!(blocked["blocked"], "review-ended", "{first:?}");
        assert_eq!(
            blocked["events"],
            before["events"].as_i64().unwrap() + 1,
            "{first:?}"
        );
        let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
        assert_eq!(event_type, "proposal.blocked", "{first:?}");
        assert_eq!(data["turn"], "party", "{first:?}");

        for again in [Arrival::Lookup, Arrival::Wake, Arrival::Feed] {
            arrive(&fixture, &authority, &accepted, again).await;
            assert_eq!(
                proposal_trace(&fixture, id).await,
                blocked,
                "{first:?} then {again:?}"
            );
        }

        // The requester goes on alone, and keeps the place in the queue.
        let input = json!({"input":proposal.input().unwrap()});
        let label = "after-unasked-cancel";
        let draft = read_and_command(&fixture, &proposal, "revise", input, label).await;
        let again = read_and_command(&fixture, &draft, "submit", json!({}), label).await;
        assert_eq!(again.submission_version(), 2, "{first:?}");
        assert_eq!(again.blocked_reason(), None, "{first:?}");
        let times = filing_times(&fixture, id).await;
        assert_eq!(times.len(), 2, "a new review is asked for");
        assert!(times[0].0.is_some());
        assert_eq!(times[0].0, times[1].0, "{first:?}");
        fixture.finish().await;
    }
}

/// A cancelled review that BReg learns after something else ended the round
/// changes nothing: not a decision, not the requester's own Cancel, and not
/// the block of a package change, for which BReg cancelled the review itself.
#[tokio::test]
async fn a_cancelled_review_learned_too_late_changes_nothing() {
    #[derive(Clone, Copy, Debug)]
    enum Ended {
        Decided,
        CancelledByRequester,
        BlockedByActivation,
    }
    for ended in [
        Ended::Decided,
        Ended::CancelledByRequester,
        Ended::BlockedByActivation,
    ] {
        let authority =
            Authority::start_with_results(false, true, [ResultReply::Cancelled; 2]).await;
        let (fixture, source) = reviewed_fixture_with_recovery(&authority, false, true).await;
        let observed = submitted_proposal(&fixture, "cancelled-late").await;
        let id = Uuid::parse_str(observed.id()).unwrap();
        let accepted = retained_binding(&fixture, id).await;
        accept(&fixture, id, &accepted).await;
        *authority.state.accepted.lock().unwrap() = Some(accepted.clone());
        match ended {
            Ended::Decided => reconcile(&fixture, &accepted).await,
            Ended::CancelledByRequester => {
                read_and_command(&fixture, &observed, "cancel", json!({}), "cancelled-late").await;
            }
            Ended::BlockedByActivation => {
                activate(&fixture, &source).await;
            }
        }
        let before = proposal_trace(&fixture, id).await;
        let outcome = |trace: &Value| {
            json!([
                trace["state"],
                trace["revision"],
                trace["blocked"],
                trace["jobs"],
                trace["events"]
            ])
        };
        for arrival in [Arrival::Wake, Arrival::Feed, Arrival::Lookup] {
            arrive(&fixture, &authority, &accepted, arrival).await;
            assert_eq!(
                outcome(&proposal_trace(&fixture, id).await),
                outcome(&before),
                "{ended:?}, {arrival:?}"
            );
        }
        // The authority's own answer to a result BReg asks for directly.
        let mut client = fixture.pool.get_for_test().await.unwrap();
        let tx = client.transaction().await.unwrap();
        let late = reconcile_result(
            &tx,
            AUTHORITY,
            &accepted,
            &result(&accepted, Uuid::new_v4(), ReviewResultStatus::Cancelled),
            &fixture.mutations,
        )
        .await;
        assert!(
            matches!(late, Err(MutationError::PreconditionFailed)),
            "{ended:?} keeps the first result: {late:?}"
        );
        drop(tx);
        drop(client);
        assert_eq!(
            outcome(&proposal_trace(&fixture, id).await),
            outcome(&before),
            "{ended:?}"
        );
        fixture.finish().await;
    }
}

/// A review BReg withdrew ends as asked. Its late result is kept and blocks
/// nothing, in the draft that replaced the submission or in the next one.
#[tokio::test]
async fn a_review_breg_withdrew_blocks_nothing_when_it_ends() {
    let authority = Authority::start(false, true).await;
    let (fixture, _) = reviewed_fixture_with_recovery(&authority, false, true).await;
    let id = submitted(&fixture, "withdrawn-ends").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    let metadata = fixture.http.client.registry_contract(Some("clerk")).await;
    let get = metadata
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let first = fixture
        .http
        .client
        .get_proposal(&get, &id.to_string())
        .await
        .unwrap()
        .value;
    let input = json!({"input":first.input().unwrap()});
    let draft = read_and_command(&fixture, &first, "revise", input, "withdrawn-ends").await;
    read_and_command(&fixture, &draft, "submit", json!({}), "withdrawn-again").await;
    let before = proposal_trace(&fixture, id).await;
    reconcile_as(
        &fixture,
        &accepted,
        Uuid::new_v4(),
        ReviewResultStatus::Cancelled,
    )
    .await;
    assert_eq!(proposal_trace(&fixture, id).await, before);
    fixture.finish().await;
}

/// Every `firstSubmittedAt` the review requests of one Proposal carry, by
/// version, and when BReg stored each version.
async fn filing_times(
    fixture: &client_http::ClientFixture,
    id: Uuid,
) -> Vec<(Option<String>, String)> {
    fixture
        .database
        .admin
        .query(
            "SELECT h.create_request->>'firstSubmittedAt',
                    to_char(p.created_at AT TIME ZONE 'UTC','YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
               FROM registry_internal.registry_proposal_review_submissions h
               JOIN registry_internal.registry_proposal_submissions p
                 USING(action_id,proposal_id,submission_version)
              WHERE h.proposal_id=$1 ORDER BY h.submission_version",
            &[&id],
        )
        .await
        .unwrap()
        .iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// A corrected or rebased version is the same application: it keeps the time
/// the Proposal was first submitted, on the Proposal and in the request that
/// asks for its review.
#[tokio::test]
async fn a_later_version_keeps_the_first_submission_time() {
    use registry_breg_client::BRegProposalState;
    let authority = Authority::start(false, true).await;
    let (fixture, _) = reviewed_fixture_with_recovery(&authority, false, true).await;
    let id = submitted(&fixture, "filing-time").await;
    let metadata = fixture.http.client.registry_contract(Some("clerk")).await;
    let get = metadata
        .unwrap()
        .value
        .select_proposal_get("clerk")
        .unwrap();
    let submitted = fixture
        .http
        .client
        .get_proposal(&get, &id.to_string())
        .await
        .unwrap()
        .value;
    let instant = |value: &str| chrono::DateTime::parse_from_rfc3339(value).unwrap();
    let first = submitted.first_submitted_at().unwrap().to_owned();
    assert!(instant(&first) >= instant(submitted.created_at().unwrap()));

    let input = json!({"input":submitted.input().unwrap()});
    let mut current = submitted;
    for (operation, body, version) in [("revise", input.clone(), 2), ("rebase", input, 3)] {
        let draft = read_and_command(&fixture, &current, operation, body, "filing-time").await;
        assert_eq!(draft.state(), BRegProposalState::Draft);
        assert_eq!(
            draft.first_submitted_at(),
            Some(first.as_str()),
            "{operation}"
        );
        let label = format!("filing-time-{version}");
        current = read_and_command(&fixture, &draft, "submit", json!({}), &label).await;
        assert_eq!(current.submission_version(), version);
        assert_eq!(
            current.first_submitted_at(),
            Some(first.as_str()),
            "{operation}"
        );
    }

    let times = filing_times(&fixture, id).await;
    assert_eq!(times.len(), 3);
    assert_eq!(
        times[0].1, first,
        "the first version was stored at that time"
    );
    for (requested, stored) in &times {
        assert_eq!(instant(requested.as_deref().unwrap()), instant(&first));
        assert!(instant(stored) >= instant(&first));
    }
    assert!(instant(&times[2].1) > instant(&first));
    fixture.finish().await;
}

/// Blocked by an activation, rebased and submitted again, it is still the same
/// application. The time also survives an upgrade from a release that stored
/// none: activation takes it from the earliest version.
#[tokio::test]
async fn a_rebased_proposal_keeps_its_first_submission_time_across_an_upgrade() {
    for stored in [true, false] {
        let authority = Authority::start(false, true).await;
        let (fixture, source, published) = earlier_release_fixture(&authority).await;
        let id = submitted(&fixture, "filing-time-upgrade").await;
        let first = filing_times(&fixture, id).await[0].1.clone();
        if !stored {
            let cleared = fixture
                .database
                .admin
                .execute(
                    "UPDATE registry_internal.registry_proposal_state
                        SET first_submitted_at=NULL WHERE proposal_id=$1",
                    &[&id],
                )
                .await
                .unwrap();
            assert_eq!(cleared, 1);
        }
        let (package, identity) = activate_repinned(&fixture, &published, &source).await;
        assert_eq!(
            blocked_detail(&fixture, id).await.0.as_deref(),
            Some("package-changed")
        );
        let (http, _) = active_package_client(
            &fixture,
            package.registry(),
            &identity,
            &authority,
            claims(),
        )
        .await;
        let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
        let get = metadata.value.select_proposal_get("clerk").unwrap();
        let mut current = http
            .client
            .get_proposal(&get, &id.to_string())
            .await
            .unwrap()
            .value;
        assert_eq!(current.first_submitted_at(), Some(first.as_str()));
        let input = json!({"input":current.input().unwrap()});
        for (operation, body) in [("rebase", input), ("submit", json!({}))] {
            let prepared = http
                .client
                .prepare_proposal(
                    &current,
                    operation,
                    body,
                    &BRegIdempotencyKey::parse(format!("filing-upgrade-{operation}")).unwrap(),
                )
                .unwrap();
            current = http.client.execute_proposal(&prepared).await.unwrap().value;
            assert_eq!(
                current.first_submitted_at(),
                Some(first.as_str()),
                "{operation}"
            );
        }
        assert_eq!(current.submission_version(), 2);
        let instant = |value: &str| chrono::DateTime::parse_from_rfc3339(value).unwrap();
        let times = filing_times(&fixture, id).await;
        assert_eq!(times.len(), 2);
        assert_eq!(
            instant(times[1].0.as_deref().unwrap()),
            instant(&first),
            "the new review request asks with the first time"
        );
        assert!(instant(&times[1].1) > instant(&first));
        fixture.finish().await;
    }
}

#[tokio::test]
async fn operator_cancels_a_package_blocked_proposal_from_stored_state() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "operator-cancel-blocked").await;
    approve(&fixture, &authority).await;
    assert_eq!(application_jobs(&fixture, id).await, ["queued"]);
    let (package, active) = activate(&fixture, &source).await;
    let blocked = proposal_trace(&fixture, id).await;
    assert_eq!(blocked["blocked"], "package-changed");
    let operator = recovery(&fixture, package.registry(), &active);

    let cancelled = operator.cancel_proposal(cancellation(id)).await.unwrap();
    assert_eq!(cancelled.action_id, "correct-name");
    assert_eq!(cancelled.proposal_id, id.to_string());
    assert_eq!(cancelled.submission_version, 1);
    assert_eq!(cancelled.previous_state, "submitted");
    assert_eq!(cancelled.blocked_reason.as_deref(), Some("package-changed"));
    assert_eq!(cancelled.state, "cancelled");
    let after = proposal_trace(&fixture, id).await;
    assert_eq!(after["state"], "cancelled");
    let revision = blocked["revision"].as_i64().unwrap() + 1;
    assert_eq!(
        after["revision"], revision,
        "the workflow revision advances as a Cancel"
    );
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    assert!(
        after["reviews"]
            .as_array()
            .unwrap()
            .iter()
            .all(|review| review[1] == true),
        "the Review stays withdrawn: {after}"
    );
    let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
    assert_eq!(event_type, "proposal.cancelled");
    assert_operator_cancellation_event(&data, "submitted", revision);

    let audit = cancellation_audit(&fixture);
    assert_eq!(audit.len(), 2, "one request and one response: {audit:?}");
    let hashed =
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![7; 32].into())
            .unwrap()
            .key_hasher()
            .audit_reference_hash(
                "breg-proposal-recovery-operator-v1",
                &active.activation_id,
                OPERATOR_REFERENCE,
            )
            .unwrap();
    for record in &audit {
        assert_eq!(record["operatorReference"], hashed);
        assert_eq!(record["actor"], "breg:proposal-recovery-operator");
        assert!(!record.to_string().contains(OPERATOR_REFERENCE));
        assert!(!record.to_string().contains(&id.to_string()));
    }
    assert!(audit[0].get("outcome").is_none());
    assert_eq!(audit[1]["outcome"], "committed");
    assert_eq!(audit[1]["previousState"], "submitted");
    assert_eq!(audit[1]["blockedReason"], "package-changed");
    assert_eq!(audit[1]["state"], "cancelled");

    let ReviewRecoveryError::Ineligible { reason, .. } = operator
        .cancel_proposal(cancellation(id))
        .await
        .unwrap_err()
    else {
        panic!("an ended Proposal is refused by name");
    };
    assert_eq!(reason, ReviewRecoveryRefusal::AlreadyEnded);
    assert_eq!(proposal_trace(&fixture, id).await, after);
    fixture.finish().await;
}

#[tokio::test]
async fn operator_cancel_refuses_work_on_an_action_open_to_new_work_and_changes_nothing() {
    let authority = Authority::start(false, true).await;
    let (fixture, _) = automatic_fixture(&authority).await;
    let unblocked = submitted(&fixture, "operator-cancel-unblocked").await;
    let draft = draft(&fixture, "operator-cancel-draft").await;
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    for id in [unblocked, draft] {
        let before = proposal_trace(&fixture, id).await;
        let ReviewRecoveryError::Ineligible { reason, .. } = operator
            .cancel_proposal(cancellation(id))
            .await
            .unwrap_err()
        else {
            panic!("the refusal is named");
        };
        assert_eq!(reason, ReviewRecoveryRefusal::ActionOpen);
        assert_eq!(
            proposal_trace(&fixture, id).await,
            before,
            "nothing changes"
        );
    }
    assert_eq!(
        operator.cancel_proposal(cancellation(Uuid::new_v4())).await,
        Err(ReviewRecoveryError::NotFound)
    );
    let audit = cancellation_audit(&fixture);
    assert_eq!(
        audit.len(),
        6,
        "each refusal is audited before and after: {audit:?}"
    );
    for pair in audit.chunks(2) {
        assert!(pair[0].get("outcome").is_none());
        assert_eq!(pair[1]["outcome"], "refused");
        assert_eq!(pair[0]["correlation"], pair[1]["correlation"]);
    }
    fixture.finish().await;
}

/// Retiring an Action needs nobody but the operator: closing it to new work
/// blocks nothing, the operator then ends what is open, and only then does
/// the package that removes it activate.
/// Without a start grant nobody can file, and nothing offers it. What is open
/// goes on under its own grants. Rebase starts over, so it needs Start too.
#[tokio::test]
async fn an_action_closed_to_new_work_refuses_starts_and_keeps_its_open_proposals() {
    use registry_breg_client::BRegProposalState;
    // The authority reports the approval again when Apply asks.
    let authority = Authority::start_with_results(false, true, [ResultReply::Approved; 2]).await;
    let source = reviewed_source(false, true, false);
    let bindings = authority.registry.clone();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        move |service| service.with_review_result_source(bindings),
        None,
    )
    .await;
    let approved = submitted(&fixture, "closed-approved").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    reconcile_with_result_id(&fixture, &accepted, authority.state.result_id).await;
    let in_review = submitted(&fixture, "closed-in-review").await;
    let unwanted = submitted(&fixture, "closed-unwanted").await;
    let unfinished = draft(&fixture, "closed-unfinished").await;
    let open = [approved, in_review, unwanted, unfinished];
    let mut before = Vec::new();
    for id in open {
        before.push(proposal_trace(&fixture, id).await);
    }
    let target = get_through(&fixture.http.client, approved)
        .await
        .input()
        .unwrap()["target"]
        .clone();
    let request = |base: String| {
        let target = target.clone();
        async move {
            let client = registry_platform_httputil::reqwest_client();
            let started = client
                .post(format!("{base}/v1/actions/correct-name/proposals"))
                .query(&[("accessProfile", "clerk")])
                .header("idempotency-key", "closed-start")
                .json(&json!({"input":{"target":target,"value":"Late"}}))
                .send()
                .await
                .unwrap()
                .status();
            let record = client
                .get(format!(
                    "{base}/v1/records/targets/{}",
                    target.as_str().unwrap()
                ))
                .query(&[("accessProfile", "clerk"), ("include", "actions")])
                .send()
                .await
                .unwrap();
            assert_eq!(record.status(), reqwest::StatusCode::OK);
            let record: Value = record.json().await.unwrap();
            (started, record["actions"].as_array().unwrap().len())
        }
    };
    assert_eq!(
        request(fixture.http.base_url.clone()).await,
        (reqwest::StatusCode::CREATED, 1),
        "the Action is open and offered before"
    );

    let closed = closed_to_new_work(&source);
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &closed,
    )
    .await;
    for (id, before) in open.into_iter().zip(before) {
        assert_eq!(proposal_trace(&fixture, id).await, before, "nothing moved");
    }

    let (http, _) =
        active_package_client(&fixture, package.registry(), &active, &authority, claims()).await;
    assert_eq!(
        request(http.base_url.clone()).await,
        (reqwest::StatusCode::NOT_FOUND, 0)
    );
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    assert!(metadata
        .value
        .select_action("correct-name", "clerk")
        .is_err());
    let observed = get_through(&http.client, in_review).await;
    assert!(observed.link("revise").is_some());
    assert!(observed.link("rebase").is_none());

    let registry = package.registry();
    for (id, operation, state) in [
        (approved, "apply", BRegProposalState::Applied),
        (in_review, "revise", BRegProposalState::Draft),
        (in_review, "submit", BRegProposalState::Submitted),
        (unwanted, "cancel", BRegProposalState::Cancelled),
        (unfinished, "submit", BRegProposalState::Submitted),
    ] {
        let key = format!("closed-{operation}-{id}");
        let changed =
            client_transition(&fixture, registry, &active, &authority, id, operation, &key)
                .await
                .unwrap_or_else(|error| panic!("{operation}: {error:?}"));
        assert_eq!(changed.state(), state, "{operation}");
    }
    fixture.finish().await;
}

/// Take the start grant off the only profile that holds one.
fn closed_to_new_work(source: &Value) -> Value {
    let mut closed = source.clone();
    closed["accessProfiles"]["clerk"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("actions");
    closed
}

/// The reason and recovery served on an unavailable link.
fn link_answer(proposal: &registry_breg_client::BRegProposal, operation: &str) -> Value {
    let availability =
        serde_json::to_value(proposal.link(operation).unwrap().availability().unwrap()).unwrap();
    assert_eq!(availability["available"], false, "{operation}");
    json!([availability["reason"], availability["recovery"]])
}

/// Rebase needs Start, so a package that closes the Action and blocks its open
/// work leaves the requester Cancel alone. No link and no recovery names
/// Rebase.
#[tokio::test]
async fn a_package_block_on_a_closed_action_names_cancel_and_never_rebase() {
    use registry_breg_client::BRegProposalState;
    for automatic in [false, true] {
        let authority = Authority::start(false, true).await;
        let (fixture, source) = reviewed_fixture_with_recovery(&authority, automatic, true).await;
        let id = submitted(&fixture, "closed-and-blocked").await;
        let (package, active) = activate(&fixture, &closed_to_new_work(&source)).await;
        let registry = package.registry();
        let (http, _) =
            active_package_client(&fixture, registry, &active, &authority, claims()).await;

        let proposal = get_through(&http.client, id).await;
        assert_eq!(
            proposal.blocked_reason(),
            Some("package-changed"),
            "{automatic}"
        );
        assert!(proposal.link("rebase").is_none(), "{automatic}");
        for operation in if automatic {
            &["revise"][..]
        } else {
            &["revise", "retry", "apply"][..]
        } {
            assert_eq!(
                link_answer(&proposal, operation),
                json!(["package-changed", "cancel"]),
                "{automatic}/{operation}"
            );
        }
        let status = serde_json::to_value(proposal.application_status().unwrap()).unwrap();
        assert_eq!(status["reason"], "package-changed", "{automatic}");
        assert_eq!(status["recovery"], "cancel", "{automatic}");
        let submission = http
            .client
            .read_proposal_submission(&proposal, 1)
            .await
            .unwrap()
            .value;
        let application = serde_json::to_value(submission.application.unwrap()).unwrap();
        assert_eq!(application["recovery"], "cancel", "{automatic}");

        let cancelled = client_transition(
            &fixture,
            registry,
            &active,
            &authority,
            id,
            "cancel",
            "closed-and-blocked-cancel",
        )
        .await
        .unwrap();
        assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
        fixture.finish().await;
    }
}

/// Revise needs no Start, so a block it can lift still names a way on when the
/// Action is closed to new work.
#[tokio::test]
async fn an_application_block_on_a_closed_action_names_revise() {
    use registry_breg_client::BRegProposalState;
    let authority = Authority::start(false, true).await;
    let source = reviewed_source(false, true, false);
    let bindings = authority.registry.clone();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        move |service| service.with_review_result_source(bindings),
        None,
    )
    .await;
    let id = submitted(&fixture, "closed-moved-target").await;
    let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &closed_to_new_work(&source),
    )
    .await;
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_state
                SET blocked_reason='application-rebase' WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    let registry = package.registry();
    let (http, _) = active_package_client(&fixture, registry, &active, &authority, claims()).await;
    let proposal = get_through(&http.client, id).await;
    assert_eq!(proposal.blocked_reason(), Some("application-rebase"));
    assert!(proposal.link("rebase").is_none());
    for operation in ["retry", "apply"] {
        assert_eq!(
            link_answer(&proposal, operation),
            json!(["invalid-input", "revise"]),
            "{operation}"
        );
    }
    let status = serde_json::to_value(proposal.application_status().unwrap()).unwrap();
    assert_eq!(status["reason"], "application-refused");
    assert_eq!(status["recovery"], "revise");
    let revised = client_transition(
        &fixture,
        registry,
        &active,
        &authority,
        id,
        "revise",
        "closed-moved-target-revise",
    )
    .await
    .unwrap();
    assert_eq!(revised.state(), BRegProposalState::Draft);
    assert_eq!(revised.blocked_reason(), None);
    fixture.finish().await;
}

#[tokio::test]
async fn an_operator_closes_an_action_ends_its_open_work_and_removes_it() {
    let authority = Authority::start(false, true).await;
    let source = reviewed_source(true, false, false);
    let bindings = authority.registry.clone();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        move |service| service.with_review_result_source(bindings),
        None,
    )
    .await;
    let submitted = submitted(&fixture, "retire-submitted").await;
    let draft = draft(&fixture, "retire-draft").await;

    let closed = closed_to_new_work(&source);
    let (package, active, published) =
        proposal_activation::activate_published_over_verified_predecessor(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            &published.predecessor(),
            &closed,
        )
        .await;
    let mut removed = closed.clone();
    removed["actions"] = json!({});
    removed.as_object_mut().unwrap().remove("reviewAuthorities");
    removed["accessProfiles"]["clerk"]["permissions"]
        .as_object_mut()
        .unwrap()
        .remove("proposals");
    let (removal, _directory) = proposal_activation::publish_successor(
        &fixture,
        package.registry(),
        &active,
        published.predecessor().migration_baseline(),
        &removed,
    )
    .await;
    let refused = proposal_activation::apply(&fixture, &active, &published, &removal)
        .await
        .expect_err("open work still refuses the removal");
    assert!(
        format!("{refused:?}").contains("ActionRemoved"),
        "{refused:?}"
    );

    let operator = recovery(&fixture, package.registry(), &active);
    for (id, from_state) in [(submitted, "submitted"), (draft, "draft")] {
        let open = proposal_trace(&fixture, id).await;
        assert_eq!(open["state"], from_state);
        assert_eq!(open["blocked"], Value::Null, "closing blocks nothing");
        let cancelled = operator.cancel_proposal(cancellation(id)).await.unwrap();
        assert_eq!(cancelled.previous_state, from_state);
        assert_eq!(cancelled.blocked_reason, None);
        let after = proposal_trace(&fixture, id).await;
        assert_eq!(after["state"], "cancelled");
        let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
        assert_eq!(event_type, "proposal.cancelled");
        assert_operator_cancellation_event(
            &data,
            from_state,
            open["revision"].as_i64().unwrap() + 1,
        );
    }
    assert_eq!(application_jobs(&fixture, submitted).await, [""; 0]);
    proposal_activation::apply(&fixture, &active, &published, &removal)
        .await
        .expect("the removal activates once nothing is open");
    fixture.finish().await;
}

#[tokio::test]
async fn operator_cancels_a_blocked_proposal_whose_action_left_the_active_package() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "operator-cancel-removed-action").await;
    let (package, active) = activate(&fixture, &source).await;
    let blocked = proposal_trace(&fixture, id).await;
    assert_eq!(blocked["blocked"], "package-changed");
    // The service's view of the active package declares neither the Action
    // nor a grant on it, as after a successor removed both. The database and
    // catalog stay those of the verified active package.
    let mut without_action = source.clone();
    without_action["actions"] = json!({});
    let permissions = without_action["accessProfiles"]["clerk"]["permissions"]
        .as_object_mut()
        .unwrap();
    permissions.remove("actions");
    permissions.remove("proposals");
    without_action
        .as_object_mut()
        .unwrap()
        .remove("reviewAuthorities");
    let project = parse_project_json(&serde_json::to_vec(&without_action).unwrap()).unwrap();
    let stripped = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    assert!(stripped
        .actions()
        .actions
        .iter()
        .all(|action| action.id != "correct-name"));
    let operator = ReviewRecoveryOperatorService::over_retention_service_for_test(
        ProposalRetentionOperatorService::new_for_test(
            stripped,
            active.clone(),
            ExpectedManagedCatalog::compiled(package.registry()),
            RegistryLockKey::derive(package.registry().registry_id()).unwrap(),
            fixture.database.migration_config.clone(),
            fixture.database.migration_role.clone(),
            fixture.database.runtime_role.clone(),
            fixture.database.activation_audit(),
        ),
    );

    let cancelled = operator.cancel_proposal(cancellation(id)).await.unwrap();
    assert_eq!(cancelled.state, "cancelled");
    let after = proposal_trace(&fixture, id).await;
    assert_eq!(after["state"], "cancelled");
    let revision = blocked["revision"].as_i64().unwrap() + 1;
    let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
    assert_eq!(event_type, "proposal.cancelled");
    assert_operator_cancellation_event(&data, "submitted", revision);
    assert_eq!(cancellation_audit(&fixture)[1]["outcome"], "committed");
    fixture.finish().await;
}

/// Run `first` and `second` while another transaction holds the Proposal's
/// state row, so that both wait for it, then let them go.
async fn raced<A, B>(
    fixture: &client_http::ClientFixture,
    id: Uuid,
    first: impl std::future::Future<Output = A>,
    second: impl std::future::Future<Output = B>,
) -> (A, B) {
    let (mut holder, task) = fixture.database.connect_migration().await;
    let held = holder.transaction().await.unwrap();
    held.query_one(
        "SELECT 1 FROM registry_internal.registry_proposal_state WHERE proposal_id=$1 FOR UPDATE",
        &[&id],
    )
    .await
    .unwrap();
    let release = async {
        // Both wait inside their 2 second lock timeout; whichever takes
        // another lock first is as good a race.
        for _ in 0..40 {
            let waiting: i64 = fixture
                .database
                .admin
                .query_one(
                    "SELECT count(DISTINCT pid) FROM pg_catalog.pg_locks WHERE NOT granted",
                    &[],
                )
                .await
                .unwrap()
                .get(0);
            if waiting >= 2 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        held.commit().await.unwrap();
    };
    let (first, second, ()) = tokio::join!(first, second, release);
    drop(holder);
    task.abort();
    (first, second)
}

/// An operator cancelling a Proposal while its owner submits or applies it:
/// one of them ends it, the other answers for what it then finds, and no
/// Proposal is both cancelled and applied.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_operator_cancel_racing_a_submit_or_an_apply_leaves_one_outcome() {
    for (operation, operator_first) in [
        ("submit", true),
        ("submit", false),
        ("apply", true),
        ("apply", false),
    ] {
        let authority = Authority::start(false, true).await;
        let source = reviewed_source(false, false, false);
        let bindings = authority.registry.clone();
        let (fixture, published) = proposal_activation::start_over_published_package(
            &source,
            claims(),
            move |service| service.with_review_result_source(bindings),
            None,
        )
        .await;
        let id = if operation == "submit" {
            draft(&fixture, "race").await
        } else {
            let id = submitted(&fixture, "race").await;
            approve(&fixture, &authority).await;
            id
        };
        // No profile may start new work, so the operator may end what is open.
        let mut closed = source.clone();
        closed["accessProfiles"]["clerk"]["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("actions");
        let (package, active) = proposal_activation::activate_successor_over_verified_predecessor(
            &fixture,
            &fixture.registry,
            &fixture.identity,
            &published.predecessor(),
            &closed,
        )
        .await;
        let (http, _) =
            active_package_client(&fixture, package.registry(), &active, &authority, claims())
                .await;
        let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
        let get = metadata.value.select_proposal_get("clerk").unwrap();
        let current = http
            .client
            .get_proposal(&get, &id.to_string())
            .await
            .unwrap()
            .value;
        let body = if operation == "submit" {
            json!({})
        } else {
            json!({
                "submissionVersion": current.submission_version(),
                "effectDigest": current.effect_digest().unwrap()
            })
        };
        let prepared = http
            .client
            .prepare_proposal(
                &current,
                operation,
                body,
                &BRegIdempotencyKey::parse(format!("race-{operation}")).unwrap(),
            )
            .unwrap();
        let operator = recovery(&fixture, package.registry(), &active);
        let cancel = operator.cancel_proposal(cancellation(id));
        let command = http.client.execute_proposal(&prepared);
        let (cancelled, commanded) = if operator_first {
            raced(&fixture, id, cancel, command).await
        } else {
            let (commanded, cancelled) = raced(&fixture, id, command, cancel).await;
            (cancelled, commanded)
        };

        let label = format!("{operation}, operator first: {operator_first}");
        let after = proposal_trace(&fixture, id).await;
        let events = lifecycle_events(&fixture, id).await;
        let ends = events
            .iter()
            .filter(|(event, _)| event == "proposal.cancelled" || event == "proposal.applied")
            .count();
        assert_eq!(ends, 1, "{label}: {events:?}");
        let applications: i64 = fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_proposal_applications
                  WHERE proposal_id=$1",
                &[&id],
            )
            .await
            .unwrap()
            .get(0);
        if operation == "apply" && commanded.is_ok() {
            assert_eq!(after["state"], "applied", "{label}");
            assert_eq!(applications, 1, "{label}");
            assert!(
                matches!(
                    cancelled,
                    Err(ReviewRecoveryError::Ineligible {
                        reason: ReviewRecoveryRefusal::AlreadyEnded,
                        ..
                    })
                ),
                "{label}: {cancelled:?}"
            );
        } else {
            // A Submit that came first is ended like any open submission.
            cancelled.unwrap_or_else(|error| panic!("{label}: {error:?}"));
            assert_eq!(after["state"], "cancelled", "{label}");
            assert_eq!(applications, 0, "{label}");
            for review in after["reviews"].as_array().into_iter().flatten() {
                assert_eq!(review[1], true, "{label}: no review stays open: {after}");
            }
        }
        fixture.finish().await;
    }
}

#[tokio::test]
async fn activation_records_one_blocked_event_per_newly_blocked_proposal() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let submitted_id = submitted(&fixture, "blocked-event-submitted").await;
    let draft_id = draft(&fixture, "blocked-event-draft").await;
    let before = [
        proposal_trace(&fixture, submitted_id).await,
        proposal_trace(&fixture, draft_id).await,
    ];
    let (package, active) = activate(&fixture, &source).await;
    let blocked_events = |events: Vec<(String, Value)>| {
        events
            .into_iter()
            .filter(|(event_type, _)| event_type == "proposal.blocked")
            .map(|(_, data)| data)
            .collect::<Vec<_>>()
    };
    assert_eq!(
        proposal_trace(&fixture, draft_id).await["revision"],
        before[1]["revision"],
        "activation never blocks a draft, so its revision stays"
    );
    assert!(
        blocked_events(lifecycle_events(&fixture, draft_id).await).is_empty(),
        "a draft gets no blocked event"
    );
    for ((id, state), before) in [(submitted_id, "submitted")].into_iter().zip(&before) {
        let revision = before["revision"].as_i64().unwrap() + 1;
        let after = proposal_trace(&fixture, id).await;
        assert_eq!(after["revision"], revision, "{state}");
        let events = blocked_events(lifecycle_events(&fixture, id).await);
        assert_eq!(events.len(), 1, "{state}: {events:?}");
        assert_eq!(events[0]["fromState"], state);
        assert_eq!(events[0]["state"], state);
        assert_eq!(events[0]["authorityKind"], "system");
        assert_eq!(events[0]["turn"], "party");
        assert_eq!(events[0]["revision"], revision);
    }

    // A later activation finds the submission blocked already: no event, no
    // revision.
    let mut successor = source.clone();
    for id in ["extra", "later"] {
        successor["recordTypes"]["target"]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({"id":id,"type":"boolean","required":false,"classification":"internal"}));
    }
    let traces = [
        proposal_trace(&fixture, submitted_id).await,
        proposal_trace(&fixture, draft_id).await,
    ];
    proposal_activation::activate_unverified(&fixture, package.registry(), &active, &successor)
        .await;
    assert_eq!(&proposal_trace(&fixture, submitted_id).await, &traces[0]);
    assert_eq!(
        blocked_events(lifecycle_events(&fixture, submitted_id).await).len(),
        1
    );
    assert!(blocked_events(lifecycle_events(&fixture, draft_id).await).is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn retention_list_names_the_block_of_a_current_version_only() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let submitted_id = submitted(&fixture, "retention-list-blocked-submitted").await;
    let draft_id = draft(&fixture, "retention-list-blocked-draft").await;
    let listed = |page: registry_breg::proposal_retention::ProposalRetentionListPage| {
        page.proposals
            .into_iter()
            .map(|item| {
                let json = serde_json::to_value(&item).unwrap();
                assert_eq!(
                    json.get("blockedReason").and_then(Value::as_str),
                    item.blocked_reason.as_deref(),
                    "the JSON names exactly the stored block"
                );
                assert_eq!(
                    item.blocked_detail.as_deref(),
                    item.blocked_reason
                        .as_ref()
                        .map(|_| "predecessor-unverified"),
                    "the list names why the activation blocked it"
                );
                (item.proposal_id.clone(), item.blocked_reason)
            })
            .collect::<std::collections::BTreeMap<_, _>>()
    };
    let before = listed(
        retention(&fixture, &fixture.registry, &fixture.identity)
            .list(Some("correct-name"), None, 100)
            .await
            .unwrap(),
    );
    assert_eq!(before.len(), 2);
    assert!(
        before.values().all(Option::is_none),
        "an unblocked Proposal omits blockedReason: {before:?}"
    );

    let (package, active) = activate(&fixture, &source).await;
    let after = listed(
        retention(&fixture, package.registry(), &active)
            .list(Some("correct-name"), None, 100)
            .await
            .unwrap(),
    );
    assert_eq!(
        after[&submitted_id.to_string()].as_deref(),
        Some("package-changed"),
        "the activation block is listed on the current version"
    );
    assert_eq!(
        after[&draft_id.to_string()],
        None,
        "activation never blocks a draft"
    );
    fixture.finish().await;
}

#[tokio::test]
async fn activation_blocked_resubmit_names_package_change_instead_of_resending() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-resubmit-canary").await;
    send(&fixture, &authority).await;
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_review_submissions SET last_error_code='result-unknown-to-authority' WHERE proposal_id=$1",
        &[&id],
    ).await.unwrap();
    let (package, active) = activate(&fixture, &source).await;
    blocked_refusal(
        recovery(&fixture, package.registry(), &active)
            .resubmit(scope(id))
            .await,
    );
    fixture.finish().await;
}

/// What `plan` answers for activating `package` over `current`.
async fn plan_activation(
    fixture: &client_http::ClientFixture,
    package: &registry_breg::package::VerifiedPackage,
    current: &ExpectedRegistryIdentity,
) -> Result<(), registry_breg::migration::MigrationError> {
    use registry_breg::migration::{
        plan_verified_package, ActivationDeployment, ApplyPrecondition, ApplyRoles, ApplyTimeouts,
        ApplyVerifiedPackageRequest,
    };
    let database = &fixture.database;
    plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        package,
        ActivationDeployment::new("local", "review-upgrade-test", &current.database_id),
        ApplyPrecondition::Successor { current },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(
            std::time::Duration::from_secs(2),
            std::time::Duration::from_secs(10),
        )
        .unwrap(),
    ))
    .await
    .map(|_| ())
}

#[tokio::test]
async fn upgrade_fences_failed_reviews_that_can_be_resubmitted() {
    use registry_breg::{
        migration::MigrationError,
        review_store::{verify_retained_bindings, RetainedReviewBindingError},
    };

    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture(&authority, false).await;
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &relabelled(&source),
    )
    .await;
    let id = submitted(&fixture, "upgrade-failed-review").await;
    let db = &fixture.database.admin;
    let snapshot = || async {
        db.query_one(
            "SELECT to_jsonb(s), to_jsonb(w)
               FROM registry_internal.registry_proposal_review_submissions s
               JOIN registry_internal.registry_proposal_state w USING (action_id, proposal_id)
              WHERE s.proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
    };
    let current = snapshot().await.get::<_, Value>(0)["create_request"].clone();
    let accepted = json!(retained_binding(&fixture, id).await);
    let mut previous = current.clone();
    previous["initiator"] =
        json!({"issuer":"https://previous.example.test","subject":"older-human"});
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    for code in [
        "result-poll-attempts-exhausted",
        "submission-recovery-expired",
        "operator-closed",
    ] {
        let binding = (code != "submission-recovery-expired").then_some(&accepted);
        db.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state='failed',last_error_code=$2,create_request=$3,attempt_count=3,
                    result_poll_attempts=2,accepted_binding=$4
              WHERE proposal_id=$1",
            &[&id, &code, &previous, &binding],
        )
        .await
        .unwrap();
        let before = snapshot().await;
        assert_eq!(
            plan_activation(&fixture, &package, &fixture.identity).await,
            Err(MigrationError::ReviewInitiatorUpgrade),
            "{code}"
        );
        assert_eq!(
            verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
                .await,
            Err(RetainedReviewBindingError::ReviewInitiatorUpgrade),
            "{code}"
        );
        let audit_start = fixture.database.activation_audit_entries().len();
        let ReviewRecoveryError::Ineligible {
            reason,
            state,
            code: stored_code,
        } = operator
            .resubmit(scope(id))
            .await
            .expect_err("the older request cannot be resent")
        else {
            panic!("resubmit must name why recovery is refused");
        };
        assert_eq!(reason.as_str(), "initiator-upgrade");
        assert_eq!(state, "failed");
        assert_eq!(stored_code.as_deref(), Some(code));
        let after = snapshot().await;
        for column in 0..2 {
            assert_eq!(
                after.get::<_, Value>(column),
                before.get::<_, Value>(column)
            );
        }
        let audit = fixture.database.activation_audit_entries();
        let entries = &audit[audit_start..];
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0]["phase"], "request");
        assert_eq!(entries[1]["phase"], "response");
        assert_eq!(entries[1]["record"]["outcome"], "refused");
        assert_eq!(entries[0]["correlation"], entries[1]["correlation"]);
    }

    db.execute(
        "UPDATE registry_internal.registry_proposal_review_submissions
            SET create_request=$2 WHERE proposal_id=$1",
        &[&id, &current],
    )
    .await
    .unwrap();
    plan_activation(&fixture, &package, &fixture.identity)
        .await
        .unwrap();
    assert_eq!(
        operator.resubmit(scope(id)).await.unwrap().state,
        "uncertain"
    );
    let after: Value = snapshot().await.get(0);
    assert_eq!(after["create_request"], current);
    assert_eq!(after["accepted_binding"], accepted);
    assert_eq!(after["attempt_count"], 0);
    assert_eq!(after["result_poll_attempts"], 0);
    assert!(authority.state.creates.lock().unwrap().is_empty());
    fixture.finish().await;
}

async fn previous_named_review(
    fixture: &client_http::ClientFixture,
    id: Uuid,
) -> (Value, registry_review_protocol::ContentDigest) {
    use registry_review_protocol::{canonical_bytes, submission_digest, ContentDigest};

    let mut previous: Value = fixture
        .database
        .admin
        .query_one(
            "SELECT create_request FROM registry_internal.registry_proposal_review_submissions
              WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    previous["initiator"] =
        json!({"issuer":"https://previous.example.test","subject":"previous-reviewer-canary"});
    let request: ReviewCreateRequest = serde_json::from_value(previous.clone()).unwrap();
    assert!(request.check().is_err());
    assert!(submission_digest(PRODUCER, &request.subject.source, &request).is_err());
    let envelope = json!({
        "producer":PRODUCER,
        "sourceNamespace":request.subject.source,
        "request":previous
    });
    let digest = ContentDigest::for_bytes(&canonical_bytes(&envelope).unwrap());
    (previous, digest)
}

#[tokio::test]
async fn upgrade_preserves_terminal_status_for_a_previous_named_initiator() {
    use registry_breg_client::{BRegProposalReviewHandoffState, BRegProposalState};

    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture_with_recovery(&authority, false, true).await;
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &relabelled(&source),
    )
    .await;
    let proposal = submitted_proposal(&fixture, "retained-review-status").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    let db = &fixture.database.admin;

    let mut accepted = retained_binding(&fixture, id).await;
    accept(&fixture, id, &accepted).await;
    let mut decision = result(&accepted, Uuid::new_v4(), ReviewResultStatus::Rejected);
    decision.outcome = Some("rejected".to_owned());
    {
        let mut client = fixture.pool.get_for_test().await.unwrap();
        let tx = client.transaction().await.unwrap();
        reconcile_result(&tx, AUTHORITY, &accepted, &decision, &fixture.mutations)
            .await
            .unwrap();
        tx.commit().await.unwrap();
    }

    // Keep a complete predecessor closure with the previous wire shape and
    // digest in the retained rows, including the provider's recorded result.
    let (previous, digest) = previous_named_review(&fixture, id).await;
    accepted.submission_digest = digest.clone();
    decision.submission_digest = digest;
    let updated = db
        .execute(
            "WITH retained AS (
                UPDATE registry_internal.registry_proposal_review_submissions
                   SET create_request=$2,expected_submission_digest=$3,accepted_binding=$4
                 WHERE proposal_id=$1 RETURNING action_id,proposal_id,submission_version
            )
            UPDATE registry_internal.registry_proposal_review_results r SET result=$5
              FROM retained s
             WHERE (r.action_id,r.proposal_id,r.submission_version)=
                   (s.action_id,s.proposal_id,s.submission_version)",
            &[
                &id,
                &previous,
                &accepted.submission_digest.as_str(),
                &json!(accepted),
                &json!(decision),
            ],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);

    plan_activation(&fixture, &package, &fixture.identity)
        .await
        .unwrap();
    let (package, active) = activate(&fixture, &source).await;
    let (http, _) =
        active_package_client(&fixture, package.registry(), &active, &authority, claims()).await;
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let terminal = http
        .client
        .get_proposal(&get, proposal.id())
        .await
        .unwrap()
        .value;
    assert_eq!(terminal.state(), BRegProposalState::Rejected);
    assert!(terminal.link("reviewContext").is_none());
    assert!(terminal.link("reviewStatus").is_some());
    let status = http
        .client
        .read_proposal_review_status(&terminal)
        .await
        .unwrap()
        .value;
    assert_eq!(status.request_id, Some(accepted.request_id.to_string()));
    assert_eq!(
        status.handoff.as_ref().unwrap().state,
        BRegProposalReviewHandoffState::Accepted
    );
    assert!(!status.reviewable);
    assert!(status.context.fields.is_none());
    assert!(!json!(status)
        .to_string()
        .contains("previous-reviewer-canary"));
    let retained = status.result.unwrap();
    assert_eq!(retained.state, "rejected");
    assert_eq!(retained.result_id, Some(decision.result_id.to_string()));
    assert_eq!(authority.state.requests.load(Ordering::SeqCst), 0);
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn upgrade_preserves_owner_status_after_a_previous_review_was_refused() {
    use registry_breg::review_store::verify_retained_bindings;
    use registry_breg_client::{
        BRegProposalReviewHandoffReason, BRegProposalReviewHandoffState, BRegProposalState,
    };

    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture_with_recovery(&authority, false, true).await;
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &relabelled(&source),
    )
    .await;
    let proposal = submitted_proposal(&fixture, "retained-refused-review").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    let (previous, digest) = previous_named_review(&fixture, id).await;
    let updated = fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET create_request=$2,expected_submission_digest=$3,state='failed',attempt_count=1,
                    last_error_code='remote-refused',refusal_code='review.refused'
              WHERE proposal_id=$1",
            &[&id, &previous, &digest.as_str()],
        )
        .await
        .unwrap();
    assert_eq!(updated, 1);

    plan_activation(&fixture, &package, &fixture.identity)
        .await
        .unwrap();
    verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
        .await
        .unwrap();
    let ReviewRecoveryError::Ineligible {
        reason,
        state,
        code,
    } = recovery(&fixture, &fixture.registry, &fixture.identity)
        .resubmit(scope(id))
        .await
        .expect_err("a provider refusal ends this review submission")
    else {
        panic!("resubmit must preserve the existing failure reason");
    };
    assert_eq!(reason.as_str(), "submission-state");
    assert_eq!(state, "failed");
    assert_eq!(code.as_deref(), Some("remote-refused"));

    let client = &fixture.http.client;
    let submitted = client.read_proposal(&proposal).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    assert_eq!(submitted.blocked_reason(), None);
    assert!(submitted.link("reviewStatus").is_some());
    let status = client
        .read_proposal_review_status(&submitted)
        .await
        .unwrap()
        .value;
    let handoff = status.handoff.as_ref().unwrap();
    assert_eq!(handoff.state, BRegProposalReviewHandoffState::Failed);
    assert_eq!(
        handoff.reason,
        Some(BRegProposalReviewHandoffReason::RemoteRefused)
    );
    assert!(status.request_id.is_none());
    assert!(status.progress_code.is_none());
    assert!(status.context.fields.is_none());
    assert!(status.context.asks.is_empty());
    let local = json!(status);
    assert!(!local.to_string().contains("previous-reviewer-canary"));
    let progress = client
        .read_proposal_review_status_with_progress(&submitted)
        .await
        .unwrap();
    assert_eq!(json!(progress.value), local);
    assert!(progress.metadata.etag().is_none());
    assert_eq!(authority.state.requests.load(Ordering::SeqCst), 0);

    let current = submitted_proposal(&fixture, "current-review-progress").await;
    send(&fixture, &authority).await;
    let current = client.read_proposal(&current).await.unwrap().value;
    let progress = client
        .read_proposal_review_status_with_progress(&current)
        .await
        .unwrap();
    assert_eq!(
        progress.value.handoff.unwrap().state,
        BRegProposalReviewHandoffState::Accepted
    );
    assert_eq!(
        progress.value.progress_code.unwrap().as_str(),
        "institution-check"
    );
    assert_eq!(authority.state.requests.load(Ordering::SeqCst), 2);

    let other = fixture.client_for(claims_for("other-author-canary")).await;
    let denied = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{}/review-status?accessProfile=clerk&include=progress",
            other.base_url,
            current.id()
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::NOT_FOUND);
    assert_eq!(authority.state.requests.load(Ordering::SeqCst), 2);
    drop(other);
    fixture.finish().await;
}

#[tokio::test]
async fn upgrade_dispatches_previous_review_cancellation_after_owner_withdrawal() {
    previous_accepted_review_cancellation(true).await;
}

#[tokio::test]
async fn upgrade_dispatches_previous_review_cancellation_after_incompatible_activation() {
    previous_accepted_review_cancellation(false).await;
}

async fn previous_accepted_review_cancellation(withdraw_by_owner: bool) {
    use registry_breg::{
        migration::MigrationError,
        proposal_retention::ProposalDetailErasureScope,
        review_store::{verify_retained_bindings, RetainedReviewBindingError},
    };
    use registry_breg_client::BRegProposalState;

    let authority =
        Authority::start_with_results(false, true, [ResultReply::Pending, ResultReply::Unknown])
            .await;
    let (fixture, mut successor) = reviewed_fixture_with_recovery(&authority, true, true).await;
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &relabelled(&successor),
    )
    .await;
    let proposal = submitted_proposal(&fixture, "retained-review-cancellation").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    send(&fixture, &authority).await;
    let mut accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    assert_eq!(job(&fixture, id).await["binding"], json!(accepted));

    assert!(run_review_authority_once_for_test(
        &fixture.pool,
        &authority.registry,
        &fixture.mutations
    )
    .await
    .unwrap());
    assert_eq!(
        job(&fixture, id).await["error"],
        "result-unknown-to-authority"
    );
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    assert_eq!(
        operator.resubmit(scope(id)).await.unwrap().state,
        "uncertain"
    );
    authority.state.refuse_create.store(true, Ordering::SeqCst);
    send(&fixture, &authority).await;
    let refused = job(&fixture, id).await;
    assert_eq!(refused["state"], "failed");
    assert_eq!(refused["error"], "remote-refused");
    assert_eq!(refused["binding"], json!(accepted));
    let creates = authority.state.creates.lock().unwrap().clone();
    assert_eq!(creates.len(), 2);
    assert_eq!(creates[0], creates[1]);

    // Represent the same accepted and refused round as retained by the predecessor.
    let (previous, digest) = previous_named_review(&fixture, id).await;
    accepted.submission_digest = digest;
    let db = &fixture.database.admin;
    assert_eq!(
        db.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET create_request=$2,expected_submission_digest=$3,accepted_binding=$4
              WHERE proposal_id=$1",
            &[
                &id,
                &previous,
                &accepted.submission_digest.as_str(),
                &json!(accepted),
            ],
        )
        .await
        .unwrap(),
        1
    );
    *authority.state.accepted.lock().unwrap() = Some(accepted.clone());

    plan_activation(&fixture, &package, &fixture.identity)
        .await
        .unwrap();
    let ReviewRecoveryError::Ineligible {
        reason,
        state,
        code,
    } = operator.resubmit(scope(id)).await.unwrap_err()
    else {
        panic!("a provider refusal ends submission recovery even with a retained acceptance");
    };
    assert_eq!(reason.as_str(), "submission-state");
    assert_eq!(state, "failed");
    assert_eq!(code.as_deref(), Some("remote-refused"));

    if withdraw_by_owner {
        let client = &fixture.http.client;
        let refused = client.read_proposal(&proposal).await.unwrap().value;
        let cancel = client
            .prepare_proposal(
                &refused,
                "cancel",
                json!({}),
                &BRegIdempotencyKey::parse("withdraw-retained-review").unwrap(),
            )
            .unwrap();
        let cancelled = client.execute_proposal(&cancel).await.unwrap().value;
        assert_eq!(cancelled.state(), BRegProposalState::Cancelled);
        assert_eq!(job(&fixture, id).await["state"], "cancelling");
        assert!(
            proposal_trace(&fixture, id).await["reviews"][0][1] == true,
            "Cancel withdraws the Review only while leaving Submitted"
        );
        plan_activation(&fixture, &package, &fixture.identity)
            .await
            .expect("an owner withdrawal leaves only the retained cancellation to dispatch");
    }

    successor["actions"]["correct-name"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}));
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    successor["actions"]["correct-name"]["execution"]["proposal"]["retention"] =
        json!({"mode":"operator-erase"});
    let (package, active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await;
    let cancelling = job(&fixture, id).await;
    assert_eq!(cancelling["state"], "cancelling");
    assert_eq!(cancelling["binding"], json!(accepted));
    verify_retained_bindings(&fixture.pool, package.registry(), Some(&authority.registry))
        .await
        .expect("startup admits the exact retained cancellation after activation");

    if withdraw_by_owner {
        let next = proposal_activation::verified_successor(
            &fixture,
            package.registry(),
            &active,
            &relabelled(&successor),
        )
        .await;
        // A retained JSON object alone is insufficient to resolve the acceptance.
        db.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET accepted_binding='{}'::jsonb WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
        assert_eq!(
            plan_activation(&fixture, &next, &active).await,
            Err(MigrationError::ReviewInitiatorUpgrade)
        );
        assert_eq!(
            verify_retained_bindings(&fixture.pool, package.registry(), Some(&authority.registry))
                .await,
            Err(RetainedReviewBindingError::ReviewInitiatorUpgrade)
        );
        db.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET accepted_binding=$2 WHERE proposal_id=$1",
            &[&id, &json!(accepted)],
        )
        .await
        .unwrap();
        assert_eq!(job(&fixture, id).await, cancelling);

        let erased = retention(&fixture, package.registry(), &active)
            .erase(ProposalDetailErasureScope {
                action_id: "correct-name",
                proposal_id: id,
                submission_version: 1,
            })
            .await
            .unwrap();
        assert_eq!(erased.erasure.proposal_snapshots, 1);
        assert_eq!(erased.erasure.review_accepted_bindings, 0);
        verify_retained_bindings(&fixture.pool, package.registry(), Some(&authority.registry))
            .await
            .expect("detail erasure preserves the exact retained cancellation");
    }

    let ReviewRecoveryError::Ineligible { reason, .. } =
        recovery(&fixture, package.registry(), &active)
            .resubmit(scope(id))
            .await
            .unwrap_err()
    else {
        panic!("withdrawn work cannot return to submission");
    };
    let expected_refusal = if withdraw_by_owner {
        "withdrawn"
    } else {
        "package-changed"
    };
    assert_eq!(reason.as_str(), expected_refusal);
    let (http, mutations) =
        active_package_client(&fixture, package.registry(), &active, &authority, claims()).await;
    let requests = authority.state.requests.load(Ordering::SeqCst);
    assert_eq!(
        requests, 3,
        "only the original create, poll and recovery ran"
    );
    assert!(
        run_review_authority_once_for_test(&fixture.pool, &authority.registry, &mutations)
            .await
            .unwrap()
    );
    assert_eq!(
        authority.state.requests.load(Ordering::SeqCst),
        requests + 1
    );
    let cancellations = authority.state.cancellations.lock().unwrap().clone();
    assert_eq!(cancellations.len(), 1);
    assert_eq!(cancellations[0].0, accepted.request_id);
    // An activation that changed the Action names that cause under its own key.
    let (expected_key, expected_reason) = if withdraw_by_owner {
        (
            format!("{}-cancel", creates[0].0),
            registry_breg::review_store::WITHDRAWN_CANCELLATION_REASON,
        )
    } else {
        (
            format!("{}-cancel-package-changed", creates[0].0),
            registry_breg::review_store::PACKAGE_CHANGED_CANCELLATION_REASON,
        )
    };
    assert_eq!(cancellations[0].1, expected_key);
    assert_eq!(cancellations[0].2.reason, expected_reason);
    assert_eq!(cancellations[0].2.subject, accepted.subject);
    assert_eq!(*authority.state.creates.lock().unwrap(), creates);

    let cancelled = job(&fixture, id).await;
    assert_eq!(cancelled["state"], "cancelled");
    assert_eq!(cancelled["binding"], json!(accepted));
    let terminal = db
        .query_one(
            "SELECT s.create_request,r.result
               FROM registry_internal.registry_proposal_review_results r
               JOIN registry_internal.registry_proposal_review_submissions s
               USING (action_id,proposal_id,submission_version)
              WHERE r.proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    assert_eq!(terminal.get::<_, Value>(0), previous);
    let terminal: ReviewResult = serde_json::from_value(terminal.get(1)).unwrap();
    assert_eq!(terminal.status, ReviewResultStatus::Cancelled);
    assert_eq!(terminal.request_id, accepted.request_id);
    assert_eq!(terminal.subject, accepted.subject);
    assert_eq!(terminal.policy, accepted.policy);
    assert_eq!(terminal.submission_digest, accepted.submission_digest);
    assert!(application_jobs(&fixture, id).await.is_empty());
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn upgrade_allows_failed_reviews_that_cannot_be_resubmitted() {
    use registry_breg::review_store::verify_retained_bindings;

    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture(&authority, false).await;
    let package = proposal_activation::verified_successor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &relabelled(&source),
    )
    .await;
    let proposal = submitted_proposal(&fixture, "upgrade-terminal-review").await;
    let id = Uuid::parse_str(proposal.id()).unwrap();
    let db = &fixture.database.admin;
    db.execute(
        "UPDATE registry_internal.registry_proposal_review_submissions
            SET state='failed',create_request=create_request || $2::jsonb,
                producer_id='previous-producer'
          WHERE proposal_id=$1",
        &[&id, &json!({"initiator":{"issuer":"https://previous.example.test","subject":"older-human"}})],
    )
    .await
    .unwrap();
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    for (state, version, withdrawn, blocked, code, reason) in [
        (
            "submitted",
            1_i64,
            false,
            None,
            "remote-refused",
            "submission-state",
        ),
        ("submitted", 1, true, None, "operator-closed", "withdrawn"),
        (
            "submitted",
            1,
            false,
            Some("package-changed"),
            "operator-closed",
            "package-changed",
        ),
        (
            "submitted",
            2,
            false,
            None,
            "operator-closed",
            "proposal-not-submitted",
        ),
        (
            "cancelled",
            1,
            false,
            None,
            "operator-closed",
            "proposal-not-submitted",
        ),
    ] {
        db.execute(
            "UPDATE registry_internal.registry_proposal_state
                SET state=$2,submission_version=$3,blocked_reason=$4 WHERE proposal_id=$1",
            &[&id, &state, &version, &blocked],
        )
        .await
        .unwrap();
        db.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET withdrawn=$2,last_error_code=$3 WHERE proposal_id=$1",
            &[&id, &withdrawn, &code],
        )
        .await
        .unwrap();
        plan_activation(&fixture, &package, &fixture.identity)
            .await
            .unwrap();
        verify_retained_bindings(&fixture.pool, &fixture.registry, Some(&authority.registry))
            .await
            .unwrap();
        let ReviewRecoveryError::Ineligible { reason: actual, .. } = operator
            .resubmit(scope(id))
            .await
            .expect_err("this review is not eligible")
        else {
            panic!("resubmit must preserve the existing refusal");
        };
        assert_eq!(actual.as_str(), reason);
    }
    let terminal = fixture
        .http
        .client
        .read_proposal(&proposal)
        .await
        .unwrap()
        .value;
    assert_eq!(
        terminal.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );

    db.execute(
        "UPDATE registry_internal.registry_proposal_state SET state='submitted' WHERE proposal_id=$1",
        &[&id],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO registry_internal.registry_proposal_review_results
            (action_id, proposal_id, submission_version, authority, result_id, result, status,
             completed_at, available_until)
         SELECT action_id, proposal_id, submission_version, authority, $2, '{}'::jsonb, 'approved',
                transaction_timestamp(), transaction_timestamp()+interval '1 day'
           FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1",
        &[&id, &Uuid::new_v4()],
    )
    .await
    .unwrap();
    plan_activation(&fixture, &package, &fixture.identity)
        .await
        .unwrap();
    let ReviewRecoveryError::Ineligible { reason, .. } = operator
        .resubmit(scope(id))
        .await
        .expect_err("the completed review cannot be resent")
    else {
        panic!("resubmit must preserve the recorded-result refusal");
    };
    assert_eq!(reason.as_str(), "result-recorded");
    fixture.finish().await;
}

#[tokio::test]
async fn activation_fences_inflight_submission_and_recovers_only_to_cancel() {
    let authority = Authority::start(true, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "activation-inflight-canary").await;
    let submit = || {
        let pool = fixture.pool.clone();
        let review = authority.client.clone();
        let mutations = fixture.mutations.clone();
        tokio::spawn(async move {
            run_one_submission(
                &pool,
                AUTHORITY,
                &review,
                "producer",
                &BearerToken::new(OUTGOING_TOKEN).unwrap(),
                30,
                &mutations,
            )
            .await
        })
    };
    let first = submit();
    authority.state.gates[0].reached().await;
    let _ = activate(&fixture, &source).await;
    authority.state.gates[0].release.notify_one();
    let first = tokio::time::timeout(Duration::from_secs(5), first)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(first, Err(MutationError::PreconditionFailed)),
        "activation fences a late acceptance"
    );
    assert_eq!(job(&fixture, id).await["state"], "uncertain");
    let recovery = submit();
    authority.state.gates[1].reached().await;
    authority.state.gates[1].release.notify_one();
    assert!(tokio::time::timeout(Duration::from_secs(5), recovery)
        .await
        .unwrap()
        .unwrap()
        .unwrap());
    assert_eq!(job(&fixture, id).await["state"], "cancelling");
    {
        let creates = authority.state.creates.lock().unwrap();
        assert_eq!(creates.len(), 2);
        assert_eq!(
            creates[0], creates[1],
            "recovery keeps the exact request and idempotency key"
        );
    }
    assert!(run_one_cancellation(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &fixture.mutations
    )
    .await
    .unwrap());
    assert_eq!(job(&fixture, id).await["state"], "cancelled");
    assert!(application_jobs(&fixture, id).await.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn rollback_cannot_resubmit_a_review_failed_before_activation() {
    failed_review_stays_withdrawn_after_rollback(true).await;
}

#[tokio::test]
async fn rollback_cannot_resubmit_an_unaccepted_failed_review() {
    failed_review_stays_withdrawn_after_rollback(false).await;
}

async fn failed_review_stays_withdrawn_after_rollback(accepted: bool) {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "rollback-failed-review-canary").await;
    if accepted {
        send(&fixture, &authority).await;
        let closed = recovery(&fixture, &fixture.registry, &fixture.identity)
            .close(scope(id))
            .await
            .unwrap();
        assert_eq!(closed.state, "failed");
        assert_eq!(closed.code, Some("operator-closed"));
    } else {
        fixture.database.admin.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions SET state='failed',last_error_code='submission-recovery-expired' WHERE proposal_id=$1",
            &[&id],
        ).await.unwrap();
    }
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}),
    );
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    let (package, active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await;
    let (rollback, rolled_back) =
        proposal_activation::activate_unverified(&fixture, package.registry(), &active, &source)
            .await;
    let row = fixture.database.admin.query_one(
        "SELECT blocked_reason FROM registry_internal.registry_proposal_state WHERE proposal_id=$1", &[&id],
    ).await.unwrap();
    assert_eq!(
        row.get::<_, Option<String>>(0).as_deref(),
        Some("package-changed"),
        "restoring the Action leaves the package block in place"
    );
    let refusal = recovery(&fixture, rollback.registry(), &rolled_back)
        .resubmit(scope(id))
        .await
        .expect_err("activation permanently withdraws this round");
    assert!(matches!(
        refusal,
        ReviewRecoveryError::Ineligible {
            reason: registry_breg::review_recovery::ReviewRecoveryRefusal::PackageChanged,
            ..
        }
    ));
    assert_eq!(
        job(&fixture, id).await["state"],
        if accepted { "cancelling" } else { "failed" }
    );
    assert!(application_jobs(&fixture, id).await.is_empty());
    assert_eq!(
        authority.state.creates.lock().unwrap().len(),
        usize::from(accepted)
    );
    fixture.finish().await;
}

async fn cancelled_blocked_recovery_reports_withdrawal(retry_application: bool) {
    let authority = Authority::start(false, true).await;
    let (fixture, _) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "cancel-blocked-recovery-canary").await;
    approve(&fixture, &authority).await;
    let http = &fixture.http;
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let proposal = http
        .client
        .get_proposal(&get, &id.to_string())
        .await
        .unwrap()
        .value;
    let cancel = http
        .client
        .prepare_proposal(
            &proposal,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse("cancel-blocked-canary").unwrap(),
        )
        .unwrap();
    // Isolate the terminal recovery diagnosis: native activation tests above
    // prove how this block is installed. Cancel itself goes through the real API.
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_state SET blocked_reason='package-changed' WHERE proposal_id=$1", &[&id],
    ).await.unwrap();
    let cancelled = http.client.execute_proposal(&cancel).await.unwrap().value;
    assert_eq!(
        cancelled.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );
    let row = fixture.database.admin.query_one(
        "SELECT state,blocked_reason FROM registry_internal.registry_proposal_state WHERE proposal_id=$1", &[&id],
    ).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "cancelled");
    assert_eq!(
        row.get::<_, Option<String>>(1).as_deref(),
        Some("package-changed")
    );
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    let outcome = if retry_application {
        operator.retry_application(scope(id)).await
    } else {
        operator.resubmit(scope(id)).await
    };
    let ReviewRecoveryError::Ineligible { reason, .. } = outcome.unwrap_err() else {
        panic!("cancelled work must remain ineligible");
    };
    assert_eq!(
        reason.as_str(),
        "withdrawn",
        "terminal work must not be told to Rebase or Cancel again"
    );
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    fixture.finish().await;
}

#[tokio::test]
async fn cancelled_blocked_resubmit_reports_withdrawal() {
    cancelled_blocked_recovery_reports_withdrawal(false).await;
}

#[tokio::test]
async fn cancelled_blocked_application_retry_reports_withdrawal() {
    cancelled_blocked_recovery_reports_withdrawal(true).await;
}

async fn active_package_client(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
    caller: VerifiedRequestClaims,
) -> (client_http::ClientHttp, Arc<PostgresRecordMutationService>) {
    let (service, mutations) = active_package_service(fixture, registry, identity, authority);
    let http = client_http::ClientHttp::start(registry_breg::api::router(service), caller).await;
    (http, mutations)
}

fn active_package_service(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
) -> (
    Arc<registry_breg::api::HttpService>,
    Arc<PostgresRecordMutationService>,
) {
    use registry_breg::api::{HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture};
    struct Ready;
    impl ReadinessProbe for Ready {
        fn is_ready(&self) -> ServiceFuture<'_, bool> {
            Box::pin(async { true })
        }
    }
    let registry = Arc::new(registry.clone());
    let lock = RegistryLockKey::derive(registry.registry_id()).unwrap();
    let audit = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    )
    .0;
    let cursors = Arc::new(
        registry_breg::cursor::CursorCodec::new(
            Zeroizing::new(vec![0x62; 32]),
            Duration::from_secs(300),
        )
        .unwrap(),
    );
    let records = registry_breg::postgres::PostgresRecordReadService::new(
        fixture.pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    );
    let mutations = Arc::new(
        PostgresRecordMutationService::new(
            fixture.pool.clone(),
            registry.clone(),
            identity.clone(),
            "client-capability-test",
            lock,
            Duration::from_secs(2),
            audit,
        )
        .with_review_result_source(authority.registry.clone()),
    );
    let service = HttpService::new(
        registry,
        ReadRuntimeIdentity {
            package_revision: identity.activation_id.clone(),
            schema_fingerprint: identity.schema_fingerprint.clone(),
        },
        Arc::new(records),
        Arc::new(Ready),
        cursors,
    )
    .with_postgres_mutations(mutations.clone());
    (Arc::new(service), mutations)
}

async fn activated_automatic_proposal_preserves_requester_recovery(rollback: bool, rebase: bool) {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = automatic_fixture(&authority).await;
    let id = submitted(&fixture, "closed-application-projection-canary").await;
    approve(&fixture, &authority).await;
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}),
    );
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    let (mut package, mut active) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &successor,
    )
    .await;
    if rollback {
        (package, active) = proposal_activation::activate_unverified(
            &fixture,
            package.registry(),
            &active,
            &source,
        )
        .await;
        assert_eq!(
            package.registry().actions().actions[0].definition_revision,
            fixture.registry.actions().actions[0].definition_revision
        );
    }
    let (http, mutations) =
        active_package_client(&fixture, package.registry(), &active, &authority, claims()).await;
    let metadata = http.client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let proposal = http
        .client
        .get_proposal(&get, &id.to_string())
        .await
        .expect("authorized Get must preserve requester recovery after activation closes the job")
        .value;
    assert_eq!(
        proposal.state(),
        registry_breg_client::BRegProposalState::Submitted
    );
    assert_eq!(
        proposal.blocked_reason(),
        Some("package-changed"),
        "a rollback leaves the package block in place"
    );
    let status = serde_json::to_value(proposal.application_status().unwrap()).unwrap();
    assert_eq!(status["state"], "blocked");
    assert_eq!(status["reason"], "package-changed");
    assert_eq!(status["recovery"], "rebase");
    assert_eq!(status["automaticRetry"]["scheduled"], false);
    assert!(
        proposal
            .link("rebase")
            .unwrap()
            .availability()
            .unwrap()
            .available
    );
    assert!(
        proposal
            .link("cancel")
            .unwrap()
            .availability()
            .unwrap()
            .available
    );
    let retained = activation_work_snapshot(&fixture.database.admin).await;
    assert!(!mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    assert_eq!(
        activation_work_snapshot(&fixture.database.admin).await,
        retained,
        "observing or running the executor cannot revive closed work after activation or rollback"
    );
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    assert_eq!(retained["reviews"][0]["withdrawn"], true);
    assert!(retained["jobs"][0]["claim_token"].is_null());

    // A readable closure still requires the exact retained application binding.
    for (column, bad) in [
        ("proposal_digest", format!("sha256:{}", "a".repeat(64))),
        (
            "system_grant_revision",
            format!("sha256:{}", "b".repeat(64)),
        ),
        ("executor", "other-executor-canary".to_owned()),
    ] {
        let original: String = fixture.database.admin.query_one(
            "SELECT to_jsonb(j)->>$2 FROM registry_internal.registry_proposal_application_jobs j WHERE proposal_id=$1",
            &[&id, &column],
        ).await.unwrap().get(0);
        fixture.database.admin.execute(
            &format!("UPDATE registry_internal.registry_proposal_application_jobs SET {column}=$2 WHERE proposal_id=$1"),
            &[&id, &bad],
        ).await.unwrap();
        assert!(
            matches!(
                http.client.get_proposal(&get, &id.to_string()).await,
                Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
            ),
            "{column}"
        );
        fixture.database.admin.execute(
            &format!("UPDATE registry_internal.registry_proposal_application_jobs SET {column}=$2 WHERE proposal_id=$1"),
            &[&id, &original],
        ).await.unwrap();
    }
    // A different terminal job state is still inconsistent with a submitted Proposal.
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_application_jobs SET state='applied',application_id=$2 WHERE proposal_id=$1",
        &[&id, &Uuid::new_v4()],
    ).await.unwrap();
    assert!(matches!(
        http.client.get_proposal(&get, &id.to_string()).await,
        Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
    ));
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_application_jobs SET state='cancelled',application_id=NULL WHERE proposal_id=$1", &[&id],
    ).await.unwrap();
    for (subject, jurisdiction) in [
        ("other-author-canary", "zone-a"),
        ("author-canary", "zone-b"),
    ] {
        let caller = VerifiedRequestClaims::authenticated(
            "sub",
            subject,
            BTreeSet::from(["proposal:manage".into()]),
            Some("registry-administration".into()),
            BTreeMap::from([(
                "jurisdiction".into(),
                VerifiedClaimValue::direct_string(jurisdiction).unwrap(),
            )]),
        )
        .unwrap();
        let (other, _) =
            active_package_client(&fixture, package.registry(), &active, &authority, caller).await;
        let metadata = other.client.registry_contract(Some("clerk")).await.unwrap();
        let get = metadata.value.select_proposal_get("clerk").unwrap();
        assert!(matches!(
            other.client.get_proposal(&get, &id.to_string()).await,
            Err(registry_breg_client::BaseRegistryClientError::Problem { status: 404, .. })
        ));
    }
    let proposal = http
        .client
        .get_proposal(&get, &id.to_string())
        .await
        .unwrap()
        .value;
    if rebase {
        let prepared = http
            .client
            .prepare_proposal(
                &proposal,
                "rebase",
                json!({"input":proposal.input().unwrap()}),
                &BRegIdempotencyKey::parse("rebase-closed-application-canary").unwrap(),
            )
            .unwrap();
        let draft = http.client.execute_proposal(&prepared).await.unwrap().value;
        assert_eq!(
            draft.state(),
            registry_breg_client::BRegProposalState::Draft
        );
        let submit = http
            .client
            .prepare_proposal(
                &draft,
                "submit",
                json!({}),
                &BRegIdempotencyKey::parse("submit-rebased-application-canary").unwrap(),
            )
            .unwrap();
        let current = http.client.execute_proposal(&submit).await.unwrap().value;
        assert_eq!(current.submission_version(), 2);
        let rounds = fixture
            .database
            .admin
            .query(
                "SELECT submission_version,state,withdrawn,accepted_binding IS NULL
             FROM registry_internal.registry_proposal_review_submissions
             WHERE proposal_id=$1 ORDER BY submission_version",
                &[&id],
            )
            .await
            .unwrap();
        assert_eq!(rounds.len(), 2);
        assert!(rounds[0].get::<_, bool>(2), "the old round stays withdrawn");
        assert_eq!(rounds[1].get::<_, i64>(0), 2);
        assert_eq!(rounds[1].get::<_, String>(1), "pending");
        assert!(!rounds[1].get::<_, bool>(2));
        assert!(
            rounds[1].get::<_, bool>(3),
            "fresh Review cannot inherit old acceptance"
        );
        assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
        assert!(!mutations
            .run_automatic_proposal_once_for_test()
            .await
            .unwrap());
        drop(mutations);
        drop(http);
        fixture.finish().await;
        return;
    }
    let cancel = http
        .client
        .prepare_proposal(
            &proposal,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse("cancel-closed-application-canary").unwrap(),
        )
        .unwrap();
    let cancelled = http.client.execute_proposal(&cancel).await.unwrap().value;
    assert_eq!(
        cancelled.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );
    let operator = recovery(&fixture, package.registry(), &active);
    for outcome in [
        operator.resubmit(scope(id)).await,
        operator.retry_application(scope(id)).await,
    ] {
        let ReviewRecoveryError::Ineligible { reason, .. } = outcome.unwrap_err() else {
            panic!("cancelled work must remain ineligible");
        };
        assert_eq!(reason.as_str(), "withdrawn");
    }
    assert_eq!(application_jobs(&fixture, id).await, ["cancelled"]);
    drop(mutations);
    drop(http);
    fixture.finish().await;
}

#[tokio::test]
async fn activation_closed_application_remains_readable_and_cancellable() {
    activated_automatic_proposal_preserves_requester_recovery(false, false).await;
}

#[tokio::test]
async fn rollback_closed_application_remains_readable_without_reviving_work() {
    activated_automatic_proposal_preserves_requester_recovery(true, false).await;
}

#[tokio::test]
async fn activation_closed_application_rebases_to_fresh_review_without_reviving_old_job() {
    activated_automatic_proposal_preserves_requester_recovery(false, true).await;
}

async fn activation_work_snapshot(client: &impl tokio_postgres::GenericClient) -> Value {
    client.query_one(
        "SELECT jsonb_build_object(
            'proposals',(SELECT jsonb_agg(to_jsonb(p) ORDER BY proposal_id) FROM registry_internal.registry_proposal_state p),
            'reviews',(SELECT jsonb_agg(to_jsonb(s) ORDER BY proposal_id,submission_version) FROM registry_internal.registry_proposal_review_submissions s),
            'jobs',(SELECT jsonb_agg(to_jsonb(j) ORDER BY proposal_id,submission_version) FROM registry_internal.registry_proposal_application_jobs j))",
        &[],
    ).await.unwrap().get(0)
}

async fn activation_statement_counts(extra_pending: usize) -> Vec<(String, i64)> {
    let authority = Authority::start_with_results(false, true, [ResultReply::Approved; 2]).await;
    let (fixture, source) = reviewed_fixture_options(&authority, true, false, true).await;
    // A competing, approved application changes the frozen target through the
    // public workflow before the older submission reaches its executor.
    let versioned_proposal = submitted_proposal(&fixture, "batch-versioned-canary").await;
    let client = &fixture.http.client;
    let metadata = client.registry_contract(Some("clerk")).await.unwrap().value;
    let action = metadata.select_action("competing-name", "clerk").unwrap();
    let mut input = versioned_proposal.input().unwrap().clone();
    input.insert("value".into(), json!("Competing"));
    let competing = client
        .start_proposal(
            &action,
            &BRegActionInvocationRequest::new(&action, input, None).unwrap(),
            &BRegIdempotencyKey::parse("batch-competing-start").unwrap(),
        )
        .await
        .unwrap()
        .value;
    let competing = client
        .execute_proposal(
            &client
                .prepare_proposal(
                    &competing,
                    "submit",
                    json!({}),
                    &BRegIdempotencyKey::parse("batch-competing-submit").unwrap(),
                )
                .unwrap(),
        )
        .await
        .unwrap()
        .value;
    let applied = client.execute_proposal(&client.prepare_proposal(&competing,"apply",
        json!({"submissionVersion":competing.submission_version(),"effectDigest":competing.effect_digest().unwrap()}),
        &BRegIdempotencyKey::parse("batch-competing-apply").unwrap()).unwrap()).await.unwrap().value;
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    let versioned = Uuid::parse_str(versioned_proposal.id()).unwrap();
    let accepted = retained_binding(&fixture, versioned).await;
    accept(&fixture, versioned, &accepted).await;
    *authority.state.accepted.lock().unwrap() = Some(accepted.clone());
    reconcile_with_result_id(&fixture, &accepted, authority.state.result_id).await;
    assert!(fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap());
    let blocked = client
        .read_proposal(&versioned_proposal)
        .await
        .unwrap()
        .value;
    assert_eq!(
        blocked.status(),
        Some(registry_breg_client::BRegProposalStatus::AwaitingParty),
        "application observation: {}",
        serde_json::to_value(&blocked).unwrap()["applicationStatus"]
    );
    assert_eq!(
        serde_json::to_value(&blocked).unwrap()["applicationStatus"]["recovery"],
        "rebase"
    );
    // Bound and unbound rounds exercise the same cases as ordinary withdrawal.
    // The counters are fixture-only; the native activation tests above separately
    // exercise the closed-catalog gate that intentionally refuses these triggers.
    let mut cases = vec![
        ("pending", false, false, 0, "cancelled", 0),
        ("submitting", false, false, 2, "uncertain", 2),
        ("uncertain", false, false, 3, "uncertain", 3),
        ("accepted", true, false, 4, "cancelling", 0),
        ("cancelling", true, true, 5, "cancelling", 5),
        ("failed", true, false, 6, "cancelling", 0),
        ("failed", false, false, 6, "failed", 6),
        ("failed", true, true, 7, "failed", 7),
        ("cancelled", true, true, 8, "cancelled", 8),
    ];
    cases.extend((0..extra_pending).map(|_| ("pending", false, false, 0, "cancelled", 0)));
    let mut ids = Vec::new();
    for (index, (state, bound, withdrawn, attempts, _, _)) in cases.iter().enumerate() {
        let id = submitted(&fixture, &format!("batch-round-{index}-canary")).await;
        if *bound {
            let accepted = retained_binding(&fixture, id).await;
            accept(&fixture, id, &accepted).await;
            reconcile(&fixture, &accepted).await;
            let job_state = ["queued", "applying", "blocked"][index % 3];
            fixture.database.admin.execute(
                "UPDATE registry_internal.registry_proposal_application_jobs SET state=$2,claim_token=$3 WHERE proposal_id=$1",
                &[&id, &job_state, &Uuid::new_v4()],
            ).await.unwrap();
        }
        fixture.database.admin.execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
                SET state=$2,withdrawn=$3,attempt_count=$4,lease_until=transaction_timestamp()+interval '1 hour'
              WHERE proposal_id=$1",
            &[&id, state, withdrawn, attempts],
        ).await.unwrap();
        ids.push(id);
    }
    let terminal = submitted(&fixture, "batch-terminal-canary").await;
    let metadata = fixture
        .http
        .client
        .registry_contract(Some("clerk"))
        .await
        .unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    let proposal = fixture
        .http
        .client
        .get_proposal(&get, &terminal.to_string())
        .await
        .unwrap()
        .value;
    let cancel = fixture
        .http
        .client
        .prepare_proposal(
            &proposal,
            "cancel",
            json!({}),
            &BRegIdempotencyKey::parse("batch-terminal-cancel-canary").unwrap(),
        )
        .unwrap();
    fixture.http.client.execute_proposal(&cancel).await.unwrap();

    // A fresh second submission leaves an older round and job behind. Only the
    // current round may be withdrawn, but every unfinished application must close.
    let proposal = fixture
        .http
        .client
        .get_proposal(&get, &versioned.to_string())
        .await
        .unwrap()
        .value;
    let rebase = fixture
        .http
        .client
        .prepare_proposal(
            &proposal,
            "rebase",
            json!({"input":proposal.input().unwrap()}),
            &BRegIdempotencyKey::parse("batch-rebase-canary").unwrap(),
        )
        .unwrap();
    let draft = fixture
        .http
        .client
        .execute_proposal(&rebase)
        .await
        .unwrap()
        .value;
    let submit = fixture
        .http
        .client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse("batch-resubmit-canary").unwrap(),
        )
        .unwrap();
    let current = fixture
        .http
        .client
        .execute_proposal(&submit)
        .await
        .unwrap()
        .value;
    assert_eq!(current.submission_version(), 2);
    // No public command revives an old job or review: forge orphaned history
    // only to exercise activation's set-based cleanup of every version.
    fixture
        .database
        .admin
        .execute(
            "UPDATE registry_internal.registry_proposal_review_submissions
            SET state='failed',attempt_count=7,last_error_code='cancellation-recovery-expired'
          WHERE proposal_id=$1 AND submission_version=1",
            &[&versioned],
        )
        .await
        .unwrap();
    fixture.database.admin.execute(
        "UPDATE registry_internal.registry_proposal_application_jobs SET state='applying',claim_token=$2
          WHERE proposal_id=$1 AND submission_version=1", &[&versioned, &Uuid::new_v4()],
    ).await.unwrap();

    let before = activation_work_snapshot(&fixture.database.admin).await;
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"review-note","type":"string","maximumLength":32,"required":false,"classification":"internal"}),
    );
    successor["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableInputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("review-note"));
    let project = parse_project_json(&serde_json::to_vec(&successor).unwrap()).unwrap();
    let candidate = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let (mut admin, task) = fixture.database.connect_admin().await;
    let tx = admin.transaction().await.unwrap();
    tx.batch_execute(
        "CREATE TEMP TABLE activation_statements (table_name text NOT NULL);
         CREATE FUNCTION public.count_activation_statement() RETURNS trigger LANGUAGE plpgsql AS $$
         BEGIN INSERT INTO pg_temp.activation_statements VALUES (TG_TABLE_NAME); RETURN NULL; END $$;
         CREATE TRIGGER count_activation_statement AFTER UPDATE ON registry_internal.registry_proposal_state
             FOR EACH STATEMENT EXECUTE FUNCTION public.count_activation_statement();
         CREATE TRIGGER count_activation_statement AFTER UPDATE ON registry_internal.registry_proposal_review_submissions
             FOR EACH STATEMENT EXECUTE FUNCTION public.count_activation_statement();
         CREATE TRIGGER count_activation_statement AFTER UPDATE ON registry_internal.registry_proposal_application_jobs
             FOR EACH STATEMENT EXECUTE FUNCTION public.count_activation_statement();",
    ).await.unwrap();
    registry_breg::proposal_retention::mark_incompatible_proposals_for_test(
        &tx,
        &candidate,
        &format!("sha256:{}", "c".repeat(64)),
        &Uuid::new_v4().to_string(),
    )
    .await
    .unwrap();
    for (id, (prior_state, bound, prior_withdrawn, _, next_state, next_attempts)) in
        ids.iter().zip(&cases)
    {
        let row = tx.query_one(
            "SELECT state,withdrawn,attempt_count,lease_until IS NULL FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[id],
        ).await.unwrap();
        assert_eq!(row.get::<_, String>(0), *next_state);
        assert!(row.get::<_, bool>(1));
        assert_eq!(row.get::<_, i32>(2), *next_attempts);
        let unchanged =
            *prior_state == "cancelled" || (*prior_state == "failed" && *prior_withdrawn);
        assert_eq!(row.get::<_, bool>(3), !unchanged);
        if *bound {
            let row = tx.query_one(
                "SELECT state,claim_token IS NULL FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=$1", &[id],
            ).await.unwrap();
            assert_eq!(row.get::<_, String>(0), "cancelled");
            assert!(row.get::<_, bool>(1));
        }
    }
    let after = activation_work_snapshot(&tx).await;
    for key in ["proposals", "reviews", "jobs"] {
        let retained: Vec<_> = before[key]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| {
                row["proposal_id"] == json!(terminal)
                    || (key == "reviews"
                        && row["proposal_id"] == json!(versioned)
                        && row["submission_version"] == 1)
            })
            .collect();
        for row in retained {
            assert!(
                after[key].as_array().unwrap().contains(row),
                "unaffected {key} row changed"
            );
        }
    }
    let current = tx.query_one(
        "SELECT state,withdrawn FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1 AND submission_version=2", &[&versioned],
    ).await.unwrap();
    assert_eq!(current.get::<_, String>(0), "cancelled");
    assert!(current.get::<_, bool>(1));
    assert_eq!(tx.query_one(
        "SELECT state FROM registry_internal.registry_proposal_application_jobs WHERE proposal_id=$1 AND submission_version=1", &[&versioned],
    ).await.unwrap().get::<_, String>(0), "cancelled");
    let counts = tx.query(
        "SELECT table_name,count(*) FROM activation_statements GROUP BY table_name ORDER BY table_name", &[],
    ).await.unwrap().into_iter().map(|row| (row.get(0), row.get(1))).collect();
    tx.rollback().await.unwrap();
    assert_eq!(
        activation_work_snapshot(&fixture.database.admin).await,
        before,
        "all lifecycle and application changes roll back together"
    );
    drop(admin);
    task.abort();
    fixture.finish().await;
    counts
}

#[tokio::test]
async fn activation_withdrawal_statement_count_does_not_grow_with_submitted_work() {
    let small = activation_statement_counts(1).await;
    let larger = activation_statement_counts(8).await;
    assert!(
        !small.is_empty(),
        "the regression must observe actual work updates"
    );
    assert_eq!(
        small, larger,
        "per-Action statement count must not grow with submitted work"
    );
}

/// A revision string an earlier compiler release could have produced for the
/// same Action model.
const EARLIER_REVISION: &str =
    "sha256:0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e0e";

/// Serve the automatic, recoverable reviewed project over a published active
/// package that an earlier release sealed and served under another Action
/// revision string.
async fn earlier_release_fixture(
    authority: &Authority,
) -> (
    client_http::ClientFixture,
    Value,
    proposal_activation::PublishedPackage,
) {
    earlier_release_fixture_with(authority, true).await
}

async fn earlier_release_fixture_with(
    authority: &Authority,
    automatic: bool,
) -> (
    client_http::ClientFixture,
    Value,
    proposal_activation::PublishedPackage,
) {
    let source = reviewed_source(automatic, true, false);
    let bindings = authority.registry.clone();
    // Every Action stands under the earlier revision string.
    let actions: Vec<&str> = source["actions"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        move |service| service.with_review_result_source(bindings),
        Some(proposal_activation::Earlier {
            revision: EARLIER_REVISION,
            actions: &actions,
        }),
    )
    .await;
    (fixture, source, published)
}

/// The same project with an Action label reworded: the Action's behaviour,
/// and so its revision as this release computes it, is unchanged.
fn relabelled(source: &Value) -> Value {
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["label"] = json!("Correct the name");
    successor
}

/// Stand in for an application refusal: the submission is blocked `reason`.
async fn block_application(fixture: &client_http::ClientFixture, id: Uuid, reason: &str) {
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_state
                    SET blocked_reason=$2 WHERE proposal_id=$1",
                &[&id, &reason],
            )
            .await
            .unwrap(),
        1
    );
}

/// Stand in for an Apply the target refused: the submission is blocked
/// `reason` and its application job is blocked with that code.
async fn refuse_application(fixture: &client_http::ClientFixture, id: Uuid, reason: &str) {
    block_application(fixture, id, reason).await;
    let admin = &fixture.database.admin;
    assert_eq!(
        admin
            .execute(
                "UPDATE registry_internal.registry_proposal_application_jobs
                    SET state='blocked',last_error_code=$2
                  WHERE proposal_id=$1",
                &[&id, &reason],
            )
            .await
            .unwrap(),
        1
    );
}

async fn carry_rows(fixture: &client_http::ClientFixture, id: Uuid, activation: &str) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_activation_compatibility
              WHERE proposal_id=$1 AND activation_id::text=$2",
            &[&id, &activation],
        )
        .await
        .unwrap()
        .get(0)
}

/// Run one lifecycle command on a Proposal through the Rust client against
/// the active package's routes, so the client's receipt check sees the answer.
#[allow(clippy::too_many_arguments)]
async fn client_transition(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
    id: Uuid,
    operation: &str,
    key: &str,
) -> Result<registry_breg_client::BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let (http, _) = active_package_client(fixture, registry, identity, authority, claims()).await;
    let observed = get_through(&http.client, id).await;
    let body = if operation == "apply" {
        json!({"submissionVersion":observed.submission_version(),
            "effectDigest":observed.effect_digest().unwrap()})
    } else {
        json!({})
    };
    let prepared = http
        .client
        .prepare_proposal(
            &observed,
            operation,
            body,
            &BRegIdempotencyKey::parse(key).unwrap(),
        )
        .unwrap();
    http.client
        .execute_proposal(&prepared)
        .await
        .map(|complete| complete.value)
}

async fn get_through(
    client: &registry_breg_client::BaseRegistryClient,
    id: Uuid,
) -> registry_breg_client::BRegProposal {
    let metadata = client.registry_contract(Some("clerk")).await.unwrap();
    let get = metadata.value.select_proposal_get("clerk").unwrap();
    client
        .get_proposal(&get, &id.to_string())
        .await
        .unwrap()
        .value
}

/// Read a Proposal under the active package's routes.
async fn active_proposal(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
    id: Uuid,
) -> registry_breg_client::BRegProposal {
    let (http, _) = active_package_client(fixture, registry, identity, authority, claims()).await;
    get_through(&http.client, id).await
}

/// A carried submission answers to the candidate's revision and names the
/// revision it was submitted under.
fn assert_carried(
    proposal: &registry_breg_client::BRegProposal,
    package: &registry_breg::CompiledRegistry,
) {
    assert_eq!(
        proposal.action_revision(),
        package.actions().actions[0].definition_revision
    );
    assert_eq!(proposal.submitted_action_revision(), Some(EARLIER_REVISION));
}

/// An uncarried Proposal answers to its stored revision alone.
fn assert_stored(proposal: &registry_breg_client::BRegProposal) {
    assert_eq!(proposal.action_revision(), EARLIER_REVISION);
    assert_eq!(proposal.submitted_action_revision(), None);
}

/// A client whose base URL stays the same while the routes behind it move to
/// another package, as a deployment's do across an activation.
struct MovableHttp {
    http: client_http::ClientHttp,
    routes: Arc<std::sync::RwLock<axum::Router>>,
}

impl MovableHttp {
    async fn start(service: Arc<registry_breg::api::HttpService>) -> Self {
        use tower::ServiceExt;
        let routes = Arc::new(std::sync::RwLock::new(registry_breg::api::router(service)));
        let shared = routes.clone();
        let router = axum::Router::new().fallback_service(tower::service_fn(
            move |request: axum::extract::Request| {
                let current = shared.read().unwrap().clone();
                async move { current.oneshot(request).await }
            },
        ));
        Self {
            http: client_http::ClientHttp::start(router, claims()).await,
            routes,
        }
    }

    fn serve(&self, service: Arc<registry_breg::api::HttpService>) {
        *self.routes.write().unwrap() = registry_breg::api::router(service);
    }
}

/// Revise a carried submission through the Rust client.
async fn revise_carried(
    fixture: &client_http::ClientFixture,
    registry: &registry_breg::CompiledRegistry,
    identity: &ExpectedRegistryIdentity,
    authority: &Authority,
    id: Uuid,
    key: &str,
) {
    let revised = client_transition(fixture, registry, identity, authority, id, "revise", key)
        .await
        .expect("the carried submission revises through the client");
    assert_eq!(
        revised.state(),
        registry_breg_client::BRegProposalState::Draft
    );
}

/// An unblocked submission in Review, carried across an activation that
/// leaves its Action unchanged, revises through the client.
#[tokio::test]
async fn a_carried_submission_revises_through_the_client() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "carried-revise").await;
    send(&fixture, &authority).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    assert_carried(
        &active_proposal(&fixture, package.registry(), &identity, &authority, id).await,
        package.registry(),
    );
    let listed = retention(&fixture, package.registry(), &identity)
        .list(Some("correct-name"), None, 10)
        .await
        .unwrap();
    let item = &listed.proposals[0];
    assert_eq!(item.contract_fingerprint.as_deref(), Some(EARLIER_REVISION));
    assert_eq!(
        item.carried_action_revision.as_deref(),
        Some(
            package.registry().actions().actions[0]
                .definition_revision
                .as_str()
        ),
        "the operator list names the revision a carried submission answers to"
    );
    revise_carried(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "carried-revise-revise",
    )
    .await;
    fixture.finish().await;
}

/// A carried submission cancels through the client, and its answer names
/// the revision it answers to. After a later activation, which carries no
/// ended Proposal, its document shows the stored revision again.
#[tokio::test]
async fn a_carried_submission_cancels_through_the_client() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "carried-cancel").await;
    send(&fixture, &authority).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    let cancelled = client_transition(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "cancel",
        "carried-cancel-cancel",
    )
    .await
    .expect("the carried submission cancels through the client");
    assert_eq!(
        cancelled.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );
    assert_carried(&cancelled, package.registry());

    let identity =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &identity).await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 0);
    assert_stored(&active_proposal(&fixture, package.registry(), &identity, &authority, id).await);
    fixture.finish().await;
}

/// An approved carried submission applies through the client.
#[tokio::test]
async fn a_carried_submission_applies_through_the_client() {
    // The authority reports the approval again when Apply asks.
    let authority = Authority::start_with_results(false, true, [ResultReply::Approved; 2]).await;
    let (fixture, source, published) = earlier_release_fixture_with(&authority, false).await;
    let id = submitted(&fixture, "carried-apply").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    reconcile_with_result_id(&fixture, &accepted, authority.state.result_id).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    let applied = client_transition(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "apply",
        "carried-apply-apply",
    )
    .await
    .expect("the carried submission applies through the client");
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    assert_carried(&applied, package.registry());
    fixture.finish().await;
}

/// A Review in progress at the reviewing service when the activation moves
/// the review document's revision still decides the carried submission,
/// which then applies.
#[tokio::test]
async fn a_review_in_progress_across_the_activation_still_decides_the_carried_submission() {
    use tower::ServiceExt;
    // The authority reports the approval again when Apply asks.
    let authority = Authority::start_with_results(false, true, [ResultReply::Approved; 2]).await;
    let (fixture, source, published) = earlier_release_fixture_with(&authority, false).await;
    let id = submitted(&fixture, "carried-review").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    let (service, mutations) =
        active_package_service(&fixture, package.registry(), &identity, &authority);
    let response = registry_breg::api::router(service)
        .layer(axum::Extension(claims()))
        .oneshot(
            axum::http::Request::get(format!("/v1/proposals/{id}/review-status"))
                .body(axum::body::Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let status: Value = serde_json::from_slice(
        &axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        status["actionRevision"],
        package.registry().actions().actions[0].definition_revision,
        "the review document states the revision the Proposal answers to"
    );
    assert!(status.get("submittedActionRevision").is_none(), "{status}");

    let mut client = fixture.pool.get_for_test().await.unwrap();
    let tx = client.transaction().await.unwrap();
    reconcile_result(
        &tx,
        AUTHORITY,
        &accepted,
        &result(
            &accepted,
            authority.state.result_id,
            ReviewResultStatus::Approved,
        ),
        &mutations,
    )
    .await
    .expect("the decision lands on the carried submission");
    tx.commit().await.unwrap();
    let applied = client_transition(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "apply",
        "carried-review-apply",
    )
    .await
    .expect("the decided carried submission applies");
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    fixture.finish().await;
}

/// A command prepared before the activation recovers and runs after it on a
/// carried submission, and a command sent before it replays after it.
#[tokio::test]
async fn commands_from_before_the_activation_recover_and_replay_after_it() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let prepared_id = submitted(&fixture, "recover-prepared").await;
    let sent_id = submitted(&fixture, "recover-sent").await;
    let movable = MovableHttp::start(fixture.service()).await;
    let client = &movable.http.client;
    let mut attempts = Vec::new();
    for (id, key) in [
        (prepared_id, "recover-prepared-cancel"),
        (sent_id, "recover-sent-cancel"),
    ] {
        let observed = get_through(client, id).await;
        attempts.push(
            client
                .prepare_proposal(
                    &observed,
                    "cancel",
                    json!({}),
                    &BRegIdempotencyKey::parse(key).unwrap(),
                )
                .unwrap(),
        );
    }
    let first = client.execute_proposal(&attempts[1]).await.unwrap().value;

    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(
        carry_rows(&fixture, prepared_id, &identity.activation_id).await,
        1
    );
    movable.serve(active_package_service(&fixture, package.registry(), &identity, &authority).0);

    let current = get_through(client, prepared_id).await;
    assert_carried(&current, package.registry());
    let recovered = client
        .recover_proposal(&current, &attempts[0])
        .expect("a command prepared before the activation recovers");
    let cancelled = client
        .execute_proposal(&recovered)
        .await
        .expect("the recovered command runs on the carried submission")
        .value;
    assert_eq!(
        cancelled.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );
    assert_carried(&cancelled, package.registry());

    let replayed = client
        .execute_proposal(&attempts[1])
        .await
        .expect("a command sent before the activation replays after it")
        .value;
    assert_eq!(replayed.revision(), first.revision());
    assert_eq!(
        replayed.state(),
        registry_breg_client::BRegProposalState::Cancelled
    );
    assert_stored(&get_through(client, sent_id).await);
    fixture.finish().await;
}

/// An application-blocked submission with an accepted Review, on an Action
/// the successor leaves unchanged against the verified archive although its
/// stored revision string moves: activation changes nothing for it, also when
/// the Record its frozen Patch targets has moved.
#[tokio::test]
async fn an_unchanged_action_keeps_an_application_blocked_submission_as_it_was() {
    for (reason, moved) in [("application-refused", false), ("application-rebase", true)] {
        let authority = Authority::start(false, true).await;
        let (fixture, source, published) = earlier_release_fixture(&authority).await;
        let id = submitted(&fixture, "unchanged-application-block").await;
        approve(&fixture, &authority).await;
        if moved {
            let table = &fixture.registry.entities()["target"].physical_table;
            assert_eq!(
                fixture
                    .database
                    .admin
                    .execute(
                        &format!(
                            "UPDATE registry_data.\"{table}\" SET record_revision=record_revision+1
                          WHERE record_id IN (SELECT target_record_id
                            FROM registry_internal.registry_proposal_targets WHERE proposal_id=$1)"
                        ),
                        &[&id],
                    )
                    .await
                    .unwrap(),
                1
            );
        }
        refuse_application(&fixture, id, reason).await;
        let before = proposal_trace(&fixture, id).await;
        assert_eq!(before["blocked"], reason);
        assert_eq!(before["reviews"], json!([["accepted", false]]));
        assert_eq!(before["jobs"], json!(["blocked"]));

        let (package, identity) =
            proposal_activation::activate_successor_over_verified_predecessor(
                &fixture,
                &fixture.registry,
                &fixture.identity,
                &published.predecessor(),
                &relabelled(&source),
            )
            .await;
        assert_eq!(
            proposal_trace(&fixture, id).await,
            before,
            "{reason}: the block, the accepted Review, the job and the revision stay as they were"
        );
        assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
        revise_carried(
            &fixture,
            package.registry(),
            &identity,
            &authority,
            id,
            "unchanged-application-block-revise",
        )
        .await;
        fixture.finish().await;
    }
}

/// A submission carried at one activation, then refused at application, keeps
/// its block, Review and job through a role change, and still revises.
#[tokio::test]
async fn a_role_change_keeps_a_carried_submission_refused_at_application() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "carried-application-block").await;
    approve(&fixture, &authority).await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    refuse_application(&fixture, id, "application-refused").await;
    let before = proposal_trace(&fixture, id).await;
    assert_eq!(before["blocked"], "application-refused");
    assert_eq!(before["reviews"], json!([["accepted", false]]));
    assert_eq!(before["jobs"], json!(["blocked"]));

    let identity =
        proposal_activation::reactivate_for_role_change(&fixture, &package, &identity).await;
    assert_eq!(proposal_trace(&fixture, id).await, before);
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    revise_carried(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "carried-application-block-revise",
    )
    .await;
    fixture.finish().await;
}

/// An activation that changes the Action replaces an application block with
/// `package-changed`, withdraws the Review as a package change, and records
/// one `blocked` event naming the earlier reason.
#[tokio::test]
async fn a_changed_action_replaces_an_application_block_with_a_package_change() {
    let authority = Authority::start(false, true).await;
    let (fixture, source) = reviewed_fixture_with_recovery(&authority, true, true).await;
    let id = submitted(&fixture, "changed-application-block").await;
    // The authority accepted the Review; it has reported no result yet.
    send(&fixture, &authority).await;
    block_application(&fixture, id, "application-refused").await;
    let before = proposal_trace(&fixture, id).await;
    assert_eq!(before["reviews"], json!([["accepted", false]]));
    let mut changed = source.clone();
    changed["recordTypes"]["target"]["fields"]
        .as_array_mut()
        .unwrap()
        .push(json!({"id":"extra","type":"boolean","required":false,"classification":"internal"}));
    let (package, identity) = proposal_activation::activate_unverified(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &changed,
    )
    .await;
    let blocked = active_proposal(&fixture, package.registry(), &identity, &authority, id).await;
    assert_eq!(
        blocked.action_revision(),
        fixture.registry.actions().actions[0].definition_revision,
        "a package-blocked Proposal shows the revision it was submitted under"
    );
    assert_eq!(blocked.submitted_action_revision(), None);
    let after = proposal_trace(&fixture, id).await;
    assert_eq!(after["blocked"], "package-changed");
    assert_eq!(after["reviews"], json!([["cancelling", true]]));
    assert_eq!(
        after["revision"].as_i64().unwrap(),
        before["revision"].as_i64().unwrap() + 1
    );
    let blocked = lifecycle_events(&fixture, id)
        .await
        .into_iter()
        .filter(|(event_type, _)| event_type == "proposal.blocked")
        .collect::<Vec<_>>();
    assert_eq!(blocked.len(), 1, "{blocked:?}");
    assert_eq!(blocked[0].1["fromBlockedReason"], "application-refused");
    assert_eq!(blocked[0].1["authorityKind"], "system");

    let (_, mutations) =
        active_package_service(&fixture, package.registry(), &identity, &authority);
    assert!(run_one_cancellation(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &mutations
    )
    .await
    .unwrap());
    assert_eq!(job(&fixture, id).await["state"], "cancelled");
    let (_, _, request) = authority.state.cancellations.lock().unwrap()[0].clone();
    assert_eq!(
        request.reason,
        registry_breg::review_store::PACKAGE_CHANGED_CANCELLATION_REASON
    );
    fixture.finish().await;
}

/// The same project pinning its review to the policy's next version, with the
/// reviewed migration stating that open Proposals continue.
fn repinned(source: &Value) -> Value {
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["execution"]["proposal"]["review"]["policy"] = json!({
        "id": policy().id, "version": "2", "digest": format!("sha256:{}", "c".repeat(64))
    });
    proposal_activation::stating(&successor, "correct-name", "continue")
}

async fn repinned_counts(
    fixture: &client_http::ClientFixture,
    published: &proposal_activation::PublishedPackage,
    source: &Value,
) -> (BTreeMap<String, u64>, u64) {
    candidate_counts(fixture, published, repinned(source)).await
}

/// What a plan counts for `successor`: the blocks by detail, and the carried
/// submissions whose review request has no known outcome.
async fn candidate_counts(
    fixture: &client_http::ClientFixture,
    published: &proposal_activation::PublishedPackage,
    mut successor: Value,
) -> (BTreeMap<String, u64>, u64) {
    use registry_breg::proposal_retention::{
        count_open_work_blocks, count_unsettled_review_requests,
    };
    let statements: Vec<registry_breg::migration_plan::OpenWorkStatement> = serde_json::from_value(
        successor
            .as_object_mut()
            .unwrap()
            .remove("x-fixture-open-work")
            .unwrap_or_else(|| json!([])),
    )
    .unwrap();
    let statements = statements
        .into_iter()
        .map(|statement| (statement.action.clone(), statement))
        .collect();
    let project = parse_project_json(&serde_json::to_vec(&successor).unwrap()).unwrap();
    let candidate = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let predecessor = published.predecessor();
    let baseline = Some(predecessor.migration_baseline());
    let admin = &fixture.database.admin;
    let mut blocks = count_open_work_blocks(admin, &candidate, baseline, &statements)
        .await
        .unwrap();
    let mut unsettled = count_unsettled_review_requests(admin, &candidate, baseline, &statements)
        .await
        .unwrap();
    let counts = (
        blocks.remove("correct-name").unwrap_or_default(),
        unsettled.remove("correct-name").unwrap_or_default(),
    );
    let impacts = registry_breg::open_work_report::open_proposal_impacts(
        admin,
        &candidate,
        baseline,
        &fixture.identity,
        &statements,
    )
    .await
    .unwrap();
    // An unchanged Action whose open work the activation leaves alone is not
    // listed, so nothing listed means nothing counted.
    assert!(impacts.len() <= 1, "{impacts:?}");
    let reported = impacts.first().map_or_else(Default::default, |impact| {
        (
            impact.blocked_by_detail.clone(),
            impact.review_requests_unsettled,
        )
    });
    assert_eq!(reported, counts, "plan and apply report the same counts");
    counts
}

async fn activate_repinned(
    fixture: &client_http::ClientFixture,
    published: &proposal_activation::PublishedPackage,
    source: &Value,
) -> (
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    proposal_activation::activate_successor_over_verified_predecessor(
        fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &repinned(source),
    )
    .await
}

async fn blocked_detail(
    fixture: &client_http::ClientFixture,
    id: Uuid,
) -> (Option<String>, Option<String>) {
    let row = fixture
        .database
        .admin
        .query_one(
            "SELECT blocked_reason,blocked_detail
               FROM registry_internal.registry_proposal_state WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap();
    (row.get(0), row.get(1))
}

#[tokio::test]
async fn an_accepted_review_request_carries_across_a_changed_pin() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "repinned-accepted").await;
    send(&fixture, &authority).await;
    let before = job(&fixture, id).await;
    assert_eq!(before["state"], "accepted");
    assert_eq!(
        repinned_counts(&fixture, &published, &source).await,
        (BTreeMap::new(), 0)
    );
    let (_, identity) = activate_repinned(&fixture, &published, &source).await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    assert_eq!(blocked_detail(&fixture, id).await, (None, None));
    assert_eq!(job(&fixture, id).await, before);
    fixture.finish().await;
}

#[tokio::test]
async fn a_review_request_never_sent_blocks_on_a_changed_pin() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "repinned-unsent").await;
    assert_eq!(
        repinned_counts(&fixture, &published, &source).await,
        (BTreeMap::from([("review-pin-changed".to_owned(), 1)]), 0)
    );
    let (_, identity) = activate_repinned(&fixture, &published, &source).await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 0);
    assert_eq!(
        blocked_detail(&fixture, id).await,
        (
            Some("package-changed".to_owned()),
            Some("review-pin-changed".to_owned())
        )
    );
    assert_eq!(job(&fixture, id).await["state"], "cancelled");
    let (event_type, data) = lifecycle_events(&fixture, id).await.pop().unwrap();
    assert_eq!(event_type, "proposal.blocked");
    assert_eq!(data["authorityKind"], "system");
    assert!(authority.state.creates.lock().unwrap().is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn a_review_request_that_may_have_been_sent_carries_and_the_worker_settles_it() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let mut ids = Vec::new();
    for (state, attempts) in [("uncertain", 1), ("pending", 1), ("submitting", 1)] {
        let id = submitted(&fixture, &format!("repinned-{state}")).await;
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET state=$2,attempt_count=$3,
                        lease_until=CASE WHEN $2='submitting'
                            THEN transaction_timestamp()+interval '1 hour' END
                  WHERE proposal_id=$1",
                &[&id, &state, &attempts],
            )
            .await
            .unwrap();
        ids.push(id);
    }
    assert_eq!(
        repinned_counts(&fixture, &published, &source).await,
        (BTreeMap::new(), 3)
    );
    let mut before = Vec::new();
    for id in &ids {
        before.push(job(&fixture, *id).await);
    }
    let (package, identity) = activate_repinned(&fixture, &published, &source).await;
    for (id, before) in ids.iter().zip(&before) {
        assert_eq!(carry_rows(&fixture, *id, &identity.activation_id).await, 1);
        assert_eq!(blocked_detail(&fixture, *id).await, (None, None));
        assert_eq!(
            &job(&fixture, *id).await,
            before,
            "neither sent nor cancelled"
        );
    }
    assert!(authority.state.creates.lock().unwrap().is_empty());

    // The authority holds the first request and refuses the second.
    let (_, mutations) =
        active_package_service(&fixture, package.registry(), &identity, &authority);
    let settle = || async {
        assert!(run_one_submission(
            &fixture.pool,
            AUTHORITY,
            &authority.client,
            "producer",
            &BearerToken::new(OUTGOING_TOKEN).unwrap(),
            30,
            &mutations,
        )
        .await
        .unwrap());
    };
    settle().await;
    let continued = job(&fixture, ids[0]).await;
    assert_eq!(continued["state"], "accepted");
    assert_eq!(
        continued["binding"]["policy"],
        json!(policy()),
        "the Review continues under the pin it was sent with"
    );
    authority.state.refuse_create.store(true, Ordering::SeqCst);
    settle().await;
    let refused = job(&fixture, ids[1]).await;
    assert_eq!(refused["state"], "failed");
    assert_eq!(refused["error"], "remote-refused");
    assert_eq!(refused_request_events(&fixture, ids[1]).await.len(), 1);
    assert!(refused_request_events(&fixture, ids[0]).await.is_empty());
    fixture.finish().await;
}

#[tokio::test]
async fn an_operator_resubmission_carries_across_a_changed_pin_and_is_sent() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "repinned-resubmitted").await;
    set_submission(
        &fixture,
        id,
        "failed",
        Some("submission-recovery-expired"),
        false,
    )
    .await;
    let operator = recovery(&fixture, &fixture.registry, &fixture.identity);
    assert_eq!(
        operator.resubmit(scope(id)).await.unwrap().state,
        "uncertain"
    );
    let ReviewRecoveryError::Ineligible { reason, state, .. } =
        operator.resubmit(scope(id)).await.unwrap_err()
    else {
        panic!("a second resubmission is refused by name");
    };
    assert_eq!(reason, ReviewRecoveryRefusal::SubmissionState);
    assert_eq!(state, "uncertain");

    let (package, identity) = activate_repinned(&fixture, &published, &source).await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    assert_eq!(job(&fixture, id).await["state"], "uncertain");
    let (_, mutations) =
        active_package_service(&fixture, package.registry(), &identity, &authority);
    assert!(run_one_submission(
        &fixture.pool,
        AUTHORITY,
        &authority.client,
        "producer",
        &BearerToken::new(OUTGOING_TOKEN).unwrap(),
        30,
        &mutations,
    )
    .await
    .unwrap());
    assert_eq!(job(&fixture, id).await["state"], "accepted");
    fixture.finish().await;
}

/// The same project with the context field `proposedName` mapped to another
/// input of the Action.
fn remapped_context(source: &Value) -> Value {
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["execution"]["proposal"]["reviewContext"]["fields"]
        ["proposedName"] = json!({"type":"input","input":"target"});
    successor
}

fn context_revision(registry: &registry_breg::CompiledRegistry) -> String {
    registry_breg::compiler::review_context::compile_schema(
        registry,
        &registry.actions().actions[0],
    )
    .unwrap()
    .expect("the Action publishes a review context")
    .revision
}

async fn stored_context_revision(fixture: &client_http::ClientFixture, id: Uuid) -> Option<String> {
    fixture
        .database
        .admin
        .query_one(
            "SELECT snapshot->>'contextSchemaRevision'
               FROM registry_internal.registry_proposal_submissions WHERE proposal_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0)
}

/// Stand in for a submission frozen before Submit recorded its context.
async fn forget_context_revision(fixture: &client_http::ClientFixture, id: Uuid) {
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "UPDATE registry_internal.registry_proposal_submissions
                    SET snapshot=snapshot-'contextSchemaRevision' WHERE proposal_id=$1",
                &[&id],
            )
            .await
            .unwrap(),
        1
    );
}

/// Store a result of `status` for the submission, available until
/// `available_hours` from now.
async fn store_result(
    fixture: &client_http::ClientFixture,
    id: Uuid,
    status: &str,
    available_hours: i32,
) {
    assert_eq!(
        fixture
            .database
            .admin
            .execute(
                "INSERT INTO registry_internal.registry_proposal_review_results
                    (action_id,proposal_id,submission_version,authority,result_id,result,status,
                     completed_at,available_until)
                 SELECT action_id,proposal_id,submission_version,authority,$2,'{}'::jsonb,$3,
                        transaction_timestamp()-interval '2 days',
                        transaction_timestamp()+make_interval(hours=>$4)
                   FROM registry_internal.registry_proposal_review_submissions
                  WHERE proposal_id=$1",
                &[&id, &Uuid::new_v4(), &status, &available_hours],
            )
            .await
            .unwrap(),
        1
    );
}

/// The review context as the clerk reads it.
async fn read_context(http: &client_http::ClientHttp, id: Uuid) -> (reqwest::StatusCode, Value) {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{id}/review-context?accessProfile=clerk",
            http.base_url
        ))
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

#[tokio::test]
async fn an_unchanged_review_context_is_served_in_full_after_an_activation() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let id = submitted(&fixture, "context-equal").await;
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &relabelled(&source),
    )
    .await;
    assert_eq!(carry_rows(&fixture, id, &identity.activation_id).await, 1);
    assert_eq!(
        stored_context_revision(&fixture, id).await,
        Some(context_revision(package.registry())),
        "Submit records the revision the successor still publishes"
    );
    let (http, _) = active_package_client(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        claims(),
    )
    .await;
    let (status, context) = read_context(&http, id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{context}");
    assert_eq!(context["context"]["fields"]["proposedName"], "After");
    fixture.finish().await;
}

/// A Review without a result is in progress whatever its hand-off state, so
/// its reviewer would read frozen work through the new mapping: it blocks.
/// Any stored result ends the Review, and the submission carries.
#[tokio::test]
async fn a_changed_review_context_blocks_only_a_review_without_a_result() {
    let authority = Authority::start(false, true).await;
    let (fixture, source, published) = earlier_release_fixture(&authority).await;
    let admin = &fixture.database.admin;

    let accepted = submitted(&fixture, "context-accepted").await;
    send(&fixture, &authority).await;
    assert_eq!(job(&fixture, accepted).await["state"], "accepted");

    let mut waiting = vec![accepted];
    for (state, attempts) in [("pending", 0), ("uncertain", 1), ("failed", 1)] {
        let id = submitted(&fixture, &format!("context-{state}")).await;
        admin
            .execute(
                "UPDATE registry_internal.registry_proposal_review_submissions
                    SET state=$2,attempt_count=$3 WHERE proposal_id=$1",
                &[&id, &state, &attempts],
            )
            .await
            .unwrap();
        waiting.push(id);
    }
    let mut ended = Vec::new();
    for (status, available_hours) in [
        ("approved", 1),
        ("approved", -1),
        ("rejected", 1),
        ("changes-requested", 1),
        ("answered", 1),
        ("cancelled", 1),
        ("superseded", 1),
    ] {
        let id = submitted(
            &fixture,
            &format!("context-ended-{status}-{}", available_hours > 0),
        )
        .await;
        store_result(&fixture, id, status, available_hours).await;
        ended.push(id);
    }
    let unrecorded = submitted(&fixture, "context-unrecorded").await;
    forget_context_revision(&fixture, unrecorded).await;

    let successor = remapped_context(&source);
    assert_eq!(
        candidate_counts(&fixture, &published, successor.clone())
            .await
            .0,
        BTreeMap::from([("review-context-changed".to_owned(), waiting.len() as u64)]),
        "a plan counts the blocks with no openWork statement"
    );
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &successor,
    )
    .await;
    let (http, _) = active_package_client(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        claims(),
    )
    .await;
    for id in &waiting {
        assert_eq!(
            blocked_detail(&fixture, *id).await,
            (
                Some("package-changed".to_owned()),
                Some("review-context-changed".to_owned())
            )
        );
        assert_eq!(carry_rows(&fixture, *id, &identity.activation_id).await, 0);
        let (status, _) = read_context(&http, *id).await;
        assert_eq!(status, reqwest::StatusCode::NOT_FOUND);
    }
    for id in &ended {
        assert_eq!(blocked_detail(&fixture, *id).await, (None, None));
        assert_eq!(carry_rows(&fixture, *id, &identity.activation_id).await, 1);
    }

    // With no recorded revision the Action revision alone decides, and the
    // carry row answers for it.
    assert_eq!(blocked_detail(&fixture, unrecorded).await, (None, None));
    let (status, context) = read_context(&http, unrecorded).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{context}");
    assert_ne!(context["context"]["fields"]["proposedName"], "After");
    fixture.finish().await;
}

/// An approval stands across a changed review context: the frozen work applies,
/// and nobody reads it through the new mapping.
#[tokio::test]
async fn an_approved_submission_applies_but_is_not_read_through_a_changed_context() {
    // The authority reports the approval again when Apply asks.
    let authority = Authority::start_with_results(false, true, [ResultReply::Approved; 2]).await;
    let (fixture, source, published) = earlier_release_fixture_with(&authority, false).await;
    let id = submitted(&fixture, "context-approved").await;
    send(&fixture, &authority).await;
    let accepted = authority.state.accepted.lock().unwrap().clone().unwrap();
    reconcile_with_result_id(&fixture, &accepted, authority.state.result_id).await;
    let (status, context) = read_context(&fixture.http, id).await;
    assert_eq!(status, reqwest::StatusCode::OK, "{context}");
    assert_eq!(context["context"]["fields"]["proposedName"], "After");
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &remapped_context(&source),
    )
    .await;
    assert_eq!(blocked_detail(&fixture, id).await, (None, None));
    let (http, _) = active_package_client(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        claims(),
    )
    .await;
    let (status, refused) = read_context(&http, id).await;
    assert_eq!(status, reqwest::StatusCode::NOT_FOUND, "{refused}");
    let document: Value = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}/v1/proposals/{id}?accessProfile=clerk",
            http.base_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(document["state"], "submitted", "{document}");
    assert!(
        document["links"].get("reviewContext").is_none(),
        "{document}"
    );
    let applied = client_transition(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        id,
        "apply",
        "context-approved-apply",
    )
    .await
    .expect("the approved submission applies");
    assert_eq!(
        applied.state(),
        registry_breg_client::BRegProposalState::Applied
    );
    fixture.finish().await;
}

/// The author as a verified person, who alone may read form values.
fn person_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author-canary",
        BTreeSet::from(["proposal:manage".into()]),
        Some("registry-administration".into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            registry_breg::api::VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

/// Two additional forms, of which the review context shows `shown`.
fn with_forms(source: &Value) -> Value {
    let mut source = source.clone();
    let proposal = &mut source["actions"]["correct-name"]["execution"]["proposal"];
    let form = json!({"inputs":[
        {"id":"explanation","type":"string","maximumLength":240,"classification":"internal"}]});
    proposal["additionalForms"] = json!({"shown":form,"hidden":form});
    proposal["reviewContext"]["fields"]["clarification"] =
        json!({"type":"additional-form","form":"shown"});
    source["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["proposedName", "clarification"]);
    source
}

/// Activate a successor that changes only the inputs of `form`, over three
/// submissions: one whose Review has no result, one whose Review has ended,
/// and one that recorded no context revision. Returns each with its stored
/// work before the activation.
async fn across_a_form_change(
    authority: &Authority,
    form: &str,
) -> (
    client_http::ClientFixture,
    [(Uuid, Value); 3],
    registry_breg::package::VerifiedPackage,
    ExpectedRegistryIdentity,
) {
    let source = with_forms(&reviewed_source(true, true, false));
    let bindings = authority.registry.clone();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims(),
        move |service| service.with_review_result_source(bindings),
        None,
    )
    .await;
    let ended = submitted(&fixture, "form-ended").await;
    approve(&fixture, authority).await;
    let waiting = submitted(&fixture, "form-waiting").await;
    let unrecorded = submitted(&fixture, "form-unrecorded").await;
    forget_context_revision(&fixture, unrecorded).await;
    let mut work = Vec::new();
    for id in [waiting, ended, unrecorded] {
        work.push((id, proposal_trace(&fixture, id).await));
    }
    let mut successor = source.clone();
    successor["actions"]["correct-name"]["execution"]["proposal"]["additionalForms"][form]
        ["inputs"][0]["maximumLength"] = json!(120);
    let blocks = candidate_counts(&fixture, &published, successor.clone())
        .await
        .0;
    let expected = if form == "shown" {
        BTreeMap::from([("review-context-changed".to_owned(), 1)])
    } else {
        BTreeMap::new()
    };
    assert_eq!(blocks, expected);
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &successor,
    )
    .await;
    assert_eq!(
        fixture.registry.actions().actions[0].definition_revision,
        package.registry().actions().actions[0].definition_revision,
        "a form is no part of the Action revision"
    );
    (fixture, work.try_into().unwrap(), package, identity)
}

#[tokio::test]
async fn a_changed_form_reviewers_see_blocks_their_review_on_an_unchanged_action() {
    let authority = Authority::start(false, true).await;
    let (
        fixture,
        [(waiting, _), (ended, ended_work), (unrecorded, unrecorded_work)],
        package,
        identity,
    ) = across_a_form_change(&authority, "shown").await;
    assert_ne!(
        context_revision(&fixture.registry),
        context_revision(package.registry())
    );
    assert_eq!(
        blocked_detail(&fixture, waiting).await,
        (
            Some("package-changed".to_owned()),
            Some("review-context-changed".to_owned())
        )
    );
    let (event_type, data) = lifecycle_events(&fixture, waiting).await.pop().unwrap();
    assert_eq!(event_type, "proposal.blocked");
    assert_eq!(data["authorityKind"], "system");
    assert_eq!(proposal_trace(&fixture, ended).await, ended_work);
    assert_eq!(proposal_trace(&fixture, unrecorded).await, unrecorded_work);
    let (http, _) = active_package_client(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        person_claims(),
    )
    .await;
    for (id, expected) in [
        (waiting, reqwest::StatusCode::NOT_FOUND),
        (ended, reqwest::StatusCode::NOT_FOUND),
        (unrecorded, reqwest::StatusCode::OK),
    ] {
        let (status, body) = read_context(&http, id).await;
        assert_eq!(status, expected, "{body}");
    }
    fixture.finish().await;
}

#[tokio::test]
async fn a_changed_form_reviewers_do_not_see_changes_nothing() {
    let authority = Authority::start(false, true).await;
    let (fixture, work, package, identity) = across_a_form_change(&authority, "hidden").await;
    assert_eq!(
        context_revision(&fixture.registry),
        context_revision(package.registry())
    );
    let (http, _) = active_package_client(
        &fixture,
        package.registry(),
        &identity,
        &authority,
        person_claims(),
    )
    .await;
    for (id, before) in work {
        assert_eq!(proposal_trace(&fixture, id).await, before);
        let (status, body) = read_context(&http, id).await;
        assert_eq!(status, reqwest::StatusCode::OK, "{body}");
        assert_eq!(body["context"]["fields"]["proposedName"], "After");
    }
    fixture.finish().await;
}
