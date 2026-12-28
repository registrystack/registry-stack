//! Focused regressions for retained activation dependencies and exact staffing targets.
use super::*;

fn movement(target: &str, role: CaseworkActsAs) -> ReviewCaseloadMoveRequest {
    ReviewCaseloadMoveRequest {
        from: actor("a", CaseworkActsAs::Staff).principal,
        to: actor(target, role).principal,
        queue: None,
        reason: "Balance the review queue".into(),
    }
}

#[tokio::test]
async fn caseload_target_membership_must_match_the_pinned_deciding_profiles() {
    let f = Fixture::new(project_value(false, false)).await;
    let request = f.create("role-bound").await;
    f.claim(f.task(request.request_id).await, "a").await;
    let before = f.holders().await;
    assert!(matches!(
        f.service
            .preview_review_caseload(
                &actor("supervisor", CaseworkActsAs::Supervisor),
                None,
                "",
                movement("supervisor", CaseworkActsAs::Supervisor),
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(before, f.holders().await);

    // A later package cannot reinterpret the accepted stage's membership roles.
    let mut changed = project_value(false, false);
    changed["reviewPolicies"]["notice-review"]["stages"][0]["decidingProfiles"] =
        json!(["staff", "supervisor"]);
    let service = CaseworkService::new(f.store.clone(), decode(&changed), []).unwrap();
    assert!(matches!(
        service
            .preview_review_caseload(
                &actor("supervisor", CaseworkActsAs::Supervisor),
                None,
                "",
                movement("supervisor", CaseworkActsAs::Supervisor),
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));

    // Explicit supervisor eligibility is supported for newly admitted work.
    let allowed = Fixture::new(changed).await;
    let request = allowed.create("supervisor-stage").await;
    allowed
        .claim(allowed.task(request.request_id).await, "a")
        .await;
    let preview = allowed
        .service
        .preview_review_caseload(
            &actor("supervisor", CaseworkActsAs::Supervisor),
            None,
            "",
            movement("supervisor", CaseworkActsAs::Supervisor),
        )
        .await
        .unwrap();
    allowed
        .service
        .apply_review_caseload(
            &actor("supervisor", CaseworkActsAs::Supervisor),
            None,
            "",
            ReviewCaseloadApplyRequest {
                preview_id: preview.preview_id,
            },
        )
        .await
        .unwrap();
    assert_eq!(allowed.holders().await[0].1.as_deref(), Some("supervisor"));
}

#[tokio::test]
async fn caseload_refuses_active_absence_and_rechecks_scheduled_absence_at_apply() {
    let f = Fixture::new(project_value(false, false)).await;
    for id in ["absence-one", "absence-two"] {
        let request = f.create(id).await;
        f.claim(f.task(request.request_id).await, "a").await;
    }
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let before = f.holders().await;
    let id = Uuid::new_v4();
    f.db.execute("INSERT INTO casework_absences(absence_id,person_issuer,person_subject,starts_at,ends_at,cover_issuer,cover_subject,revision) VALUES($1,'https://issuer.test','b',now()-interval '1 hour',now()+interval '1 hour','https://issuer.test','a',1)", &[&id]).await.unwrap();
    assert!(matches!(
        f.service
            .preview_review_caseload(&supervisor, None, "", movement("b", CaseworkActsAs::Staff))
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(before, f.holders().await);

    // Publish the scheduled absence before preview. Its start passes without
    // changing Directory revision, so the apply check must use the current time.
    // The preview has these ten seconds to be made.
    let starts = Utc::now() + TimeDelta::seconds(10);
    f.db.execute(
        "UPDATE casework_absences SET starts_at=$2 WHERE absence_id=$1",
        &[&id, &starts],
    )
    .await
    .unwrap();
    let preview = f
        .service
        .preview_review_caseload(&supervisor, None, "", movement("b", CaseworkActsAs::Staff))
        .await
        .unwrap();
    let delay = (starts - Utc::now()).to_std().unwrap_or_default();
    tokio::time::sleep(delay + std::time::Duration::from_millis(10)).await;
    assert!(matches!(
        f.service
            .apply_review_caseload(
                &supervisor,
                None,
                "",
                ReviewCaseloadApplyRequest {
                    preview_id: preview.preview_id
                }
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(before, f.holders().await);
}

struct CapabilitiesProvider(Vec<ReviewContextCapability>);
#[async_trait]
impl ReviewContextProvider for CapabilitiesProvider {
    fn provider_id(&self) -> &str {
        "notice-context"
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        &self.0
    }
    async fn human_display(
        &self,
        _: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        Err(ReviewContextError::Unavailable)
    }
    async fn service_status(
        &self,
        _: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        Err(ReviewContextError::Unavailable)
    }
}

async fn activation_plan(
    f: &Fixture,
    value: &Value,
    provider: &dyn ReviewContextProvider,
) -> ActivationPlan {
    let project = decode(value);
    let providers = [provider];
    f.store
        .plan_activation(&ActivationCandidate {
            posture: registry_platform_config::Posture::Production,
            database_id: "independent-review-tests",
            package_digest: &format!("sha256:{}", "a".repeat(64)),
            project: &project,
            providers: &providers,
            completion_destinations: &[],
            document_store: false,
        })
        .await
        .unwrap()
}

async fn assert_activation_blocks(
    f: &Fixture,
    value: &Value,
    provider: &dyn ReviewContextProvider,
) {
    let project = decode(value);
    let providers = [provider];
    let candidate = ActivationCandidate {
        posture: registry_platform_config::Posture::Production,
        database_id: "independent-review-tests",
        package_digest: &format!("sha256:{}", "a".repeat(64)),
        project: &project,
        providers: &providers,
        completion_destinations: &[],
        document_store: false,
    };
    let plan = f.store.plan_activation(&candidate).await.unwrap();
    assert!(plan.refusals.is_empty(), "{:?}", plan.refusals);
    assert_eq!(plan.effects.unwrap().open_work.reviews.blocked, 1);
    let runtime_user = f.store.current_user().await.unwrap();
    let operator = f
        .split
        .migration_store()
        .with_audit(CaseworkAudit::capture().0);
    let before: i64 =
        f.db.query_one("SELECT count(*) FROM casework_activations", &[])
            .await
            .unwrap()
            .get(0);
    assert!(matches!(
        operator.apply_activation(&runtime_user, &candidate, &ApplyRequest::default()).await,
        Err(ActivationError::OpenWorkBlocked { open_work, accepted: 0 }) if open_work.blocked() == 1
    ));
    let after: i64 =
        f.db.query_one("SELECT count(*) FROM casework_activations", &[])
            .await
            .unwrap()
            .get(0);
    assert_eq!(before, after);
}

#[tokio::test]
async fn activation_preserves_pinned_provider_namespace_profiles_binding_and_capabilities() {
    let mut value = project_value(true, true);
    value["reviewPolicies"]["notice-review"]["stages"].as_array_mut().unwrap().push(json!({"id":"second-review","queue":"reviews","decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true,"excludePreviousStageReviewers":true}));
    let f = Fixture::new(value.clone()).await;
    f.create("provider-pinned").await;
    let provider = SubstituteProvider(Arc::clone(&f.state));

    let mut presentation = value.clone();
    presentation["contextProviders"]["notice-context"]["description"] =
        json!("A clearer provider description");
    presentation["queues"]["reviews"]["label"] = json!("Review notices");
    presentation["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["label"] =
        json!("Accept notice");
    let plan = activation_plan(&f, &presentation, &provider).await;
    assert!(plan.refusals.is_empty());
    assert_eq!(plan.effects.unwrap().open_work.blocked(), 0);

    let mut candidates = Vec::new();
    let mut namespace = value.clone();
    namespace["contextProviders"]["notice-context"]["sourceNamespace"] =
        json!("replacement-source");
    namespace["trustedProducers"]["notice-service"]["sourceNamespaces"] =
        json!(["notice-source", "replacement-source"]);
    candidates.push(namespace);
    let mut binding = value.clone();
    binding["contextProviders"]["notice-context"]["deploymentRef"] = json!("replacement-notices");
    candidates.push(binding);
    let mut profiles = value.clone();
    profiles["contextProviders"]["notice-context"]["serviceProfiles"]["routing-context"] =
        json!("replacement-routing");
    candidates.push(profiles);
    let mut capabilities = value.clone();
    capabilities["reviewPolicies"]["notice-review"]
        .as_object_mut()
        .unwrap()
        .remove("routing");
    capabilities["contextProviders"]["notice-context"]["capabilities"] =
        json!(["human-display", "service-status", "task-grant-context"]);
    capabilities["contextProviders"]["notice-context"]["serviceProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("routing-context");
    candidates.push(capabilities);
    for candidate in candidates {
        assert_activation_blocks(&f, &candidate, &provider).await;
    }
    // A provider can also lose a capability without changing its declaration.
    let narrowed = CapabilitiesProvider(vec![
        ReviewContextCapability::HumanDisplay,
        ReviewContextCapability::ServiceStatus,
    ]);
    assert_activation_blocks(&f, &value, &narrowed).await;
}

#[tokio::test]
async fn activation_preserves_pinned_clock_step_destination_queues() {
    let mut value = project_value(false, false);
    value["calendars"] = json!({"workdays":{"timezone":"UTC","workingWeekdays":["monday","tuesday","wednesday","thursday","friday"],"holidaySet":"holidays"}});
    value["clocks"] = json!({"deadline":{"type":"stage","anchor":{"type":"stage-entered"},"calendar":"workdays","after":{"workingDays":1},"dueTime":"17:00","steps":[{"id":"escalate","because":"Deadline reached","at":"due","action":{"reassign":{"queue":"north"}}}]}});
    let f = Fixture::new(value.clone()).await;
    f.create("clock-pinned").await;
    let mut changed = value;
    changed["queues"].as_object_mut().unwrap().remove("north");
    changed["teams"]["review-team"]["serves"] = json!(["reviews"]);
    changed["reviewPolicies"]["notice-review"]["clocks"] = json!([]);
    changed["clocks"] = json!({});
    let provider = CapabilitiesProvider(Vec::new());
    assert_activation_blocks(&f, &changed, &provider).await;
}
