//! Real PostgreSQL proofs for the review-only staffing and provider boundaries.
#![cfg(feature = "postgres-test")]
use async_trait::async_trait;
use chrono::{TimeDelta, Utc};
use registry_casework::*;
use registry_casework_core::*;
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::{
    DatabasePoolConfig, DatabaseTransport, Gated, SecretProvider, SecretResolver,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};
use tokio_postgres::NoTls;
use uuid::Uuid;

fn project_value(source: bool, routing: bool) -> Value {
    let mut value = json!({
     "apiVersion":CASEWORK_API_VERSION,"kind":CASEWORK_KIND,"project":{"id":"acceptance","version":"1"},
     "accessProfiles":{
      "staff":{"actsAs":"staff","principalClaim":"sub","requiredScopes":["casework:review"]},
      "supervisor":{"actsAs":"supervisor","principalClaim":"sub","requiredScopes":["casework:supervise"]},
      "administrator":{"actsAs":"administrator","principalClaim":"sub","requiredScopes":["casework:admin"]},
      "producer":{"actsAs":"requester","principalClaim":"sub","requiredScopes":["casework:request"]}},
     "queues":{"reviews":{"label":"Reviews"},"north":{"label":"North reviews"}},
     "teams":{"review-team":{"label":"Review team","serves":["reviews","north"],"memberProfiles":["staff"],"supervisorProfiles":["supervisor"]}},
     "clocks":{"deadline":{"type":"subject","anchor":{"type":"request-accepted"},"after":{"hours":48}}},
     "reviewPolicies":{"notice-review":{"version":"1","purpose":"approval","context":{"mode":"submitted"},
      "stages":[{"id":"review","queue":"reviews","decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true}],
      "clocks":["deadline"],"retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":90},
      "outcomes":{"approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"},"rejected":{"label":"Reject","settlement":"rejected","reasonRequired":true,"publicReason":"required"}},
      "displaySchema":{"type":"object","additionalProperties":false,"required":["title","region"],"properties":{"title":{"type":"string","maxLength":160},"region":{"type":"string","maxLength":20}}}}},
     "trustedProducers":{"notice-service":{"profile":"producer","issuer":"https://issuer.test","subject":"notice-service","trustedInitiatorIssuer":"https://issuer.test","trustedInitiatorPrincipalClaim":"sub","sourceNamespaces":["notice-source"],"reviewPolicies":["notice-review"],"retention":{"receiptRetentionDays":7}}}
    });
    if source {
        let bytes = registry_platform_canonical_json::canonicalize_json(
            &value["reviewPolicies"]["notice-review"]["displaySchema"],
        )
        .unwrap();
        value["reviewPolicies"]["notice-review"]["context"] = json!({"mode":"current-source","provider":"notice-context","contract":{"id":"notice-context-v1","revision":ContentDigest::for_bytes(b"producer-v1"),"schemaDigest":ContentDigest::for_bytes(&bytes)}});
        value["contextProviders"] = json!({"notice-context":{"capabilities":["human-display","service-status","routing-context","task-grant-context"],"sourceNamespace":"notice-source","deploymentRef":"notices","serviceProfiles":{"service-status":"status","routing-context":"routing","task-grant-context":"grants"}}});
    }
    if routing {
        value["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Route north notices locally","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"}]);
    }
    value
}
fn decode(value: &Value) -> CaseworkProject {
    CaseworkProject::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}
fn actor(subject: &str, role: CaseworkActsAs) -> ActorContext {
    ActorContext {
        principal: IssuerPrincipal {
            issuer: "https://issuer.test".into(),
            subject: subject.into(),
        },
        profile_id: match role {
            CaseworkActsAs::Staff => "staff",
            CaseworkActsAs::Supervisor => "supervisor",
            CaseworkActsAs::Administrator => "administrator",
            CaseworkActsAs::Requester => "producer",
            CaseworkActsAs::Operator => "operator",
            CaseworkActsAs::Recovery => "recovery",
        }
        .into(),
        role,
    }
}
#[derive(Default)]
struct ProviderState {
    hidden: Mutex<BTreeSet<String>>,
    references: Mutex<BTreeMap<String, String>>,
    routing: Mutex<Vec<ServiceContextRequest>>,
    human_reads: AtomicUsize,
    status_reads: AtomicUsize,
    stop_on_status: Mutex<Option<tokio::sync::watch::Sender<bool>>>,
    unavailable: AtomicBool,
    unavailable_cases: Mutex<BTreeSet<String>>,
    moved: AtomicBool,
    extra_fields: AtomicBool,
}
struct SubstituteProvider(Arc<ProviderState>);
#[async_trait]
impl ReviewContextProvider for SubstituteProvider {
    fn provider_id(&self) -> &str {
        "notice-context"
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        &[
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
            ReviewContextCapability::RoutingContext,
            ReviewContextCapability::TaskGrantContext,
        ]
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.0.human_reads.fetch_add(1, Ordering::SeqCst);
        // This source accepts only the exact caller credential/profile; no service fallback.
        if request.credential.expose() != "human-source-token"
            || request.source_profile_id != "source-staff"
        {
            return Err(ReviewContextError::Denied);
        }
        if self
            .0
            .hidden
            .lock()
            .unwrap()
            .contains(&request.identity.subject.id)
        {
            return Err(ReviewContextError::Concealed);
        }
        if self.0.unavailable.load(Ordering::SeqCst)
            || self
                .0
                .unavailable_cases
                .lock()
                .unwrap()
                .contains(&request.identity.subject.id)
        {
            return Err(ReviewContextError::Unavailable);
        }
        let mut identity = request.identity.clone();
        if self.0.moved.load(Ordering::SeqCst) {
            identity.subject.version = "successor".into();
        }
        Ok(HumanDisplayObservation {
            additional_forms: Default::default(),
            messages: None,
            office_unread_messages: None,
            answers: Default::default(),
            identity,
            reviewable: true,
            display_reference: Some(
                self.0
                    .references
                    .lock()
                    .unwrap()
                    .get(&request.identity.subject.id)
                    .cloned()
                    .unwrap_or_else(|| request.identity.subject.id.clone()),
            ),
            fields: BTreeMap::from([
                ("title".into(), json!("Private notice")),
                ("region".into(), json!("north")),
            ]),
        })
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.0.status_reads.fetch_add(1, Ordering::SeqCst);
        if let Some(stop) = self.0.stop_on_status.lock().unwrap().take() {
            stop.send_replace(true);
        }
        if self.0.unavailable.load(Ordering::SeqCst) {
            return Err(ReviewContextError::Unavailable);
        }
        let mut identity = identity.clone();
        if self.0.moved.load(Ordering::SeqCst) {
            identity.contract.revision = ContentDigest::for_bytes(b"changed-producer");
        }
        Ok(ServiceStatusObservation {
            identity,
            reviewable: true,
        })
    }
    async fn routing_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        assert_eq!(request.purpose, "review-task-routing");
        assert_eq!(request.fields, vec!["region"]);
        assert_eq!(request.task_revision, 1);
        self.0.routing.lock().unwrap().push(request.clone());
        let mut fields = BTreeMap::from([("region".into(), json!("north"))]);
        if self.0.extra_fields.load(Ordering::SeqCst) {
            fields.insert("unrequested-secret".into(), json!("private"));
        }
        Ok(ServiceContextObservation {
            request: request.clone(),
            reviewable: true,
            fields,
        })
    }
    async fn task_grant_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        assert_eq!(request.purpose, "task-grant-recheck");
        Ok(ServiceContextObservation {
            request: request.clone(),
            reviewable: true,
            fields: request
                .fields
                .iter()
                .map(|f| (f.clone(), json!("north")))
                .collect(),
        })
    }
}
struct Fixture {
    service: CaseworkService,
    store: PostgresStore,
    db: tokio_postgres::Client,
    project: CaseworkProject,
    state: Arc<ProviderState>,
    audit: AuditCapture,
}
impl Fixture {
    async fn new(value: Value) -> Self {
        let base = std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
            .expect("disposable review database required");
        Self::at_database(value, &base).await
    }

    async fn at_database(value: Value, base: &str) -> Self {
        let schema = format!("acceptance_{}", Uuid::new_v4().simple());
        let (admin, connection) = tokio_postgres::connect(base, NoTls).await.unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        admin
            .batch_execute(&format!("CREATE SCHEMA {schema}"))
            .await
            .unwrap();
        let separator = if base.contains('?') { '&' } else { '?' };
        let scoped = format!("{base}{separator}options=-csearch_path%3D{schema}");
        let variable = format!("CASEWORK_ACCEPTANCE_{}", Uuid::new_v4().simple()).to_uppercase();
        std::env::set_var(&variable, &scoped);
        let secrets = SecretResolver::new([SecretProvider::Environment], "/private/tmp").unwrap();
        let config = DatabaseConfig {
            runtime_url_ref: format!("secret:env/{variable}"),
            migration_url_ref: format!("secret:env/{variable}"),
            ca_bundle_ref: None,
            transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
        };
        let (audit, capture) = CaseworkAudit::capture();
        let migration = PostgresStore::connect_migration(&config, &secrets, None)
            .unwrap()
            .with_audit(audit.clone());
        migration.migrate().await.unwrap();
        let store = PostgresStore::connect_runtime(&config, &secrets, None)
            .unwrap()
            .with_audit(audit);
        let (db, connection) = tokio_postgres::connect(&scoped, NoTls).await.unwrap();
        tokio::spawn(async move { connection.await.unwrap() });
        db.batch_execute("INSERT INTO casework_teams(team_id,revision) VALUES('review-team',1); INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('reviews','review-team',1),('north','review-team',1); INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('review-team','https://issuer.test','a','staff'),('review-team','https://issuer.test','b','staff'),('review-team','https://issuer.test','supervisor','supervisor');").await.unwrap();
        let project = decode(&value);
        let state = Arc::new(ProviderState::default());
        let providers = if project.context_providers.is_empty() {
            vec![]
        } else {
            vec![Arc::new(SubstituteProvider(Arc::clone(&state))) as Arc<dyn ReviewContextProvider>]
        };
        let service = CaseworkService::new(store.clone(), project.clone(), providers).unwrap();
        Self {
            service,
            store,
            db,
            project,
            state,
            audit: capture,
        }
    }
    fn request(&self, id: &str) -> ReviewCreateRequest {
        ReviewCreateRequest {
            policy: self
                .project
                .compile_policy("notice-review")
                .unwrap()
                .binding()
                .into(),
            subject: SubjectBinding {
                source: "notice-source".into(),
                subject_type: "notice".into(),
                id: id.into(),
                version: "1".into(),
                digest: ContentDigest::for_bytes(id.as_bytes()),
            },
            requester_reference: format!("ref-{id}"),
            title: None,
            initiator: Some(HumanIdentity {
                issuer: "https://issuer.test".into(),
                principal_claim: "sub".into(),
                subject: "initiator".into(),
            }),
            changed_inputs: None,
            compared_submission_digest: None,
            work: None,
            context: if self.project.context_providers.is_empty() {
                ReviewContext::Submitted {
                    snapshot: json!({"title":"Private notice","region":"north"}),
                }
            } else {
                ReviewContext::CurrentSource {
                    binding: SourceContextBinding {
                        reference: format!("notices:{id}:1"),
                    },
                }
            },
            result_constraints: None,
            first_submitted_at: None,
        }
    }
    async fn create(&self, id: &str) -> ReviewRequestAccepted {
        self.service
            .create_review_request(
                &actor("notice-service", CaseworkActsAs::Requester),
                self.request(id),
                &format!("create-{id}"),
            )
            .await
            .unwrap()
            .accepted
    }
    async fn task(&self, request: Uuid) -> Uuid {
        self.db.query_one("SELECT task_id FROM casework_review_tasks WHERE request_id=$1 AND state IN('open','claimed') ORDER BY stage_index,slot DESC LIMIT 1",&[&request]).await.unwrap().get(0)
    }
    fn profile(&self) -> Option<&str> {
        if self.project.context_providers.is_empty() {
            None
        } else {
            Some("source-staff")
        }
    }
    async fn claim(&self, task: Uuid, who: &str) -> ReviewTask {
        self.service
            .claim_review_task(
                &actor(who, CaseworkActsAs::Staff),
                task,
                self.profile(),
                "human-source-token",
                1,
                &format!("claim-{who}-{task}"),
            )
            .await
            .unwrap()
    }
    async fn holders(&self) -> Vec<(Uuid, Option<String>, i64)> {
        self.db.query("SELECT task_id,holder_subject,revision FROM casework_review_tasks ORDER BY task_id",&[]).await.unwrap().into_iter().map(|r|(r.get(0),r.get(1),r.get(2))).collect()
    }
}

#[tokio::test]
async fn exact_policy_admission_and_independent_producer_authority() {
    let f = Fixture::new(project_value(false, false)).await;
    let mut request = f.request("notice");
    request.policy.digest = Some(ContentDigest::for_bytes(b"wrong-policy"));
    assert!(matches!(
        f.service
            .create_review_request(
                &actor("notice-service", CaseworkActsAs::Requester),
                request,
                "mismatch"
            )
            .await,
        Err(ReviewRuntimeError::PolicyMismatch)
    ));
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
    assert!(matches!(
        f.service
            .create_review_request(
                &actor("a", CaseworkActsAs::Staff),
                f.request("notice"),
                "reviewer-create"
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    let accepted = f.create("notice").await;
    assert!(f.request("notice").policy.matches(&accepted.policy));
    let recovered = f
        .service
        .create_review_request(
            &actor("notice-service", CaseworkActsAs::Requester),
            f.request("notice"),
            "create-notice",
        )
        .await
        .unwrap();
    assert!(recovered.recovered);
    assert_eq!(accepted, recovered.accepted);
    assert!(matches!(
        f.service
            .review_result(
                &actor("other-producer", CaseworkActsAs::Requester),
                accepted.request_id
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile))
    ));
    assert!(matches!(
        f.service
            .claim_review_task(
                &actor("notice-service", CaseworkActsAs::Requester),
                f.task(accepted.request_id).await,
                None,
                "",
                1,
                "producer-claim"
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
}
#[tokio::test]
async fn current_policy_selection_recovers_before_updates_and_requires_live_authority() {
    let f = Fixture::new(project_value(false, false)).await;
    let producer = actor("notice-service", CaseworkActsAs::Requester);
    let mut request = f.request("current-policy");
    request.policy = PolicySelection::current("notice-review");
    let digest = submission_digest("notice-service", "notice-source", &request).unwrap();
    let accepted = f
        .service
        .create_review_request(&producer, request.clone(), "current-policy")
        .await
        .unwrap()
        .accepted;
    assert_eq!(
        accepted.policy,
        f.project.compile_policy("notice-review").unwrap().binding()
    );
    assert_eq!(accepted.submission_digest, digest);

    let mut value = project_value(false, false);
    value["reviewPolicies"]["notice-review"]["version"] = json!("2");
    // New work now requires different context, while the original acceptance stays usable.
    value["reviewPolicies"]["notice-review"]["displaySchema"]["required"] =
        json!(["title", "region", "reason"]);
    value["reviewPolicies"]["notice-review"]["displaySchema"]["properties"]["reason"] =
        json!({"type":"string"});
    let changed = CaseworkService::new(
        f.store.clone(),
        decode(&value),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    for key in ["current-policy", "recovered-by-original-submission"] {
        let recovered = changed
            .create_review_request(&producer, request.clone(), key)
            .await
            .unwrap();
        assert!(recovered.recovered);
        assert_eq!(recovered.accepted, accepted);
    }
    let view = changed
        .review_request(&producer, accepted.request_id)
        .await
        .unwrap();
    assert_eq!(view.policy, accepted.policy);
    assert_eq!(view.submission_digest, digest);
    let mut rewritten_selector = request.clone();
    rewritten_selector.policy = accepted.policy.clone().into();
    assert!(matches!(
        changed
            .create_review_request(&producer, rewritten_selector.clone(), "current-policy")
            .await,
        Err(ReviewRuntimeError::IdempotencyConflict)
    ));
    assert!(matches!(
        changed
            .create_review_request(&producer, rewritten_selector, "rewritten-selector")
            .await,
        Err(ReviewRuntimeError::SubmissionConflict)
    ));
    let task = f.task(accepted.request_id).await;
    let held = f.claim(task, "a").await;
    changed
        .decide_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            held.revision,
            "current-policy-approve",
        )
        .await
        .unwrap();
    let ReviewResultRead::Available(result) = changed
        .review_result(&producer, accepted.request_id)
        .await
        .unwrap()
    else {
        panic!("terminal result")
    };
    assert_eq!(result.policy, accepted.policy);
    assert_eq!(result.submission_digest, digest);
    let mut fresh = f.request("new-current-policy");
    fresh.policy = PolicySelection::current("notice-review");
    assert!(matches!(
        changed
            .create_review_request(&producer, fresh.clone(), "new-current-policy")
            .await,
        Err(ReviewRuntimeError::Validation(_))
    ));
    fresh.policy = f
        .project
        .compile_policy("notice-review")
        .unwrap()
        .binding()
        .into();
    assert!(matches!(
        changed
            .create_review_request(&producer, fresh, "strict-old-policy")
            .await,
        Err(ReviewRuntimeError::PolicyMismatch)
    ));

    let mut compatible = f.request("compatible-current-policy");
    compatible.policy = PolicySelection::current("notice-review");
    if let ReviewContext::Submitted { snapshot } = &mut compatible.context {
        snapshot["reason"] = json!("Required by the new policy");
    }
    let next = changed
        .create_review_request(&producer, compatible, "compatible-current-policy")
        .await
        .unwrap()
        .accepted;
    assert_eq!(next.policy.version, "2");
    assert_ne!(next.policy.digest, accepted.policy.digest);

    let mut revoked = f.project.clone();
    revoked.trusted_producers[0].subject = "replacement-producer".into();
    let revoked = CaseworkService::new(
        f.store.clone(),
        revoked,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    assert!(matches!(
        revoked
            .create_review_request(&producer, request, "current-policy")
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::AccessProfile))
    ));
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        2
    );
}

#[tokio::test]
async fn concurrent_current_policy_acceptance_freezes_one_binding_and_refuses_incompatible_context()
{
    let f = Fixture::new(project_value(false, false)).await;
    let mut value = project_value(false, false);
    value["reviewPolicies"]["notice-review"]["version"] = json!("2");
    let next = CaseworkService::new(
        f.store.clone(),
        decode(&value),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    let producer = actor("notice-service", CaseworkActsAs::Requester);
    let mut request = f.request("concurrent-current");
    request.policy = PolicySelection::current("notice-review");
    let (first, second) = tokio::join!(
        f.service
            .create_review_request(&producer, request.clone(), "concurrent-current"),
        next.create_review_request(&producer, request.clone(), "concurrent-current")
    );
    let first = first.unwrap();
    let second = second.unwrap();
    assert_eq!(first.accepted, second.accepted);
    assert_ne!(first.recovered, second.recovered);
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    let mut incompatible = f.request("incompatible-context");
    incompatible.policy = PolicySelection::current("notice-review");
    incompatible.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "other-source".into(),
        },
    };
    assert!(matches!(
        f.service
            .create_review_request(&producer, incompatible, "incompatible-context")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
    let mut wrong_subject = f.request("incompatible-subject");
    wrong_subject.policy = PolicySelection::current("notice-review");
    wrong_subject.subject.source = "untrusted-source".into();
    assert!(matches!(
        f.service
            .create_review_request(&producer, wrong_subject, "incompatible-subject")
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
}

#[tokio::test]
async fn submitted_two_stage_review_pins_policy_receipts_and_terminal_feed() {
    let mut value = project_value(false, false);
    let mut second = value["reviewPolicies"]["notice-review"]["stages"][0].clone();
    second["id"] = json!("independent");
    second["excludePreviousStageReviewers"] = json!(true);
    value["reviewPolicies"]["notice-review"]["stages"]
        .as_array_mut()
        .unwrap()
        .push(second);
    let f = Fixture::new(value).await;
    let accepted = f.create("two-stage").await;
    let task = f.task(accepted.request_id).await;
    let held = f.claim(task, "a").await;
    let decision = ReviewTaskDecisionRequest {
        decision: DecisionKind::Approve {
            outcome: "approved".into(),
            public_reason: None,
        },
    };
    let transition = f
        .service
        .decide_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            decision.clone(),
            None,
            "",
            held.revision,
            "first-decision",
        )
        .await
        .unwrap();
    assert!(matches!(transition, ReviewTransition::StageAdvanced { .. }));
    let second = f.task(accepted.request_id).await;
    assert!(matches!(
        f.service
            .claim_review_task(
                &actor("a", CaseworkActsAs::Staff),
                second,
                None,
                "",
                1,
                "same-reviewer"
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties
        ))
    ));
    let held = f.claim(second, "b").await;
    f.service
        .decide_review_task(
            &actor("b", CaseworkActsAs::Staff),
            second,
            decision,
            None,
            "",
            held.revision,
            "final-decision",
        )
        .await
        .unwrap();
    let receipt = f
        .service
        .review_task(&actor("a", CaseworkActsAs::Staff), task, None, "")
        .await
        .unwrap()
        .decision_receipt
        .unwrap();
    assert_eq!(receipt.policy, accepted.policy);
    for table in ["casework_review_results", "casework_review_terminal_events"] {
        assert_eq!(
            f.db.query_one(
                &format!("SELECT count(*) FROM {table} WHERE request_id=$1"),
                &[&accepted.request_id]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
            1
        );
    }
    let feed = f
        .service
        .review_result_feed(
            &actor("notice-service", CaseworkActsAs::Requester),
            None,
            100,
        )
        .await
        .unwrap();
    assert_eq!(feed.items.len(), 1);
    assert_eq!(feed.items[0].request_id, accepted.request_id);
    let ReviewResultRead::Available(result) = f
        .service
        .review_result(
            &actor("notice-service", CaseworkActsAs::Requester),
            accepted.request_id,
        )
        .await
        .unwrap()
    else {
        panic!("terminal result")
    };
    assert_eq!(result.policy, accepted.policy);
    let published = serde_json::to_string(&f.audit.entries()).unwrap();
    assert!(!published.contains("Private notice"));
    assert!(!published.contains("human-source-token"));
}
#[tokio::test]
async fn approvals_in_one_stage_must_agree_on_the_outcome_they_release() {
    let mut value = project_value(false, false);
    value["reviewPolicies"]["notice-review"]["stages"][0]["requiredApprovals"] = json!(2);
    value["reviewPolicies"]["notice-review"]["outcomes"]["approved-with-conditions"] = json!({"label":"Approve with conditions","settlement":"approved","reasonRequired":false,"publicReason":"required"});
    let f = Fixture::new(value).await;
    let accepted = f.create("agreeing").await;
    let with_conditions = ReviewTaskDecisionRequest {
        decision: DecisionKind::Approve {
            outcome: "approved-with-conditions".into(),
            public_reason: Some("Renew the permit within a year.".into()),
        },
    };
    let first = f.task(accepted.request_id).await;
    let held = f.claim(first, "a").await;
    f.service
        .decide_review_task(
            &actor("a", CaseworkActsAs::Staff),
            first,
            with_conditions.clone(),
            None,
            "",
            held.revision,
            "first-approval",
        )
        .await
        .unwrap();
    let second = f.task(accepted.request_id).await;
    assert_ne!(first, second);
    let held = f.claim(second, "b").await;
    let refused = f
        .service
        .decide_review_task(
            &actor("b", CaseworkActsAs::Staff),
            second,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            held.revision,
            "differing-approval",
        )
        .await;
    let Err(ReviewRuntimeError::Validation(error)) = refused else {
        panic!("a differing approval must be refused: {refused:?}");
    };
    assert_eq!(error.path, "$.outcome");
    assert_eq!(error.reason, ReviewValidationReason::ApprovalOutcomeDiffers);
    assert_eq!(&*error.allowed, ["approved-with-conditions".to_owned()]);
    assert_eq!(
        f.db.query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE request_id=$1",
            &[&accepted.request_id]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    let transition = f
        .service
        .decide_review_task(
            &actor("b", CaseworkActsAs::Staff),
            second,
            with_conditions,
            None,
            "",
            held.revision,
            "agreeing-approval",
        )
        .await
        .unwrap();
    let ReviewTransition::Settled {
        settlement:
            ReviewSettlement::Approved {
                outcome,
                public_reason,
                result: None,
            },
    } = transition
    else {
        panic!("agreeing approvals settle the request: {transition:?}");
    };
    assert_eq!(outcome, "approved-with-conditions");
    assert_eq!(
        public_reason.as_deref(),
        Some("Renew the permit within a year.")
    );
}
#[tokio::test]
async fn reference_selection_conceals_before_sort_and_rejects_stale_continuation() {
    let f = Fixture::new(project_value(true, false)).await;
    for id in ["z", "a", "hidden"] {
        f.create(id).await;
    }
    f.state.hidden.lock().unwrap().insert("hidden".into());
    let query = ReviewStaffingQuery {
        sort: ReviewTaskSort::Reference,
        limit: Some(1),
        ..Default::default()
    };
    let first = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            query.clone(),
        )
        .await
        .unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].subject.id, "a");
    let cursor = first.next_cursor.unwrap();
    let hidden = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            ReviewStaffingQuery {
                reference: Some("hidden".into()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(hidden.items.is_empty());
    f.state
        .references
        .lock()
        .unwrap()
        .insert("z".into(), "0".into());
    assert!(matches!(
        f.service
            .review_staffing_tasks(
                &actor("a", CaseworkActsAs::Staff),
                Some("source-staff"),
                "human-source-token",
                ReviewStaffingQuery {
                    cursor: Some(cursor),
                    ..query
                }
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    let denied = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "service-token",
            Default::default(),
        )
        .await
        .unwrap();
    assert!(denied.items.is_empty());
    let request = f.request("z");
    let exact = ReviewStaffingQuery {
        subject_source: Some(request.subject.source),
        subject_type: Some(request.subject.subject_type),
        subject_id: Some(request.subject.id),
        subject_version: Some(request.subject.version),
        subject_digest: Some(request.subject.digest),
        ..Default::default()
    };
    let exact = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            exact,
        )
        .await
        .unwrap();
    assert_eq!(exact.items.len(), 1);
}
#[tokio::test]
async fn current_source_routing_is_purpose_bound_once_and_never_persists_fields() {
    let mut value = project_value(true, true);
    value["reviewPolicies"]["notice-review"]["stages"][0]["requiredApprovals"] = json!(2);
    let f = Fixture::new(value).await;
    let accepted = f.create("routed").await;
    let calls = f.state.routing.lock().unwrap().clone();
    assert_eq!(calls.len(), 2);
    assert_ne!(calls[0].task_id, calls[1].task_id);
    assert!(calls
        .iter()
        .all(|c| c.policy == accepted.policy && c.request_id == accepted.request_id));
    let rows =
        f.db.query(
            "SELECT queue_id FROM casework_review_tasks WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap();
    assert!(rows.iter().all(|r| r.get::<_, String>(0) == "north"));
    let context: Value =
        f.db.query_one(
            "SELECT context FROM casework_review_requests WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert!(context.get("snapshot").is_none());
    assert!(!serde_json::to_string(&context)
        .unwrap()
        .contains("Private notice"));
    f.service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(f.state.routing.lock().unwrap().len(), 2);
    let f = Fixture::new(project_value(true, true)).await;
    f.state.extra_fields.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.service
            .create_review_request(
                &actor("notice-service", CaseworkActsAs::Requester),
                f.request("widened"),
                "widened"
            )
            .await,
        Err(ReviewRuntimeError::SourceInvalid)
    ));
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
}
#[tokio::test]
async fn caseload_preview_apply_is_atomic_revision_fenced_and_recoverable() {
    let f = Fixture::new(project_value(false, false)).await;
    for id in ["one", "two"] {
        let accepted = f.create(id).await;
        f.claim(f.task(accepted.request_id).await, "a").await;
    }
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let movement = ReviewCaseloadMoveRequest {
        from: actor("a", CaseworkActsAs::Staff).principal,
        to: actor("b", CaseworkActsAs::Staff).principal,
        queue: None,
        reason: "Balance today's caseload".into(),
    };
    let preview = f
        .service
        .preview_review_caseload(&supervisor, None, "", movement.clone())
        .await
        .unwrap();
    assert_eq!(preview.tasks.len(), 2);
    f.db.execute(
        "UPDATE casework_review_tasks SET revision=revision+1 WHERE task_id=$1",
        &[&preview.tasks[0].task_id],
    )
    .await
    .unwrap();
    let before = f.holders().await;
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
        Err(ReviewRuntimeError::RevisionConflict)
    ));
    assert_eq!(before, f.holders().await);
    let preview = f
        .service
        .preview_review_caseload(&supervisor, None, "", movement)
        .await
        .unwrap();
    let apply = ReviewCaseloadApplyRequest {
        preview_id: preview.preview_id,
    };
    let result = f
        .service
        .apply_review_caseload(&supervisor, None, "", apply.clone())
        .await
        .unwrap();
    assert_eq!(result.moved.len(), 2);
    assert!(f
        .holders()
        .await
        .iter()
        .all(|(_, holder, _)| holder.as_deref() == Some("b")));
    assert_eq!(
        f.service
            .apply_review_caseload(&supervisor, None, "", apply)
            .await
            .unwrap(),
        result
    );
}
/// Every preview takes its first connection before any of them gets further,
/// so a preview that kept it while asking for another would leave none free.
#[tokio::test]
async fn as_many_caseload_previews_as_pool_connections_all_finish() {
    let f = Fixture::new(project_value(false, false)).await;
    let accepted = f.create("one").await;
    let task = f.task(accepted.request_id).await;
    f.claim(task, "a").await;
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let movement = ReviewCaseloadMoveRequest {
        from: actor("a", CaseworkActsAs::Staff).principal,
        to: actor("b", CaseworkActsAs::Staff).principal,
        queue: None,
        reason: "Balance today's caseload".into(),
    };
    let connections = DatabasePoolConfig::effective_maximum_connections(None);
    let previews = futures::future::join_all((0..connections).map(|_| {
        f.service
            .preview_review_caseload(&supervisor, None, "", movement.clone())
    }))
    .await;
    assert_eq!(previews.len(), connections);
    for preview in previews {
        let preview = preview.expect("a preview never waits for a second connection");
        assert_eq!(preview.tasks.len(), 1);
        assert_eq!(preview.tasks[0].task_id, task);
    }
}
#[tokio::test]
async fn a_caseload_preview_checks_the_team_before_it_reads_the_caseload() {
    let f = Fixture::new(project_value(false, false)).await;
    f.db.batch_execute(
        "INSERT INTO casework_teams(team_id,revision) VALUES('other-team',1);
         INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('other','other-team',1);
         INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES
             ('other-team','https://issuer.test','other-none','staff'),
             ('other-team','https://issuer.test','other-some','staff'),
             ('other-team','https://issuer.test','other-many','staff');",
    )
    .await
    .unwrap();
    for index in 0..102 {
        let accepted = f.create(&format!("caseload-{index}")).await;
        f.claim(f.task(accepted.request_id).await, "a").await;
    }
    // Hand `tasks` of the claimed tasks to one person on one queue.
    let hold = |subject: &'static str, queue: &'static str, tasks: i64| {
        let db = &f.db;
        async move {
            db.execute(
                "UPDATE casework_review_tasks SET holder_subject=$1,queue_id=$2 WHERE task_id IN
                     (SELECT task_id FROM casework_review_tasks ORDER BY task_id LIMIT $3)",
                &[&subject, &queue, &tasks],
            )
            .await
            .unwrap();
        }
    };
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let preview = |from: &str, queue: Option<&str>| {
        let movement = ReviewCaseloadMoveRequest {
            from: actor(from, CaseworkActsAs::Staff).principal,
            to: actor(if from == "b" { "a" } else { "b" }, CaseworkActsAs::Staff).principal,
            queue: queue.map(Into::into),
            reason: "Balance today's caseload".into(),
        };
        f.service
            .preview_review_caseload(&supervisor, None, "", movement)
    };

    // The supervisor's own team: too broad, some, and none.
    assert!(matches!(
        preview("a", None).await,
        Err(ReviewRuntimeError::QueryTooBroad)
    ));
    hold("other-many", "other", 101).await;
    assert_eq!(preview("a", None).await.unwrap().tasks.len(), 1);
    assert!(preview("b", None).await.unwrap().tasks.is_empty());
    assert!(preview("b", Some("reviews"))
        .await
        .unwrap()
        .tasks
        .is_empty());

    // A person outside the team is not found.
    for (from, queue) in [
        ("nobody", None),
        ("nobody", Some("reviews")),
        ("b", Some("other")),
        ("other-none", None),
        ("other-many", None),
        ("other-many", Some("other")),
    ] {
        assert!(
            matches!(
                preview(from, queue).await,
                Err(ReviewRuntimeError::NotFound)
            ),
            "{from} {queue:?}"
        );
    }
    hold("other-some", "other", 1).await;
    assert!(matches!(
        preview("other-some", None).await,
        Err(ReviewRuntimeError::NotFound)
    ));

    // A person who left the team still holds its tasks, so the supervisor
    // can still move them.
    f.db.execute(
        "DELETE FROM casework_memberships WHERE subject='a' AND team_id='review-team'",
        &[],
    )
    .await
    .unwrap();
    assert_eq!(preview("a", None).await.unwrap().tasks.len(), 1);
}
/// Seconds between a staffing preview's `applied_at` and its `expires_at`.
async fn applied_retention_seconds(f: &Fixture, preview_id: Uuid) -> f64 {
    f.db.query_one("SELECT extract(epoch FROM expires_at-applied_at)::float8 FROM casework_review_staffing_previews WHERE preview_id=$1",&[&preview_id]).await.unwrap().get(0)
}
/// Move a staffing preview's stored times back by `minutes`, as if it had
/// been previewed and applied that long ago.
async fn age_staffing_preview(f: &Fixture, preview_id: Uuid, minutes: i32) {
    f.db.execute("UPDATE casework_review_staffing_previews SET expires_at=expires_at-make_interval(mins=>$2),applied_at=applied_at-make_interval(mins=>$2) WHERE preview_id=$1",&[&preview_id,&minutes]).await.unwrap();
}
async fn staffing_preview_exists(f: &Fixture, preview_id: Uuid) -> bool {
    f.db.query_one(
        "SELECT count(*) FROM casework_review_staffing_previews WHERE preview_id=$1",
        &[&preview_id],
    )
    .await
    .unwrap()
    .get::<_, i64>(0)
        == 1
}
#[tokio::test]
async fn applied_caseload_preview_replays_for_a_day_across_directory_changes() {
    let f = Fixture::new(project_value(false, false)).await;
    for id in ["one", "two"] {
        let accepted = f.create(id).await;
        f.claim(f.task(accepted.request_id).await, "a").await;
    }
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let preview = f
        .service
        .preview_review_caseload(
            &supervisor,
            None,
            "",
            ReviewCaseloadMoveRequest {
                from: actor("a", CaseworkActsAs::Staff).principal,
                to: actor("b", CaseworkActsAs::Staff).principal,
                queue: None,
                reason: "Cover absence".into(),
            },
        )
        .await
        .unwrap();
    let apply = ReviewCaseloadApplyRequest {
        preview_id: preview.preview_id,
    };
    let result = f
        .service
        .apply_review_caseload(&supervisor, None, "", apply.clone())
        .await
        .unwrap();
    let lifetime = applied_retention_seconds(&f, preview.preview_id).await;
    assert!((lifetime - 86_400.0).abs() < 5.0, "{lifetime}");
    // An hour later the 15-minute preview window is long gone, the Directory
    // has moved on, and the lost response is still recoverable.
    age_staffing_preview(&f, preview.preview_id, 60).await;
    f.db.execute(
        "UPDATE casework_meta SET directory_revision=directory_revision+1",
        &[],
    )
    .await
    .unwrap();
    f.service.erase_expired_review_staffing().await.unwrap();
    assert!(staffing_preview_exists(&f, preview.preview_id).await);
    let holders = f.holders().await;
    assert_eq!(
        f.service
            .apply_review_caseload(&supervisor, None, "", apply.clone())
            .await
            .unwrap(),
        result
    );
    assert_eq!(holders, f.holders().await);
    assert_eq!(
        f.audit.responses("review-caseload-moved").last().unwrap()["outcome"],
        "replayed"
    );
    // After the recovery window the result is gone, and the sweep erases it.
    age_staffing_preview(&f, preview.preview_id, 24 * 60).await;
    assert!(matches!(
        f.service
            .apply_review_caseload(&supervisor, None, "", apply)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    f.service.erase_expired_review_staffing().await.unwrap();
    assert!(!staffing_preview_exists(&f, preview.preview_id).await);
}
#[tokio::test]
async fn unapplied_caseload_preview_expires_after_fifteen_minutes() {
    let f = Fixture::new(project_value(false, false)).await;
    let accepted = f.create("one").await;
    f.claim(f.task(accepted.request_id).await, "a").await;
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let preview = f
        .service
        .preview_review_caseload(
            &supervisor,
            None,
            "",
            ReviewCaseloadMoveRequest {
                from: actor("a", CaseworkActsAs::Staff).principal,
                to: actor("b", CaseworkActsAs::Staff).principal,
                queue: None,
                reason: "Cover absence".into(),
            },
        )
        .await
        .unwrap();
    let window = (preview.expires_at - Utc::now()).num_seconds();
    assert!((14 * 60..=15 * 60).contains(&window), "{window}");
    let before = f.holders().await;
    let apply = || {
        f.service.apply_review_caseload(
            &supervisor,
            None,
            "",
            ReviewCaseloadApplyRequest {
                preview_id: preview.preview_id,
            },
        )
    };
    // A pending apply stays fenced by the Directory revision it previewed.
    f.db.execute(
        "UPDATE casework_meta SET directory_revision=directory_revision+1",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        apply().await,
        Err(ReviewRuntimeError::RevisionConflict)
    ));
    assert_eq!(before, f.holders().await);
    age_staffing_preview(&f, preview.preview_id, 16).await;
    assert!(matches!(
        apply().await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert_eq!(before, f.holders().await);
    f.service.erase_expired_review_staffing().await.unwrap();
    assert!(!staffing_preview_exists(&f, preview.preview_id).await);
}
#[tokio::test]
async fn source_visibility_and_directory_authority_are_both_live_at_caseload_apply() {
    let f = Fixture::new(project_value(true, false)).await;
    let accepted = f.create("live").await;
    f.claim(f.task(accepted.request_id).await, "a").await;
    let supervisor = actor("supervisor", CaseworkActsAs::Supervisor);
    let movement = ReviewCaseloadMoveRequest {
        from: actor("a", CaseworkActsAs::Staff).principal,
        to: actor("b", CaseworkActsAs::Staff).principal,
        queue: None,
        reason: "Cover absence".into(),
    };
    let preview = f
        .service
        .preview_review_caseload(
            &supervisor,
            Some("source-staff"),
            "human-source-token",
            movement,
        )
        .await
        .unwrap();
    let before = f.holders().await;
    f.state.hidden.lock().unwrap().insert("live".into());
    assert!(matches!(
        f.service
            .apply_review_caseload(
                &supervisor,
                Some("source-staff"),
                "human-source-token",
                ReviewCaseloadApplyRequest {
                    preview_id: preview.preview_id
                }
            )
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
    assert_eq!(before, f.holders().await);
    f.state.hidden.lock().unwrap().clear();
    f.db.execute(
        "DELETE FROM casework_memberships WHERE subject='supervisor'",
        &[],
    )
    .await
    .unwrap();
    assert!(matches!(
        f.service
            .apply_review_caseload(
                &supervisor,
                Some("source-staff"),
                "human-source-token",
                ReviewCaseloadApplyRequest {
                    preview_id: preview.preview_id
                }
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(before, f.holders().await);
}
#[tokio::test]
async fn provider_failure_refuses_affected_work_while_submitted_review_remains_usable() {
    let f = Fixture::new(project_value(true, false)).await;
    let accepted = f.create("source").await;
    let task = f.task(accepted.request_id).await;
    f.state.unavailable.store(true, Ordering::SeqCst);
    assert!(matches!(
        f.service
            .claim_review_task(
                &actor("a", CaseworkActsAs::Staff),
                task,
                Some("source-staff"),
                "human-source-token",
                1,
                "unavailable"
            )
            .await,
        Err(ReviewRuntimeError::SourceUnavailable)
    ));
    let submitted = decode(&project_value(false, false));
    let service = CaseworkService::new(
        f.store.clone(),
        submitted.clone(),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    let mut request = f.request("standalone");
    request.policy = submitted
        .compile_policy("notice-review")
        .unwrap()
        .binding()
        .into();
    request.context = ReviewContext::Submitted {
        snapshot: json!({"title":"Private notice","region":"north"}),
    };
    let accepted = service
        .create_review_request(
            &actor("notice-service", CaseworkActsAs::Requester),
            request,
            "standalone",
        )
        .await
        .unwrap()
        .accepted;
    service
        .claim_review_task(
            &actor("a", CaseworkActsAs::Staff),
            f.task(accepted.request_id).await,
            None,
            "",
            1,
            "standalone-claim",
        )
        .await
        .unwrap();
}
#[tokio::test]
async fn due_order_holdings_and_pinned_subject_clock_recompute() {
    let f = Fixture::new(project_value(false, false)).await;
    let first = f.create("later").await;
    let second = f.create("earlier").await;
    let first_task = f.task(first.request_id).await;
    let second_task = f.task(second.request_id).await;
    let earlier = Utc::now() + TimeDelta::hours(1);
    f.db.execute(
        "UPDATE casework_review_tasks SET deadline_at=$2 WHERE task_id=$1",
        &[&second_task, &earlier],
    )
    .await
    .unwrap();
    let tasks = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            None,
            "",
            Default::default(),
        )
        .await
        .unwrap();
    assert_eq!(tasks.items[0].task_id, second_task);
    f.claim(first_task, "a").await;
    let holdings = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            None,
            "",
            ReviewStaffingQuery {
                ownership: Some(ReviewTaskOwnership::AssignedToMe),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(holdings.items.len(), 1);
    assert_eq!(holdings.items[0].task_id, first_task);
    let mut active = f.project.clone();
    let ClockPolicy::Subject { after, .. } = &mut active.clocks[0] else {
        panic!()
    };
    *after = registry_casework_core::ElapsedDuration::Hours(1);
    let changed = CaseworkService::new(
        f.store.clone(),
        active,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    let admin = actor("admin", CaseworkActsAs::Administrator);
    let preview = changed
        .preview_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeRequest {
                task_ids: vec![first_task],
            },
        )
        .await
        .unwrap();
    let deadline = preview.tasks[0].deadline_at.unwrap();
    assert!(deadline > Utc::now() + TimeDelta::hours(47));
    let applied = changed
        .apply_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeApplyRequest {
                preview_id: preview.preview_id,
            },
        )
        .await
        .unwrap();
    assert_eq!(applied.tasks[0].deadline_at, Some(deadline));
    assert_eq!(applied.tasks[0].revision, 3);
}
#[tokio::test]
async fn applied_clock_recompute_replays_for_a_day_across_directory_changes() {
    let f = Fixture::new(project_value(false, false)).await;
    let accepted = f.create("clock").await;
    let task = f.task(accepted.request_id).await;
    let admin = actor("admin", CaseworkActsAs::Administrator);
    let preview = f
        .service
        .preview_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeRequest {
                task_ids: vec![task],
            },
        )
        .await
        .unwrap();
    let apply = ReviewClockRecomputeApplyRequest {
        preview_id: preview.preview_id,
    };
    let applied = f
        .service
        .apply_review_clock_recompute(&admin, None, "", apply.clone())
        .await
        .unwrap();
    let lifetime = applied_retention_seconds(&f, preview.preview_id).await;
    assert!((lifetime - 86_400.0).abs() < 5.0, "{lifetime}");
    age_staffing_preview(&f, preview.preview_id, 60).await;
    f.db.execute(
        "UPDATE casework_meta SET directory_revision=directory_revision+1",
        &[],
    )
    .await
    .unwrap();
    f.service.erase_expired_review_staffing().await.unwrap();
    assert!(staffing_preview_exists(&f, preview.preview_id).await);
    let holders = f.holders().await;
    assert_eq!(
        f.service
            .apply_review_clock_recompute(&admin, None, "", apply)
            .await
            .unwrap(),
        applied
    );
    assert_eq!(holders, f.holders().await);
    assert_eq!(
        f.audit
            .responses("review-clocks-recomputed")
            .last()
            .unwrap()["outcome"],
        "replayed"
    );
}
#[tokio::test]
async fn rebinding_a_producer_blocks_its_open_requests() {
    let f = Fixture::new(project_value(false, false)).await;
    f.create("open").await;
    let mut active = f.project.clone();
    active.trusted_producers[0].subject = "replacement".into();
    let open_work = f.store.open_work(&active, &[], &[]).await.unwrap();
    assert_eq!(open_work.reviews.blocked, 1);
    assert!(open_work.reviews.blocked_by[0].reasons[0].contains("producer notice-service"));
}

#[tokio::test]
async fn live_read_budget_requires_narrowing_and_exact_subject_narrows_before_scan() {
    let mut value = project_value(true, false);
    value["inbox"] = json!({"defaultPageSize":1,"maximumSourceReads":2,"maximumCandidateScan":3});
    let f = Fixture::new(value).await;
    for id in ["one", "two", "three"] {
        f.create(id).await;
    }
    f.state.human_reads.store(0, Ordering::SeqCst);
    assert!(matches!(
        f.service
            .review_staffing_tasks(
                &actor("a", CaseworkActsAs::Staff),
                Some("source-staff"),
                "human-source-token",
                ReviewStaffingQuery {
                    sort: ReviewTaskSort::Reference,
                    ..Default::default()
                }
            )
            .await,
        Err(ReviewRuntimeError::QueryTooBroad)
    ));
    assert_eq!(f.state.human_reads.load(Ordering::SeqCst), 0);
    let subject = f.request("three").subject;
    let query = ReviewStaffingQuery {
        subject_source: Some(subject.source),
        subject_type: Some(subject.subject_type),
        subject_id: Some(subject.id),
        subject_version: Some(subject.version),
        subject_digest: Some(subject.digest),
        ..Default::default()
    };
    let page = f
        .service
        .review_staffing_tasks(
            &actor("a", CaseworkActsAs::Staff),
            Some("source-staff"),
            "human-source-token",
            query,
        )
        .await
        .unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].subject.id, "three");
    assert_eq!(f.state.human_reads.load(Ordering::SeqCst), 1);
}
#[tokio::test]
async fn admission_namespace_cannot_substitute_the_pinned_provider_namespace() {
    let mut value = project_value(true, false);
    value["trustedProducers"]["notice-service"]["sourceNamespaces"] =
        json!(["notice-source", "other-source"]);
    let f = Fixture::new(value).await;
    let mut request = f.request("subject");
    request.subject.source = "other-source".into();
    assert!(matches!(
        f.service
            .create_review_request(
                &actor("notice-service", CaseworkActsAs::Requester),
                request,
                "wrong-namespace"
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(
        f.db.query_one("SELECT count(*) FROM casework_review_requests", &[])
            .await
            .unwrap()
            .get::<_, i64>(0),
        0
    );
}
#[tokio::test]
async fn submitted_routing_needs_no_provider_and_request_clocks_do_not_share_round_budget() {
    let f = Fixture::new(project_value(false, true)).await;
    let first = f.create("notice").await;
    let task = f.task(first.request_id).await;
    assert_eq!(
        f.db.query_one(
            "SELECT queue_id FROM casework_review_tasks WHERE task_id=$1",
            &[&task]
        )
        .await
        .unwrap()
        .get::<_, String>(0),
        "north"
    );
    assert!(f.state.routing.lock().unwrap().is_empty());
    let held = f.claim(task, "a").await;
    f.service
        .decide_review_task(
            &actor("a", CaseworkActsAs::Staff),
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "rejected".into(),
                    public_reason: Some("The notice was replaced".into()),
                    reason: Some("Withdraw the original notice".into()),
                    result: None,
                },
            },
            None,
            "",
            held.revision,
            "reject",
        )
        .await
        .unwrap();
    let mut request = f.request("notice");
    request.subject.version = "2".into();
    request.subject.digest = ContentDigest::for_bytes(b"notice-v2");
    let second = f
        .service
        .create_review_request(
            &actor("notice-service", CaseworkActsAs::Requester),
            request,
            "round-two",
        )
        .await
        .unwrap()
        .accepted;
    let rows=f.db.query("SELECT request_id,state,correlation_key FROM casework_review_clock_occurrences ORDER BY created_at",&[]).await.unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].get::<_, Uuid>(0), first.request_id);
    assert_eq!(rows[0].get::<_, String>(1), "completed");
    assert_eq!(rows[1].get::<_, Uuid>(0), second.request_id);
    assert_eq!(rows[1].get::<_, String>(1), "running");
    assert_ne!(rows[0].get::<_, String>(2), rows[1].get::<_, String>(2));
}
#[tokio::test]
async fn clock_recompute_uses_pinned_calendar_and_fences_changed_holiday_inputs() {
    let mut value = project_value(false, false);
    value["calendars"] = json!({"office":{"timezone":"UTC","workingWeekdays":["monday","tuesday","wednesday","thursday","friday","saturday","sunday"],"holidaySet":"office-holidays"}});
    value["clocks"] = json!({"deadline":{"type":"stage","anchor":{"type":"stage-entered"},"calendar":"office","after":{"workingDays":1},"dueTime":"17:00","reminders":{},"steps":[]}});
    let f = Fixture::new(value).await;
    let admin = actor("admin", CaseworkActsAs::Administrator);
    let holiday = HolidaySetDocument {
        holiday_set: "office-holidays".into(),
        revision: 1,
        dates: vec![],
    };
    f.service
        .create_holiday_revision(&admin, &holiday, "holiday-1")
        .await
        .unwrap();
    let accepted = f.create("calendar").await;
    let task = f.task(accepted.request_id).await;
    let original: chrono::DateTime<Utc> =
        f.db.query_one(
            "SELECT deadline_at FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .unwrap()
        .get(0);
    let preview = f
        .service
        .preview_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeRequest {
                task_ids: vec![task],
            },
        )
        .await
        .unwrap();
    let holiday = HolidaySetDocument {
        holiday_set: holiday.holiday_set,
        revision: 2,
        dates: vec![original.format("%Y-%m-%d").to_string()],
    };
    f.service
        .create_holiday_revision(&admin, &holiday, "holiday-2")
        .await
        .unwrap();
    assert!(matches!(
        f.service
            .apply_review_clock_recompute(
                &admin,
                None,
                "",
                ReviewClockRecomputeApplyRequest {
                    preview_id: preview.preview_id
                }
            )
            .await,
        Err(ReviewRuntimeError::RevisionConflict)
    ));
    assert_eq!(
        f.db.query_one(
            "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
            &[&task]
        )
        .await
        .unwrap()
        .get::<_, i64>(0),
        1
    );
    let mut active = f.project.clone();
    let ClockPolicy::Stage { after, .. } = &mut active.clocks[0] else {
        panic!()
    };
    after.working_days = 9;
    let service = CaseworkService::new(
        f.store.clone(),
        active,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .unwrap();
    let preview = service
        .preview_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeRequest {
                task_ids: vec![task],
            },
        )
        .await
        .unwrap();
    let expected = original + TimeDelta::days(1);
    assert_eq!(preview.tasks[0].deadline_at, Some(expected));
    let result = service
        .apply_review_clock_recompute(
            &admin,
            None,
            "",
            ReviewClockRecomputeApplyRequest {
                preview_id: preview.preview_id,
            },
        )
        .await
        .unwrap();
    assert_eq!(result.tasks[0].deadline_at, Some(expected));
    assert!(matches!(
        service
            .preview_review_clock_recompute(
                &actor("a", CaseworkActsAs::Staff),
                None,
                "",
                ReviewClockRecomputeRequest {
                    task_ids: vec![task]
                }
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
}

#[path = "support/independent_staffing_activation.rs"]
mod independent_staffing_activation;

#[path = "support/commit_audit_regressions.rs"]
mod commit_audit_regressions;
#[path = "support/creation_audit_regressions.rs"]
mod creation_audit_regressions;
#[path = "support/maintenance_audit_regressions.rs"]
mod maintenance_audit_regressions;

#[path = "support/clock_progress_regressions.rs"]
mod clock_progress_regressions;
#[path = "support/stalled_document_store.rs"]
mod stalled_document_store;

#[path = "support/authority_closure_regressions.rs"]
mod authority_closure_regressions;

#[path = "support/inbox_pagination.rs"]
mod inbox_pagination;
#[path = "support/work_list_pages.rs"]
mod work_list_pages;
