#![cfg(feature = "postgres-test")]

use std::{
    collections::BTreeMap,
    env,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, Mutex,
    },
};

use async_trait::async_trait;
use axum::{extract::State, http::StatusCode, routing::post, Router};
use chrono::{TimeDelta, Utc};
use registry_casework::{
    claim_review_completion_for_test, dispatch_review_completions_once_for_test,
    finish_review_completion_for_test, validate_retained_completion_destinations_for_test,
    CaseworkService, CompletionBacklog, DatabaseConfig, PostgresStore, ReviewCreateOutcome,
    ReviewResultRead, ReviewRuntimeError, ReviewTaskDecisionRequest, RuntimeError, StoreError,
};
use registry_casework_core::*;
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::{DatabaseTransport, Gated, SecretProvider, SecretResolver};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::Notify;
use tokio_postgres::NoTls;
use tracing::instrument::WithSubscriber;
use tracing_subscriber::fmt::MakeWriter;
use uuid::Uuid;
#[path = "support/ask_limit.rs"]
mod ask_limit;
#[path = "support/schema_backup.rs"]
mod schema_backup;
#[path = "support/source_ask_answers.rs"]
mod source_ask_answers;

struct Fixture {
    service_v1: CaseworkService,
    service_v2: CaseworkService,
    store: PostgresStore,
    database: tokio_postgres::Client,
    producer: ActorContext,
    reviewer_a: ActorContext,
    reviewer_b: ActorContext,
    supervisor: ActorContext,
    source_revoked: Arc<AtomicBool>,
    source_state: Arc<Mutex<bool>>,
    source_read_blocked: Arc<AtomicBool>,
    source_read_started: Arc<Notify>,
    source_read_continue: Arc<Notify>,
    source_advanced: Arc<AtomicBool>,
    application_name: String,
    database_reference: String,
}

#[derive(Clone)]
struct ReviewSource {
    revoked: Arc<AtomicBool>,
    state: Arc<Mutex<bool>>,
    read_blocked: Arc<AtomicBool>,
    read_started: Arc<Notify>,
    read_continue: Arc<Notify>,
    advanced: Arc<AtomicBool>,
}

#[async_trait]
impl ReviewContextProvider for ReviewSource {
    fn provider_id(&self) -> &str {
        "registry"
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
        if self.read_blocked.swap(false, Ordering::SeqCst) {
            self.read_started.notify_one();
            self.read_continue.notified().await;
        }
        if self.revoked.load(Ordering::SeqCst) || request.source_profile_id != "staff" {
            return Err(ReviewContextError::Concealed);
        }
        if request.identity.subject.version != "1" {
            return Err(ReviewContextError::BindingMoved);
        }
        Ok(HumanDisplayObservation {
            additional_forms: Default::default(),
            messages: None,
            office_unread_messages: None,
            answers: Default::default(),
            identity: request.identity.clone(),
            reviewable: *self.state.lock().unwrap(),
            display_reference: None,
            fields: BTreeMap::from([(
                "summary".into(),
                json!(format!("Review {}", request.identity.subject.id)),
            )]),
        })
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        if self.revoked.load(Ordering::SeqCst) {
            return Err(ReviewContextError::Concealed);
        }
        if identity.subject.version != "1" {
            return Err(ReviewContextError::BindingMoved);
        }
        let mut identity = identity.clone();
        if self.advanced.load(Ordering::SeqCst) {
            identity.subject.version = "2".into();
            identity.subject.digest =
                ContentDigest::for_bytes(format!("{}-advanced", identity.subject.id).as_bytes());
        }
        Ok(ServiceStatusObservation {
            identity,
            reviewable: *self.state.lock().unwrap(),
        })
    }
    async fn routing_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        Ok(ServiceContextObservation {
            request: request.clone(),
            reviewable: *self.state.lock().unwrap(),
            fields: request
                .fields
                .iter()
                .map(|field| {
                    (
                        field.clone(),
                        json!(format!("Review {}", request.identity.subject.id)),
                    )
                })
                .collect(),
        })
    }
    async fn task_grant_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        self.routing_context(request).await
    }
}

fn current_source(project: &mut CaseworkProject) {
    project.context_providers = vec![ReviewContextProviderPolicy {
        id: "registry".into(),
        description: None,
        capabilities: vec![
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
            ReviewContextCapability::RoutingContext,
            ReviewContextCapability::TaskGrantContext,
        ],
        source_namespace: "registry".into(),
        deployment_ref: "registry".into(),
        service_profiles: BTreeMap::from([
            (
                ReviewContextCapability::ServiceStatus,
                "status-reader".into(),
            ),
            (
                ReviewContextCapability::RoutingContext,
                "routing-reader".into(),
            ),
            (
                ReviewContextCapability::TaskGrantContext,
                "grant-reader".into(),
            ),
        ]),
    }];
    for policy in &mut project.review_policies {
        policy.context = ReviewContextPolicy::CurrentSource {
            provider: "registry".into(),
            contract: ReviewContextContract {
                id: "registry-review-context".into(),
                revision: ContentDigest::for_bytes(b"registry-review-context-v1"),
                schema_digest: ContentDigest::for_bytes(
                    &registry_platform_canonical_json::canonicalize_json(&policy.display_schema)
                        .unwrap(),
                ),
            },
        };
    }
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

struct CapturedLogWriter(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogWriter {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().expect("log capture").extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for CapturedLogs {
    type Writer = CapturedLogWriter;

    fn make_writer(&'writer self) -> Self::Writer {
        CapturedLogWriter(Arc::clone(&self.0))
    }
}

impl CapturedLogs {
    fn entries(&self) -> Vec<serde_json::Value> {
        String::from_utf8(self.0.lock().expect("log capture").clone())
            .expect("JSON logs are UTF-8")
            .lines()
            .map(|line| serde_json::from_str(line).expect("structured tracing entry"))
            .collect()
    }
}

fn actor(subject: &str, role: CaseworkActsAs, profile_id: &str) -> ActorContext {
    ActorContext {
        principal: IssuerPrincipal {
            issuer: "https://issuer.test".to_owned(),
            subject: subject.to_owned(),
        },
        profile_id: profile_id.to_owned(),
        role,
    }
}

fn profile(id: &str, role: CaseworkActsAs) -> AccessProfile {
    AccessProfile {
        id: id.to_owned(),
        label: None,
        description: None,
        principal_claim: "sub".to_owned(),
        required_scopes: vec![format!("casework:{id}")],
        acts_as: role,
        default: false,
    }
}

/// Mirrors the runtime's versioned producer tombstone from `review.rs`. A test
/// that marks a result erased outside the erase job must also pseudonymize the
/// producer identity, because the runtime writes both in one transaction and
/// its producer access check requires the tombstone once the marker is set.
fn producer_tombstone(request_id: Uuid, producer_id: &str, issuer: &str, subject: &str) -> String {
    let mut hash = Sha256::new();
    hash.update(b"registry-casework-review-producer-tombstone/v1\0");
    hash.update(request_id.as_bytes());
    for value in [producer_id, issuer, subject] {
        hash.update(u64::try_from(value.len()).unwrap_or(u64::MAX).to_be_bytes());
        hash.update(value.as_bytes());
    }
    let digest = hash.finalize();
    format!(
        "sha256:{}",
        digest
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

fn project(version: &str) -> CaseworkProject {
    CaseworkProject {
        api_version: registry_casework_core::CASEWORK_API_VERSION.to_owned(),
        kind: registry_casework_core::CASEWORK_KIND.to_owned(),
        project: ProjectIdentity::new("review-test".parse().unwrap(), version.to_owned()),
        access_profiles: vec![
            profile("staff", CaseworkActsAs::Staff),
            profile("supervisor", CaseworkActsAs::Supervisor),
            profile("administrator", CaseworkActsAs::Administrator),
            profile("producer", CaseworkActsAs::Requester),
        ],
        queues: vec![QueuePolicy {
            id: "review".to_owned(),
            label: "Review".to_owned(),
        }],
        context_providers: Vec::new(),
        teams: vec![TeamPolicy {
            id: "review-team".into(),
            label: "Review team".into(),
            serves: vec!["review".into()],
            member_profiles: vec!["staff".into()],
            supervisor_profiles: vec!["supervisor".into()],
        }],
        review_policies: vec![ReviewPolicy {
            resubmission: ReviewResubmissionPolicy::default(),
            correctable: Vec::new(),
            id: "registry-correction".to_owned(),
            label: None,
            version: version.to_owned(),
            purpose: ReviewPurpose::Approval,
            context: ReviewContextPolicy::Submitted,
            routing: vec![],
            stages: vec![
                ReviewStagePolicy {
                    id: "primary".to_owned(),
                    label: None,
                    public_progress_code: None,
                    queue: "review".to_owned(),
                    deciding_profiles: vec!["staff".to_owned()],
                    required_approvals: 1,
                    outcomes: None,
                    negative_decisions: ReviewNegativeDecisionMode::Settle,
                    asks: None,
                    exclude_initiator: true,
                    exclude_previous_stage_reviewers: false,
                },
                ReviewStagePolicy {
                    id: "secondary".to_owned(),
                    label: None,
                    public_progress_code: None,
                    queue: "review".to_owned(),
                    deciding_profiles: vec!["staff".to_owned()],
                    required_approvals: 1,
                    outcomes: None,
                    negative_decisions: ReviewNegativeDecisionMode::Settle,
                    asks: None,
                    exclude_initiator: true,
                    exclude_previous_stage_reviewers: true,
                },
            ],
            clocks: vec!["review-deadline".to_owned()],
            retention: ReviewRetentionPolicy {
                terminal_retention_days: 90,
                accountability_retention_days: 365,
            },
            display_schema: json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["summary"],
                "properties": {"summary": {"type": "string", "maxLength": 160}}
            }),
            result_schema: Some(json!({
                "type": "object",
                "additionalProperties": false,
                "required": ["correction"],
                "properties": {"correction": {"type": "string", "maxLength": 160}}
            })),
            outcomes: vec![
                ReviewOutcomePolicy {
                    id: "approved".to_owned(),
                    label: "Approved".to_owned(),
                    settlement: ReviewOutcomeSettlement::Approved,
                    reason_required: false,
                    public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
                    result_required: false,
                },
                ReviewOutcomePolicy {
                    id: "incorrect".to_owned(),
                    label: "Incorrect".to_owned(),
                    settlement: ReviewOutcomeSettlement::Rejected,
                    reason_required: true,
                    public_reason: registry_casework_core::ReviewPublicReasonRule::Required,
                    result_required: true,
                },
                ReviewOutcomePolicy {
                    id: "needs-correction".to_owned(),
                    label: "Needs correction".to_owned(),
                    settlement: ReviewOutcomeSettlement::ChangesRequested,
                    reason_required: true,
                    public_reason: registry_casework_core::ReviewPublicReasonRule::Required,
                    result_required: true,
                },
            ],
        }],
        trusted_producers: vec![ReviewProducerPolicy {
            id: "registry".to_owned(),
            profile: "producer".to_owned(),
            issuer: "https://issuer.test".to_owned(),
            subject: "registry-service".to_owned(),
            trusted_initiator_issuer: Some("https://issuer.test".to_owned()),
            trusted_initiator_principal_claim: Some("sub".to_owned()),
            initiator_profile: None,
            reads_asks: false,
            source_namespaces: vec!["registry".to_owned()],
            review_policies: vec!["registry-correction".to_owned()],
            retention: registry_casework_core::ProducerRetention {
                receipt_retention_days: 30,
            },
            completion: Some(ReviewCompletionDestinationPolicy {
                destination_id: "registry-completion".to_owned(),
                recipient_binding: "registry-service".to_owned(),
            }),
        }],
        calendars: Vec::new(),
        clocks: vec![ClockPolicy::Subject {
            id: "review-deadline".to_owned(),
            anchor: registry_casework_core::SubjectClockAnchor {
                kind: registry_casework_core::SubjectClockAnchorType::RequestAccepted,
            },
            after: registry_casework_core::ElapsedDuration::Hours(1),
        }],
        inbox: InboxPolicy::default(),
        task_templates: Vec::new(),
    }
}

fn multi_producer_project(version: &str) -> CaseworkProject {
    let mut project = project(version);
    project
        .access_profiles
        .iter_mut()
        .find(|profile| profile.id == "producer")
        .expect("primary producer profile")
        .principal_claim = "client_id".to_owned();
    let mut other_producer_profile = profile("other-producer", CaseworkActsAs::Requester);
    other_producer_profile.principal_claim = "client_id".to_owned();
    project.access_profiles.push(other_producer_profile);

    let mut other_policy = project.review_policies[0].clone();
    other_policy.id = "other-review".to_owned();
    project.review_policies.push(other_policy);

    let mut other_producer = project.trusted_producers[0].clone();
    other_producer.id = "other-registry".to_owned();
    other_producer.profile = "other-producer".to_owned();
    other_producer.subject = "other-registry-service".to_owned();
    other_producer.source_namespaces = vec!["other-registry".to_owned()];
    other_producer.review_policies = vec!["other-review".to_owned()];
    other_producer.completion = None;
    project.trusted_producers.push(other_producer);
    project.check().expect("multi-producer project");
    project
}

fn answer_project(completion: bool) -> CaseworkProject {
    let mut project = project("answer-1");
    let kind = &mut project.review_policies[0];
    kind.id = "registry-answer".to_owned();
    kind.purpose = ReviewPurpose::Answer;
    kind.stages.truncate(1);
    kind.outcomes = vec![ReviewOutcomePolicy {
        id: "found".to_owned(),
        label: "Found".to_owned(),
        settlement: ReviewOutcomeSettlement::Answered,
        reason_required: false,
        public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
        result_required: true,
    }];
    project.trusted_producers[0].review_policies = vec!["registry-answer".to_owned()];
    if !completion {
        project.trusted_producers[0].completion = None;
    }
    project
}

fn activity_clock_project() -> CaseworkProject {
    let mut project = project("activity-clock-1");
    project.queues.push(QueuePolicy {
        id: "overdue-review".to_owned(),
        label: "Overdue review".to_owned(),
    });
    project.review_policies[0].stages.truncate(1);
    project.review_policies[0].clocks = vec!["review-deadline".to_owned()];
    project.calendars = vec![CalendarPolicy {
        id: "office".to_owned(),
        timezone: "UTC".to_owned(),
        working_weekdays: vec![
            WorkingWeekday::Monday,
            WorkingWeekday::Tuesday,
            WorkingWeekday::Wednesday,
            WorkingWeekday::Thursday,
            WorkingWeekday::Friday,
            WorkingWeekday::Saturday,
            WorkingWeekday::Sunday,
        ],
        holiday_set: "office-holidays".to_owned(),
    }];
    project.clocks = vec![ClockPolicy::Stage {
        id: "review-deadline".to_owned(),
        anchor: registry_casework_core::StageClockAnchor {
            kind: registry_casework_core::StageClockAnchorType::StageEntered,
        },
        calendar: "office".to_owned(),
        after: WorkingDays { working_days: 1 },
        due_time: "17:00".to_owned(),
        at_risk: None,
        reminders: vec![ClockReminder {
            id: "due-soon".to_owned(),
            before: registry_casework_core::WorkingDays { working_days: 1 },
        }],
        steps: vec![ClockStep {
            id: "overdue".to_owned(),
            because: "The review deadline passed".to_owned(),
            at: ClockStepInstant::Due,
            action: ClockStepAction {
                reassign: ClockReassignment {
                    queue: "overdue-review".to_owned(),
                },
            },
        }],
    }];
    project
}

fn request(subject_id: &str, requester_reference: &str) -> ReviewCreateRequest {
    ReviewCreateRequest {
        policy: project("1")
            .compile_policy("registry-correction")
            .unwrap()
            .binding()
            .into(),
        subject: SubjectBinding {
            source: "registry".to_owned(),
            subject_type: "record".to_owned(),
            id: subject_id.to_owned(),
            version: "1".to_owned(),
            digest: ContentDigest::for_bytes(subject_id.as_bytes()),
        },
        requester_reference: requester_reference.to_owned(),
        title: None,
        initiator: Some(HumanIdentity {
            issuer: "https://issuer.test".to_owned(),
            principal_claim: "sub".to_owned(),
            subject: "initiator".to_owned(),
        }),
        changed_inputs: None,
        compared_submission_digest: None,
        context: ReviewContext::Submitted {
            snapshot: json!({"summary": format!("Review {subject_id}")}),
        },
        result_constraints: None,
    }
}

fn pre_binding_policy_snapshot() -> ReviewPolicyClosure {
    let project = project("1");
    let mut snapshot = project
        .compile_policy("registry-correction")
        .expect("compile the current policy before modelling its old wire shape");
    snapshot.dependencies.trusted_producers[0].trusted_initiator_principal_claim = None;

    // Reproduce the policy's canonical behavioural digest after removing the
    // field that did not exist when this retained closure was admitted. This
    // bypasses current authoring validation only in the fixture; production
    // reads still verify the stored closure normally.
    let mut policy = project.review_policies[0].clone();
    policy.label = None;
    for stage in &mut policy.stages {
        stage.label = None;
    }
    for outcome in &mut policy.outcomes {
        outcome.label.clear();
    }
    for rule in &mut policy.routing {
        rule.label = None;
        rule.because.clear();
    }
    let mut dependencies = snapshot.dependencies.clone();
    for queue in &mut dependencies.queues {
        queue.label.clear();
    }
    for team in &mut dependencies.teams {
        team.label.clear();
    }
    for template in &mut dependencies.task_templates {
        template.label.clear();
    }
    for clock in &mut dependencies.clocks {
        if let ClockPolicy::Stage { steps, .. } = clock {
            for step in steps {
                step.because.clear();
            }
        }
    }
    for profile in &mut dependencies.access_profiles {
        profile.label = None;
        profile.description = None;
    }
    if let Some(provider) = &mut dependencies.context_provider {
        provider.description = None;
    }
    let value = json!({
        "schema": "registry-casework-review-policy/v1",
        "policy": policy,
        "dependencies": dependencies,
    });
    snapshot.identity.digest = ContentDigest::for_bytes(
        &registry_platform_canonical_json::canonicalize_json(&value)
            .expect("canonicalize the old policy closure"),
    );
    snapshot
        .verify()
        .expect("the pre-binding stored closure has a valid canonical digest");
    snapshot
}

fn bind_request(
    service: &CaseworkService,
    mut request: ReviewCreateRequest,
) -> ReviewCreateRequest {
    // Construct expected admission identity from this test's exact compiled policy.
    // Retried requests keep the original request value and are never rebound.
    let producer = actor("registry-service", CaseworkActsAs::Requester, "producer");
    request.policy = service
        .review_policy_description(&producer, &request.policy.id)
        .unwrap()
        .binding()
        .into();
    request
}

fn review_test_database_url() -> String {
    env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
        .expect("CASEWORK_REVIEW_TEST_DATABASE_URL is required for review PostgreSQL tests")
}

async fn fixture() -> Fixture {
    let base = review_test_database_url();
    let schema = format!("review_{}", Uuid::new_v4().simple());
    let application_name = format!("casework-review-{}", Uuid::new_v4().simple());
    let separator = if base.contains('?') { '&' } else { '?' };
    let scoped_url = format!(
        "{base}{separator}options=-csearch_path%3D{schema}&application_name={application_name}"
    );
    let admin = connect_review_test_database(&base).await;
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .expect("create isolated review test schema");

    let secret_name =
        format!("CASEWORK_REVIEW_SCHEMA_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    env::set_var(&secret_name, &scoped_url);
    let secrets = SecretResolver::new([SecretProvider::Environment], "/private/tmp")
        .expect("test secret resolver");
    let database_config = DatabaseConfig {
        runtime_url_ref: format!("secret:env/{secret_name}"),
        migration_url_ref: format!("secret:env/{secret_name}"),
        ca_bundle_ref: None,
        transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
    };
    let migration = PostgresStore::connect_migration(&database_config, &secrets, None)
        .expect("migration store")
        .with_audit(registry_casework::CaseworkAudit::capture().0);
    migration.migrate().await.expect("review migrations");
    let store = PostgresStore::connect_runtime(&database_config, &secrets, None)
        .expect("runtime store")
        .with_audit(registry_casework::CaseworkAudit::capture().0);
    let database = connect_review_test_database(&scoped_url).await;
    database
        .batch_execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('review-team',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('review','review-team',1);
             INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES
               ('review-team','https://issuer.test','reviewer-a','staff'),
               ('review-team','https://issuer.test','reviewer-b','staff'),
               ('review-team','https://issuer.test','supervisor','supervisor');",
        )
        .await
        .expect("seed review directory");
    let project_v1 = project("1");
    let mut project_v2 = project("2");
    current_source(&mut project_v2);
    project_v1.check().expect("version one project");
    project_v2.check().expect("version two project");
    let source_revoked = Arc::new(AtomicBool::new(false));
    let source_state = Arc::new(Mutex::new(true));
    let source_read_blocked = Arc::new(AtomicBool::new(false));
    let source_read_started = Arc::new(Notify::new());
    let source_read_continue = Arc::new(Notify::new());
    let source_advanced = Arc::new(AtomicBool::new(false));
    Fixture {
        service_v1: CaseworkService::new(
            store.clone(),
            project_v1,
            Vec::<Arc<dyn registry_casework_core::ReviewContextProvider>>::new(),
        )
        .expect("version one service"),
        service_v2: CaseworkService::new(
            store.clone(),
            project_v2,
            [Arc::new(ReviewSource {
                revoked: Arc::clone(&source_revoked),
                state: Arc::clone(&source_state),
                read_blocked: Arc::clone(&source_read_blocked),
                read_started: Arc::clone(&source_read_started),
                read_continue: Arc::clone(&source_read_continue),
                advanced: Arc::clone(&source_advanced),
            }) as Arc<dyn ReviewContextProvider>],
        )
        .expect("version two service"),
        store,
        database,
        producer: actor("registry-service", CaseworkActsAs::Requester, "producer"),
        reviewer_a: actor("reviewer-a", CaseworkActsAs::Staff, "staff"),
        reviewer_b: actor("reviewer-b", CaseworkActsAs::Staff, "staff"),
        supervisor: actor("supervisor", CaseworkActsAs::Supervisor, "supervisor"),
        source_revoked,
        source_state,
        source_read_blocked,
        source_read_started,
        source_read_continue,
        source_advanced,
        application_name,
        database_reference: database_config.runtime_url_ref,
    }
}

async fn connect_review_test_database(url: &str) -> tokio_postgres::Client {
    let (client, connection) = tokio_postgres::connect(url, NoTls)
        .await
        .expect("connect review test database");
    tokio::spawn(async move { connection.await.expect("review test database connection") });
    client
}

async fn task_id(fixture: &Fixture, request_id: Uuid, stage_index: i32) -> Uuid {
    fixture
        .database
        .query_one(
            "SELECT task_id FROM casework_review_tasks
             WHERE request_id=$1 AND stage_index=$2 ORDER BY slot LIMIT 1",
            &[&request_id, &stage_index],
        )
        .await
        .expect("review task")
        .get(0)
}

async fn count_for_request(fixture: &Fixture, table: &str, request_id: Uuid) -> i64 {
    let query = format!("SELECT count(*) FROM {table} WHERE request_id=$1");
    fixture
        .database
        .query_one(&query, &[&request_id])
        .await
        .expect("count review rows")
        .get(0)
}

async fn set_review_membership(
    fixture: &Fixture,
    actor: &ActorContext,
    membership_kind: &str,
    present: bool,
) {
    if present {
        fixture
            .database
            .execute(
                "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
                 VALUES('review-team',$1,$2,$3) ON CONFLICT DO NOTHING",
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership_kind,
                ],
            )
            .await
            .expect("restore review membership");
    } else {
        fixture
            .database
            .execute(
                "DELETE FROM casework_memberships
                 WHERE team_id='review-team' AND issuer=$1 AND subject=$2
                   AND membership_kind=$3",
                &[
                    &actor.principal.issuer,
                    &actor.principal.subject,
                    &membership_kind,
                ],
            )
            .await
            .expect("remove review membership");
    }
}

async fn assert_terminal_atomic(fixture: &Fixture, request_id: Uuid, completion_events: i64) {
    assert_eq!(
        count_for_request(fixture, "casework_review_results", request_id).await,
        1
    );
    assert_eq!(
        count_for_request(fixture, "casework_review_terminal_events", request_id).await,
        1
    );
    assert_eq!(
        count_for_request(fixture, "casework_review_completion_outbox", request_id).await,
        completion_events
    );
}

async fn wait_for_idle_store_sessions(
    observer: &tokio_postgres::Client,
    application_name: &str,
    budget: std::time::Duration,
) -> Result<(), String> {
    let mut last_observation = None;
    tokio::time::timeout(budget, async {
        loop {
            // Each autocommit query takes a fresh activity snapshot. The backend
            // can still report an active transaction briefly after commit returns.
            let observation = observer
                .query_one(
                    "WITH sessions AS MATERIALIZED (
                         SELECT pid, xact_start, state
                         FROM pg_stat_activity
                         WHERE datname=current_database() AND application_name=$1
                           AND pid<>pg_backend_pid()
                     )
                     SELECT count(*),
                            count(*) FILTER (WHERE xact_start IS NOT NULL),
                            count(*) FILTER (WHERE state IS DISTINCT FROM 'idle'),
                            (SELECT count(*) FROM pg_locks l
                             JOIN sessions s ON s.pid=l.pid
                             WHERE l.granted AND l.locktype IN ('tuple','transactionid'))
                     FROM sessions",
                    &[&application_name],
                )
                .await
                .expect("inspect completion dispatcher database sessions and locks");
            let sessions: i64 = observation.get(0);
            let transactions: i64 = observation.get(1);
            let busy_sessions: i64 = observation.get(2);
            let locks: i64 = observation.get(3);
            if sessions > 0 && transactions == 0 && busy_sessions == 0 && locks == 0 {
                return;
            }
            last_observation = Some((sessions, transactions, busy_sessions, locks));
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
    })
    .await
    .map_err(|_| {
        let details = match last_observation {
            Some((sessions, transactions, busy_sessions, locks)) => format!(
                "sessions={sessions}, transactions={transactions}, busy_sessions={busy_sessions}, \
                 tuple_or_transaction_id_locks={locks}"
            ),
            None => "no PostgreSQL activity observation completed".to_owned(),
        };
        format!("timed out waiting for the dispatcher pool to be idle without transactions or locks ({details})")
    })
}

#[derive(Default)]
struct CompletionDeliveryRace {
    calls: AtomicUsize,
    first_received: Notify,
    second_received: Notify,
    release_first: Notify,
    release_second: Notify,
}

async fn race_completion_responses(State(race): State<Arc<CompletionDeliveryRace>>) -> StatusCode {
    match race.calls.fetch_add(1, Ordering::SeqCst) {
        0 => {
            race.first_received.notify_one();
            race.release_first.notified().await;
            StatusCode::SERVICE_UNAVAILABLE
        }
        1 => {
            race.second_received.notify_one();
            race.release_second.notified().await;
            StatusCode::NO_CONTENT
        }
        2 => StatusCode::NO_CONTENT,
        call => panic!("unexpected completion delivery call {call}"),
    }
}

async fn settle_review_for_completion(fixture: &Fixture, subject: &str) -> Uuid {
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(subject, subject),
            &format!("create-{subject}"),
        )
        .await
        .expect("create HA completion review");
    let primary = task_id(fixture, created.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            primary,
            None,
            "",
            1,
            &format!("claim-{subject}-primary"),
        )
        .await
        .expect("claim primary HA completion task");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
            primary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            &format!("approve-{subject}-primary"),
        )
        .await
        .expect("approve primary HA completion task");
    let secondary = task_id(fixture, created.accepted.request_id, 1).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_b,
            secondary,
            None,
            "",
            1,
            &format!("claim-{subject}-secondary"),
        )
        .await
        .expect("claim secondary HA completion task");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_b,
            secondary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            &format!("approve-{subject}-secondary"),
        )
        .await
        .expect("approve secondary HA completion task");
    created.accepted.request_id
}

#[derive(Clone)]
struct DurableCompletionReceiver {
    database: Arc<tokio_postgres::Client>,
    mark_ack: Arc<AtomicBool>,
    failing_request_id: Uuid,
    observations: Arc<Mutex<Vec<(serde_json::Value, String, String)>>>,
}

const COMPLETION_TEST_KEY: &str = "synthetic-test-key-not-for-use!!";

async fn durable_completion_receiver(
    State(state): State<DurableCompletionReceiver>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> (StatusCode, axum::http::HeaderMap) {
    use registry_platform_crypto::delivery_signature::{
        verify, DeliveryKey, DeliveryKeys, SignedContent, DELIVERY_TOLERANCE,
    };

    let unmarked = |status| (status, axum::http::HeaderMap::new());
    let value = |name| headers.get(name).and_then(|value| value.to_str().ok());
    let (Some(id), Some(timestamp), Some(signature)) = (
        value("webhook-id"),
        value("webhook-timestamp"),
        value("webhook-signature"),
    ) else {
        return unmarked(StatusCode::UNAUTHORIZED);
    };
    let keys = DeliveryKeys::new(
        DeliveryKey::new(COMPLETION_TEST_KEY.as_bytes()).unwrap(),
        None,
    )
    .unwrap();
    if verify(
        &keys,
        SignedContent {
            id,
            timestamp,
            signature,
            body: &body,
        },
        std::time::SystemTime::now(),
        DELIVERY_TOLERANCE,
    )
    .is_err()
    {
        return unmarked(StatusCode::UNAUTHORIZED);
    }
    let Ok(event) = serde_json::from_slice::<ReviewCompletion>(&body) else {
        return unmarked(StatusCode::BAD_REQUEST);
    };
    assert_eq!(id, event.event_id.to_string());
    let key = id.to_owned();
    let recipient = value("registry-recipient-binding").unwrap().to_owned();
    let payload = serde_json::to_value(&event).unwrap();
    state
        .observations
        .lock()
        .unwrap()
        .push((payload.clone(), key, recipient));
    if event.request_id == state.failing_request_id {
        return unmarked(StatusCode::SERVICE_UNAVAILABLE);
    }
    // Awaiting this autocommit statement durably accepts the wake before the
    // acknowledgement. No product effect is authorized by the notification.
    state.database.execute("INSERT INTO receiver_completion_inbox(event_id,payload) VALUES($1,$2) ON CONFLICT(event_id) DO NOTHING", &[&event.event_id,&payload]).await.unwrap();
    let retained: serde_json::Value = state
        .database
        .query_one(
            "SELECT payload FROM receiver_completion_inbox WHERE event_id=$1",
            &[&event.event_id],
        )
        .await
        .unwrap()
        .get(0);
    if retained != payload {
        return unmarked(StatusCode::CONFLICT);
    }
    let (status, mut headers) = unmarked(StatusCode::ACCEPTED);
    if state.mark_ack.load(Ordering::SeqCst) {
        headers.insert(
            "registry-posture",
            axum::http::HeaderValue::from_static("development"),
        );
    }
    (status, headers)
}

#[tokio::test]
async fn configured_completion_worker_retries_a_development_response() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let fixture = fixture().await;
    let root = tempfile::tempdir_in(env::temp_dir().canonicalize().unwrap()).unwrap();
    let package_root = root.path().join("package");
    std::fs::create_dir(&package_root).unwrap();
    std::fs::write(
        package_root.join("casework.yaml"),
        serde_json::to_vec_pretty(&project("1")).unwrap(),
    )
    .unwrap();
    registry_platform_config::write_sum_file(
        &package_root,
        None,
        &registry_casework::package_limits(),
        registry_casework::PACKAGE_COMMAND,
    )
    .unwrap();

    let receiver = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_address = receiver.local_addr().unwrap();
    let bind = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let secrets = root.path().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    for (name, bytes) in [
        ("hook", COMPLETION_TEST_KEY.as_bytes()),
        ("audit", &[7u8; 32][..]),
        // A public-only issuer key lets the fixture start without discovery.
        (
            "issuer-jwks",
            br#"{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","kid":"fixture-issuer",
                "x":"3kpzAK6fK6xyfqbdp0HvfZCqfgz7MajMviKyM6bsNE4",
                "y":"GkSdSn8xqge52rp9Sv-4qPaw1Q9TJ2eMUyY22flavLU"}]}"#,
        ),
    ] {
        let path = secrets.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let runtime = root.path().join("runtime.yaml");
    let database_id = "peer-posture-casework";
    std::fs::write(
        &runtime,
        serde_json::to_vec_pretty(&json!({
            "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
            "kind": "CaseworkRuntimeConfig",
            "identity": {"databaseId": database_id},
            "package": {"root": package_root},
            "listener": {
                "bind": bind.to_string(),
                "tlsTermination": "loopback-plaintext",
                "networkExposure": "private-address"
            },
            "secretProviders": {"file": {"root": secrets}, "environment": {}},
            "database": {
                "runtimeUrlRef": fixture.database_reference,
                "migrationUrlRef": fixture.database_reference,
                "transport": "loopback-plaintext"
            },
            "authentication": {"oidc": {"issuers": {"main": {
                "issuer": "https://identity.example.test",
                "audience": "urn:example:casework",
                "allowedClients": ["test-client"],
                "jwksSource": {"type": "static", "documentRef": "secret:file/issuer-jwks"}
            }}}},
            "audit": {"path": root.path().join("audit.ndjson"), "hashKeyRef": "secret:file/audit"},
            "destinations": {"hooks": {"registry-completion": {
                "url": format!("http://{receiver_address}/completion"),
                "hmacSha256KeyRef": "secret:file/hook",
                "maximumAttempts": 2
            }}},
            "contextProviders": {}
        }))
        .unwrap(),
    )
    .unwrap();
    let declared = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Flag,
    };
    let loaded = registry_casework::RuntimeConfig::load(&runtime, declared).unwrap();
    let package = loaded.config.load_package().unwrap();
    let runtime_user: String = fixture
        .database
        .query_one("SELECT current_user::text", &[])
        .await
        .unwrap()
        .get(0);
    fixture
        .store
        .apply_activation(
            &runtime_user,
            &registry_casework::ActivationCandidate {
                posture: declared.posture,
                database_id,
                package_digest: package.digest(),
                project: package.project(),
                providers: &[],
                document_store: false,
            },
            &registry_casework::ApplyRequest::default(),
        )
        .await
        .unwrap();

    let request_id = settle_review_for_completion(&fixture, "configured-peer-posture").await;
    assert_terminal_atomic(&fixture, request_id, 1).await;
    registry_casework::serve_from_path_until(&runtime, declared, std::future::ready(()))
        .await
        .expect("a stop pending at startup must leave the delivery for the next host");
    let attempt: i16 = fixture
        .database
        .query_one(
            "SELECT attempt FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(attempt, 0);
    fixture.database.batch_execute("CREATE TABLE receiver_completion_inbox(event_id uuid PRIMARY KEY,payload jsonb NOT NULL)").await.unwrap();
    let database = Arc::new(fixture.database);
    let mark_ack = Arc::new(AtomicBool::new(true));
    let observations = Arc::new(Mutex::new(Vec::new()));
    let app = Router::new()
        .route("/completion", post(durable_completion_receiver))
        .with_state(DurableCompletionReceiver {
            database: Arc::clone(&database),
            mark_ack: Arc::clone(&mark_ack),
            failing_request_id: Uuid::nil(),
            observations: Arc::clone(&observations),
        });
    let server = tokio::spawn(async move { axum::serve(receiver, app).await.unwrap() });
    let (stop, shutdown) = tokio::sync::oneshot::channel();
    let mut service = tokio::spawn(async move {
        registry_casework::serve_from_path_until(&runtime, declared, async move {
            shutdown.await.unwrap()
        })
        .await
    });

    let await_state = |expected: &'static str| {
        let database = Arc::clone(&database);
        async move {
            tokio::time::timeout(std::time::Duration::from_secs(15), async {
                loop {
                    let row = database.query_one(
                        "SELECT state,attempt,last_failure_class,next_attempt_at = updated_at + interval '30 seconds'
                           FROM casework_review_completion_outbox WHERE request_id=$1",
                        &[&request_id],
                    ).await.unwrap();
                    if row.get::<_, String>(0) == expected && row.get::<_, i16>(1) > 0 {
                        break row;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                }
            })
            .await
            .unwrap_or_else(|_| panic!("review completion delivery did not reach {expected}"))
        }
    };
    let exercise = async {
        let pending = await_state("pending").await;
        assert_eq!(pending.get::<_, i16>(1), 1);
        assert_eq!(
            pending.get::<_, Option<String>>(2).as_deref(),
            Some("delivery_failed")
        );
        assert_eq!(pending.get::<_, Option<bool>>(3), Some(true));
        mark_ack.store(false, Ordering::SeqCst);
        database
            .execute(
                "UPDATE casework_review_completion_outbox SET next_attempt_at=now() WHERE request_id=$1",
                &[&request_id],
            )
            .await
            .unwrap();
        let delivered = await_state("delivered").await;
        assert_eq!(delivered.get::<_, i16>(1), 2);
    };
    tokio::select! {
        biased;
        result = &mut service => match result {
            Ok(Err(error)) => panic!("Casework service failed: {error}"),
            Ok(Ok(())) => panic!("Casework service stopped before delivery settled"),
            Err(error) => panic!("Casework service task failed: {error}"),
        },
        () = exercise => {}
    }
    stop.send(()).unwrap();
    service
        .await
        .unwrap()
        .expect("Casework drains after delivery");
    server.abort();
    let received = observations.lock().unwrap();
    assert_eq!(received.len(), 2);
    assert_eq!(received[0], received[1]);
    assert_eq!(received[0].0["requestId"], request_id.to_string());
}

#[tokio::test]
async fn at_least_once_completion_durably_deduplicates_after_lost_ack_and_exhausts_bounded_retries()
{
    let fixture = fixture().await;
    let request_id =
        settle_review_for_completion(&fixture, "canary-durable-receiver-subject").await;
    let failing_request_id =
        settle_review_for_completion(&fixture, "canary-terminal-receiver-subject").await;
    fixture.database.batch_execute("CREATE TABLE receiver_completion_inbox(event_id uuid PRIMARY KEY,payload jsonb NOT NULL)").await.unwrap();
    let store = fixture.store.clone();
    let database = Arc::new(fixture.database);
    let observations = Arc::new(Mutex::new(Vec::new()));
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    let subscriber = tracing::Dispatch::new(subscriber);
    for attempt in 1..=3 {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!(
            "http://{}/canary-private-destination",
            listener.local_addr().unwrap()
        );
        // Restarting the receiver replaces all volatile receiver state. Only
        // its PostgreSQL inbox makes the repeated first wake harmless.
        let state = DurableCompletionReceiver {
            database: Arc::clone(&database),
            mark_ack: Arc::new(AtomicBool::new(attempt == 1)),
            failing_request_id,
            observations: Arc::clone(&observations),
        };
        let app = Router::new()
            .route(
                "/canary-private-destination",
                post(durable_completion_receiver),
            )
            .with_state(state);
        let receiver = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        database.execute("UPDATE casework_review_completion_outbox SET next_attempt_at=now() WHERE request_id IN($1,$2) AND state='pending'", &[&request_id,&failing_request_id]).await.unwrap();
        // Force the second wake to fail with a non-2xx on all attempts, while
        // the first is durably accepted and its development-marked acknowledgement is refused.
        dispatch_review_completions_once_for_test(
            store.clone(),
            "registry-completion",
            url.clone(),
            COMPLETION_TEST_KEY,
            registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
        )
        .with_subscriber(subscriber.clone())
        .await
        .unwrap();
        if attempt == 1 {
            let row = database.query_one(
                "SELECT state,attempt,last_failure_class,next_attempt_at = updated_at + interval '1 second'
                   FROM casework_review_completion_outbox WHERE request_id=$1",
                &[&request_id],
            ).await.unwrap();
            assert_eq!(row.get::<_, String>(0), "pending");
            assert_eq!(row.get::<_, i16>(1), 1);
            assert_eq!(
                row.get::<_, Option<String>>(2).as_deref(),
                Some("delivery_failed")
            );
            assert_eq!(row.get::<_, Option<bool>>(3), Some(true));
        }
        receiver.abort();
    }
    let state: String = database
        .query_one(
            "SELECT state FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(state, "delivered");
    let row = database
        .query_one("SELECT count(*) FROM receiver_completion_inbox", &[])
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), 1);
    let all_observed = observations.lock().unwrap().clone();
    let observed: Vec<_> = all_observed
        .iter()
        .filter(|(event, _, _)| event["requestId"] == request_id.to_string())
        .collect();
    assert_eq!(observed.len(), 2);
    assert_eq!(
        observed[0], observed[1],
        "eventId, payload, key and recipient binding stay exact across retry"
    );
    let terminal: String = database
        .query_one(
            "SELECT state FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&failing_request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(terminal, "dead-lettered");
    assert_eq!(
        database
            .query_one(
                "SELECT attempt FROM casework_review_completion_outbox WHERE request_id=$1",
                &[&failing_request_id]
            )
            .await
            .unwrap()
            .get::<_, i16>(0),
        3
    );
    let entries = logs.entries();
    let terminal_diagnostics = entries
        .iter()
        .filter(|entry| entry.pointer("/fields/terminal_state").is_some())
        .collect::<Vec<_>>();
    assert_eq!(terminal_diagnostics.len(), 1);
    assert_eq!(
        terminal_diagnostics[0]["fields"]["terminal_state"],
        "dead-lettered"
    );
    assert_eq!(terminal_diagnostics[0]["fields"]["attempt"], 3);
    assert_eq!(
        entries
            .iter()
            .filter(|entry| entry.pointer("/fields/failure_class").is_some())
            .count(),
        4
    );
    let rendered = serde_json::to_string(&entries).unwrap();
    for canary in [
        "canary-private-destination",
        COMPLETION_TEST_KEY,
        "canary-durable-receiver-subject",
        "canary-terminal-receiver-subject",
        &request_id.to_string(),
        observed[0].0["eventId"].as_str().unwrap(),
    ] {
        assert!(
            !rendered.contains(canary),
            "diagnostics must exclude receiver and subject values"
        );
    }
}

#[tokio::test]
async fn completion_lease_observer_bounds_a_stalled_database_query() {
    let fixture = fixture().await;
    let blocker = connect_review_test_database(&review_test_database_url()).await;
    let pid: i32 = fixture
        .database
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .expect("read the observer backend PID")
        .get(0);
    blocker
        .query_one("SELECT pg_advisory_lock(2828, $1)", &[&pid])
        .await
        .expect("hold the observer's advisory lock");

    let bounded = tokio::time::timeout(std::time::Duration::from_secs(5), async {
        tokio::select! {
            biased;
            // Queue a lock wait ahead of the observer query on the same connection.
            result = async {
                fixture.database.query_one("SELECT pg_advisory_xact_lock(2828, $1)", &[&pid]).await
            } => {
                panic!("the queued query must remain blocked: {result:?}");
            }
            result = wait_for_idle_store_sessions(
                &fixture.database,
                &fixture.application_name,
                std::time::Duration::from_millis(250),
            ) => result,
        }
    })
    .await;
    let unlocked: bool = blocker
        .query_one("SELECT pg_advisory_unlock(2828, $1)", &[&pid])
        .await
        .expect("release the observer's advisory lock")
        .get(0);
    assert!(unlocked);
    let diagnostic = bounded
        .expect("the observer must finish while its database query is stalled")
        .expect_err("a stalled observer must time out");
    assert!(
        diagnostic.contains("no PostgreSQL activity observation completed"),
        "expected the stalled query in the diagnostic: {diagnostic}"
    );
}

#[tokio::test]
async fn completion_lease_observer_refuses_a_held_row_lock_until_rollback() {
    let mut fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "held-completion-row").await;
    let observer = connect_review_test_database(&review_test_database_url()).await;
    let transaction = fixture
        .database
        .transaction()
        .await
        .expect("begin row locker");
    transaction
        .query_one(
            "SELECT request_id FROM casework_review_completion_outbox
             WHERE request_id=$1 FOR UPDATE",
            &[&request_id],
        )
        .await
        .expect("lock the completion row");

    let budget = std::time::Duration::from_secs(2);
    let observed = wait_for_idle_store_sessions(&observer, &fixture.application_name, budget).await;
    transaction.rollback().await.expect("release the row lock");
    let diagnostic = observed.expect_err("a held transaction must exhaust the observer timeout");
    assert!(
        diagnostic.contains("transactions=1, busy_sessions=1, tuple_or_transaction_id_locks=1"),
        "expected the held transaction and lock in the diagnostic: {diagnostic}"
    );
    wait_for_idle_store_sessions(&observer, &fixture.application_name, budget)
        .await
        .expect("observe fresh idle activity after rollback");
}

#[tokio::test]
async fn completion_dispatcher_leases_one_at_a_time_and_fences_a_stale_owner() {
    let fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "ha-completion-first").await;
    let later_request_id = settle_review_for_completion(&fixture, "ha-completion-second").await;
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_completion_outbox
                 WHERE request_id IN ($1,$2)",
                &[&request_id, &later_request_id],
            )
            .await
            .expect("two completion deliveries")
            .get::<_, i64>(0),
        2
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp()-
                 CASE WHEN request_id=$1 THEN interval '2 minutes' ELSE interval '1 minute' END
             WHERE request_id IN ($1,$2)",
            &[&request_id, &later_request_id],
        )
        .await
        .expect("order the completion deliveries");

    let race = Arc::new(CompletionDeliveryRace::default());
    let completion_receiver = Router::new()
        .route("/completion", post(race_completion_responses))
        .with_state(Arc::clone(&race));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind completion receiver");
    let completion_url = format!(
        "http://{}/completion",
        listener.local_addr().expect("completion receiver address")
    );
    let receiver = tokio::spawn(async move {
        axum::serve(listener, completion_receiver)
            .await
            .expect("serve completion receiver");
    });
    let first_dispatcher = tokio::spawn(dispatch_review_completions_once_for_test(
        fixture.store.clone(),
        "registry-completion",
        completion_url.clone(),
        COMPLETION_TEST_KEY,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        race.first_received.notified(),
    )
    .await
    .expect("completion receiver observes the first leased delivery");
    wait_for_idle_store_sessions(
        &fixture.database,
        &fixture.application_name,
        std::time::Duration::from_secs(2),
    )
    .await
    .unwrap_or_else(|diagnostic| panic!("{diagnostic}"));
    let first_pass_states = fixture
        .database
        .query(
            "SELECT request_id,state,attempt
             FROM casework_review_completion_outbox WHERE request_id IN ($1,$2)",
            &[&request_id, &later_request_id],
        )
        .await
        .expect("completion states during the first remote call");
    assert!(first_pass_states.iter().any(|row| {
        row.get::<_, Uuid>(0) == request_id
            && row.get::<_, String>(1) == "leased"
            && row.get::<_, i16>(2) == 1
    }));
    assert!(first_pass_states.iter().any(|row| {
        row.get::<_, Uuid>(0) == later_request_id
            && row.get::<_, String>(1) == "pending"
            && row.get::<_, i16>(2) == 0
    }));
    // Lapse the first owner's lease and hold the later delivery back, so the
    // next pass recovers the lapsed attempt as a failed one and has nothing
    // else due.
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET attempt_started_at=transaction_timestamp()-interval '2 seconds',
                 lease_expires_at=transaction_timestamp()-interval '1 second'
             WHERE request_id=$1 AND state='leased'",
            &[&request_id],
        )
        .await
        .expect("expire the first dispatcher's lease");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp()+interval '1 hour'
             WHERE request_id=$1",
            &[&later_request_id],
        )
        .await
        .expect("hold the later completion delivery back");
    dispatch_review_completions_once_for_test(
        fixture.store.clone(),
        "registry-completion",
        completion_url.clone(),
        COMPLETION_TEST_KEY,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
    .await
    .expect("recover the lapsed completion lease");
    let recovered = fixture
        .database
        .query_one(
            "SELECT state,attempt,last_failure_class,next_attempt_at>transaction_timestamp()
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("recovered completion delivery");
    assert_eq!(recovered.get::<_, String>(0), "pending");
    assert_eq!(recovered.get::<_, i16>(1), 1);
    assert_eq!(
        recovered.get::<_, Option<String>>(2).as_deref(),
        Some("delivery_failed")
    );
    assert!(
        recovered.get::<_, bool>(3),
        "a lapsed attempt waits its retry delay like any failed one"
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp() WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("make the recovered completion delivery due");

    let second_dispatcher = tokio::spawn(dispatch_review_completions_once_for_test(
        fixture.store.clone(),
        "registry-completion",
        completion_url.clone(),
        COMPLETION_TEST_KEY,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    ));
    tokio::time::timeout(
        std::time::Duration::from_secs(5),
        race.second_received.notified(),
    )
    .await
    .expect("completion receiver observes the replacement leased delivery");
    let replacement_lease = fixture
        .database
        .query_one(
            "SELECT state,attempt,lease_token
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("replacement completion lease");
    assert_eq!(replacement_lease.get::<_, String>(0), "leased");
    assert_eq!(replacement_lease.get::<_, i16>(1), 2);
    let replacement_token = replacement_lease.get::<_, Uuid>(2);

    race.release_first.notify_one();
    assert!(
        first_dispatcher
            .await
            .expect("first completion dispatcher task")
            .is_err(),
        "a finish under a lapsed lease token is refused"
    );
    let still_owned = fixture
        .database
        .query_one(
            "SELECT state,attempt,lease_token
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("replacement lease after stale completion failure");
    assert_eq!(still_owned.get::<_, String>(0), "leased");
    assert_eq!(still_owned.get::<_, i16>(1), 2);
    assert_eq!(still_owned.get::<_, Uuid>(2), replacement_token);

    race.release_second.notify_one();
    second_dispatcher
        .await
        .expect("second completion dispatcher task")
        .expect("second completion dispatcher pass");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp() WHERE request_id=$1",
            &[&later_request_id],
        )
        .await
        .expect("make the later completion delivery due");
    dispatch_review_completions_once_for_test(
        fixture.store.clone(),
        "registry-completion",
        completion_url,
        COMPLETION_TEST_KEY,
        registry_platform_httputil::PeerPolicy::RefuseDevelopmentPeer,
    )
    .await
    .expect("deliver the later completion");
    receiver.abort();
    let delivered = fixture
        .database
        .query(
            "SELECT request_id,state,attempt,lease_token
             FROM casework_review_completion_outbox WHERE request_id IN ($1,$2)",
            &[&request_id, &later_request_id],
        )
        .await
        .expect("delivered completion rows");
    assert!(delivered.iter().any(|row| {
        row.get::<_, Uuid>(0) == request_id
            && row.get::<_, String>(1) == "delivered"
            && row.get::<_, i16>(2) == 2
            && row.get::<_, Option<Uuid>>(3).is_none()
    }));
    assert!(delivered.iter().any(|row| {
        row.get::<_, Uuid>(0) == later_request_id
            && row.get::<_, String>(1) == "delivered"
            && row.get::<_, i16>(2) == 1
            && row.get::<_, Option<Uuid>>(3).is_none()
    }));
}

#[tokio::test]
async fn retained_completion_work_requires_its_runtime_destination_until_drain() {
    let fixture = fixture().await;
    let request_id =
        settle_review_for_completion(&fixture, "retained-completion-destination").await;
    assert!(matches!(
        validate_retained_completion_destinations_for_test(&fixture.store, &[]).await,
        Err(RuntimeError::CompletionConfiguration)
    ));
    validate_retained_completion_destinations_for_test(&fixture.store, &["registry-completion"])
        .await
        .expect("the retained destination permits startup");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
                SET state='delivered',attempt=1,next_attempt_at=NULL,
                    delivered_at=transaction_timestamp()
              WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("drain retained completion work");
    validate_retained_completion_destinations_for_test(&fixture.store, &[])
        .await
        .expect("a drained destination may be removed");
}

#[tokio::test]
async fn completion_delivery_stops_at_its_window_and_never_sends_to_an_unconfigured_destination() {
    let fixture = fixture().await;
    let closed = settle_review_for_completion(&fixture, "closed-completion-window").await;
    let closing = settle_review_for_completion(&fixture, "closing-completion-window").await;
    let orphaned = settle_review_for_completion(&fixture, "unconfigured-completion").await;
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp()+interval '1 hour'
             WHERE request_id IN ($1,$2)",
            &[&closing, &orphaned],
        )
        .await
        .expect("hold the other completion deliveries back");

    // A delivery whose result window closed before it was sent expires at
    // claim and is never leased.
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp()-interval '2 seconds',
                 retained_until=transaction_timestamp()-interval '1 second'
             WHERE request_id=$1",
            &[&closed],
        )
        .await
        .expect("close the first completion window");
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("claim past the completion window")
            .is_none()
    );
    let expired = fixture
        .database
        .query_one(
            "SELECT state,attempt,expired_at IS NOT NULL
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&closed],
        )
        .await
        .expect("expired completion delivery");
    assert_eq!(expired.get::<_, String>(0), "expired");
    assert_eq!(expired.get::<_, i16>(1), 0);
    assert!(expired.get::<_, bool>(2));

    // A retry that would land at or after the window's close expires the
    // delivery instead of scheduling it.
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp(),
                 retained_until=transaction_timestamp()+interval '500 milliseconds'
             WHERE request_id=$1",
            &[&closing],
        )
        .await
        .expect("close the second completion window soon");
    let closing_lease =
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("lease the closing completion delivery")
            .expect("the closing completion delivery");
    finish_review_completion_for_test(
        fixture.store.clone(),
        "registry-completion",
        3,
        &closing_lease,
        false,
    )
    .await
    .expect("fail the closing completion delivery");
    let closed_by_retry = fixture
        .database
        .query_one(
            "SELECT state,attempt,last_failure_class
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&closing],
        )
        .await
        .expect("completion delivery past its retry window");
    assert_eq!(closed_by_retry.get::<_, String>(0), "expired");
    assert_eq!(closed_by_retry.get::<_, i16>(1), 1);
    assert_eq!(
        closed_by_retry.get::<_, Option<String>>(2).as_deref(),
        Some("delivery_failed")
    );

    // A delivery whose destination this runtime does not configure is set
    // aside without a send, so it cannot stall the deliveries behind it.
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=transaction_timestamp() WHERE request_id=$1",
            &[&orphaned],
        )
        .await
        .expect("make the unconfigured completion delivery due");
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "another-destination", 3)
            .await
            .expect("claim beside an unconfigured destination")
            .is_none()
    );
    let set_aside = fixture
        .database
        .query_one(
            "SELECT state,attempt,last_failure_class
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&orphaned],
        )
        .await
        .expect("unconfigured completion delivery");
    assert_eq!(set_aside.get::<_, String>(0), "expired");
    assert_eq!(set_aside.get::<_, i16>(1), 0);
    assert_eq!(
        set_aside.get::<_, Option<String>>(2).as_deref(),
        Some("destination_unconfigured")
    );
}

async fn completion_outbox_row(
    fixture: &Fixture,
    request_id: Uuid,
) -> (String, i16, Option<Uuid>, Option<String>, bool) {
    let row = fixture
        .database
        .query_one(
            "SELECT state,attempt,lease_token,last_failure_class,dead_lettered_at IS NOT NULL
             FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("completion delivery row");
    (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4))
}

async fn lapse_completion_lease(fixture: &Fixture, request_id: Uuid) {
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET attempt_started_at=now() - interval '2 seconds',
                 lease_expires_at=now() - interval '1 second'
             WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("lapse the completion lease as an interrupted attempt would");
}

#[tokio::test]
async fn an_interrupted_final_completion_attempt_dead_letters_without_another_send() {
    let fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "interrupted-final-completion").await;
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
        .await
        .expect("lease the only completion attempt")
        .expect("the only completion attempt");
    assert_eq!(lease.attempt(), 1);
    lapse_completion_lease(&fixture, request_id).await;
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
            .await
            .expect("recover the interrupted final attempt")
            .is_none(),
        "an interrupted final attempt is not sent again"
    );
    assert_eq!(
        completion_outbox_row(&fixture, request_id).await,
        (
            "dead-lettered".to_owned(),
            1,
            None,
            Some("delivery_failed".to_owned()),
            true
        )
    );
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
            .await
            .expect("claim after the dead letter")
            .is_none()
    );
}

#[tokio::test]
async fn the_completion_backlog_counts_every_undelivered_state_and_ages_only_work_in_flight() {
    let fixture = fixture().await;
    let empty = fixture
        .store
        .completion_backlog(deadline())
        .await
        .expect("sample");
    assert_eq!(empty, CompletionBacklog::default());

    let dead = settle_review_for_completion(&fixture, "backlog-dead-lettered").await;
    claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
        .await
        .expect("lease the only attempt")
        .expect("the delivery");
    lapse_completion_lease(&fixture, dead).await;
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
            .await
            .expect("recover the interrupted attempt")
            .is_none()
    );

    settle_review_for_completion(&fixture, "backlog-retrying").await;
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await
        .expect("lease the delivery")
        .expect("the delivery");
    finish_review_completion_for_test(
        fixture.store.clone(),
        "registry-completion",
        3,
        &lease,
        false,
    )
    .await
    .expect("fail the first attempt");

    settle_review_for_completion(&fixture, "backlog-pending").await;
    settle_review_for_completion(&fixture, "backlog-leased").await;
    claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await
        .expect("lease a delivery")
        .expect("the delivery");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET dead_lettered_at=now() - interval '2 hours',
                 updated_at=now() - interval '2 hours'
             WHERE request_id=$1",
            &[&dead],
        )
        .await
        .expect("age the dead-lettered delivery");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=now() - interval '1 hour'
             WHERE state='pending' AND attempt=0",
            &[],
        )
        .await
        .expect("age the unattempted pending delivery");

    let backlog = fixture
        .store
        .completion_backlog(deadline())
        .await
        .expect("sample");
    assert_eq!(
        (
            backlog.pending,
            backlog.retrying,
            backlog.leased,
            backlog.unknown,
            backlog.dead_lettered,
            backlog.expired
        ),
        (1, 1, 1, 0, 1, 0)
    );
    assert!(
        (3600..3660).contains(&backlog.oldest_undelivered_seconds),
        "the age follows the oldest pending or leased delivery; the older dead letter is terminal, has its own count, and must not pin the age until retention: {}",
        backlog.oldest_undelivered_seconds
    );
}

fn deadline() -> registry_platform_metrics::ScrapeDeadline {
    registry_platform_metrics::ScrapeDeadline::from(std::time::Instant::now())
}

/// Hold an exclusive lock on `table` in an open transaction, so any read of
/// it waits on the lock until `release_lock`.
async fn hold_lock(fixture: &Fixture, table: &str) {
    fixture
        .database
        .batch_execute(&format!(
            "BEGIN; LOCK TABLE {table} IN ACCESS EXCLUSIVE MODE;"
        ))
        .await
        .expect("lock the table");
}

async fn release_lock(fixture: &Fixture) {
    fixture
        .database
        .batch_execute("ROLLBACK")
        .await
        .expect("release the lock");
}

/// The store's sessions still waiting on a lock. A query the client merely
/// abandoned keeps waiting on the server; one the server cancelled does not.
async fn sessions_waiting_on_a_lock(fixture: &Fixture) -> i64 {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
    loop {
        let waiting: i64 = fixture
            .database
            .query_one(
                "SELECT count(*) FROM pg_stat_activity
                 WHERE application_name=$1 AND wait_event_type='Lock'",
                &[&fixture.application_name],
            )
            .await
            .expect("count waiting sessions")
            .get(0);
        if waiting == 0 || std::time::Instant::now() >= deadline {
            return waiting;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

fn short_deadline() -> registry_platform_metrics::ScrapeDeadline {
    registry_platform_metrics::ScrapeDeadline::with_budget(
        std::time::Instant::now(),
        std::time::Duration::from_millis(600),
    )
}

#[tokio::test]
async fn a_review_read_that_waits_on_a_lock_is_cancelled_on_the_server_and_leaves_the_backlog_no_time(
) {
    let fixture = fixture().await;
    hold_lock(&fixture, "casework_review_requests").await;
    let text = registry_casework::scrape_for_test(fixture.store.clone(), short_deadline()).await;
    let waiting = sessions_waiting_on_a_lock(&fixture).await;
    release_lock(&fixture).await;
    assert_eq!(
        waiting, 0,
        "the server cancels the review read; the client only abandoning it leaves it waiting"
    );
    assert!(text.contains("casework_database_up 0\n"), "{text}");
    assert!(!text.contains("casework_open_review_requests"), "{text}");
    // The stuck read used the whole shared deadline, so the read after it
    // has no time left: it counts as failed too, once, and never starts.
    assert!(!text.contains("casework_completion_deliveries"), "{text}");
    assert!(
        text.contains("casework_metrics_sample_failures_total{sample=\"review\"} 1\n"),
        "{text}"
    );
    assert!(
        text.contains("casework_metrics_sample_failures_total{sample=\"completion-backlog\"} 1\n"),
        "{text}"
    );
}

#[tokio::test]
async fn a_scrape_with_no_time_left_fails_each_read_as_no_time_left_without_starting_it() {
    use tracing::instrument::WithSubscriber as _;
    let fixture = fixture().await;
    let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
    let spent = registry_platform_metrics::ScrapeDeadline::with_budget(
        std::time::Instant::now(),
        std::time::Duration::ZERO,
    );
    let text = registry_casework::scrape_for_test(fixture.store.clone(), spent)
        .with_subscriber(logs.subscriber_with_max_level(tracing::Level::WARN))
        .await;
    for sample in ["review", "completion-backlog"] {
        assert!(
            text.contains(&format!(
                "casework_metrics_sample_failures_total{{sample=\"{sample}\"}} 1\n"
            )),
            "{text}"
        );
    }
    let logged = logs.text();
    assert_eq!(logged.matches("no-time-left").count(), 2, "{logged}");
    assert!(!logged.contains("\"timeout\""), "{logged}");
}

#[tokio::test]
async fn a_backlog_read_that_waits_on_a_lock_is_cancelled_on_the_server_and_counted_once() {
    let fixture = fixture().await;
    hold_lock(&fixture, "casework_review_completion_outbox").await;
    let text = registry_casework::scrape_for_test(fixture.store.clone(), short_deadline()).await;
    let waiting = sessions_waiting_on_a_lock(&fixture).await;
    release_lock(&fixture).await;
    assert_eq!(waiting, 0, "the server cancels the backlog read");
    assert!(text.contains("casework_open_review_requests 0\n"), "{text}");
    assert!(!text.contains("casework_completion_deliveries"), "{text}");
    assert!(
        text.contains("casework_metrics_sample_failures_total{sample=\"review\"} 0\n"),
        "{text}"
    );
    assert!(
        text.contains("casework_metrics_sample_failures_total{sample=\"completion-backlog\"} 1\n"),
        "{text}"
    );
}

#[tokio::test]
async fn a_completion_finish_after_retention_erased_its_row_is_refused() {
    let fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "erased-completion").await;
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await
        .expect("lease the completion delivery")
        .expect("the completion delivery");
    // Review retention erases the row by its window while the send runs.
    fixture
        .database
        .execute(
            "DELETE FROM casework_review_completion_outbox WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("erase the leased completion delivery");
    assert!(
        finish_review_completion_for_test(
            fixture.store.clone(),
            "registry-completion",
            3,
            &lease,
            true,
        )
        .await
        .is_err(),
        "a finish on an erased delivery is refused"
    );
    assert_eq!(
        count_for_request(&fixture, "casework_review_completion_outbox", request_id).await,
        0
    );
}

#[tokio::test]
async fn a_lapsed_completion_lease_for_an_unconfigured_destination_dead_letters_without_a_send() {
    let fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "unconfigured-lapsed-completion").await;
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await
        .expect("lease the completion delivery")
        .expect("the completion delivery");
    assert_eq!(lease.attempt(), 1);
    lapse_completion_lease(&fixture, request_id).await;
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "another-destination", 3)
            .await
            .expect("recover beside an unconfigured destination")
            .is_none()
    );
    assert_eq!(
        completion_outbox_row(&fixture, request_id).await,
        (
            "dead-lettered".to_owned(),
            1,
            None,
            Some("destination_unconfigured".to_owned()),
            true
        )
    );
}

#[tokio::test]
async fn a_completion_past_a_lowered_attempt_limit_is_set_aside_as_exhausted() {
    let fixture = fixture().await;
    let request_id = settle_review_for_completion(&fixture, "lowered-limit-completion").await;
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await
        .expect("lease the completion delivery")
        .expect("the completion delivery");
    finish_review_completion_for_test(
        fixture.store.clone(),
        "registry-completion",
        3,
        &lease,
        false,
    )
    .await
    .expect("fail the first completion attempt");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox SET next_attempt_at=now()
             WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("make the retry due");
    // The operator lowers maximumAttempts to the attempts already made.
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 1)
            .await
            .expect("claim under the lowered attempt limit")
            .is_none()
    );
    assert_eq!(
        completion_outbox_row(&fixture, request_id).await,
        (
            "dead-lettered".to_owned(),
            1,
            None,
            Some("attempts_exhausted".to_owned()),
            true
        )
    );
}

#[tokio::test]
async fn a_completion_is_immediately_claimable_when_the_application_clock_is_ahead() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("completion-clock-skew", "completion-clock-skew"),
            "create-completion-clock-skew",
        )
        .await
        .unwrap();
    let database_now: chrono::DateTime<Utc> = fixture
        .database
        .query_one("SELECT transaction_timestamp()", &[])
        .await
        .unwrap()
        .get(0);
    let application_now = database_now + TimeDelta::hours(1);
    let result = fixture
        .store
        .settle_review_at_for_test(created.accepted.request_id, application_now)
        .await
        .unwrap();
    assert_eq!(result.completed_at, application_now);
    let lease = claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
        .await.unwrap()
        .expect("immediate dispatch uses the database clock despite an application clock one hour ahead");
    assert_eq!(lease.event().request_id, created.accepted.request_id);
}

#[tokio::test]
async fn recovery_pins_policy_and_terminal_settlement_emits_atomically() {
    let fixture = fixture().await;
    let create = request("record-1", "producer-ref-1");
    let first = fixture
        .service_v1
        .create_review_request(&fixture.producer, create.clone(), "create-record-1")
        .await
        .expect("create review");
    assert!(!first.recovered);
    assert_eq!(first.accepted.policy.version, "1");

    let recovered = fixture
        .service_v2
        .create_review_request(&fixture.producer, create.clone(), "create-record-1")
        .await
        .expect("recover review through changed active config");
    assert!(recovered.recovered);
    assert_eq!(recovered.accepted.request_id, first.accepted.request_id);
    assert_eq!(recovered.accepted.policy, first.accepted.policy);

    let changed = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            request("record-1", "changed-body"),
            "changed-record-1",
        )
        .await;
    assert!(matches!(
        changed,
        Err(ReviewRuntimeError::SubmissionConflict)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_result(&fixture.producer, first.accepted.request_id)
            .await,
        Ok(ReviewResultRead::Pending)
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_submission_reservations
                SET recovery_deadline=now()-interval '2 seconds',
                    retained_until=now()-interval '1 second'
              WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("age the active review reservation past its creation-based retention");
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("run retention while the review remains active");
    let active_reservations: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_submission_reservations WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("active review reservation remains")
        .get(0);
    assert_eq!(active_reservations, 1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_submission_reservations
             SET recovery_deadline=now()+interval '1 day',
                 retained_until=now()+interval '1 day'
             WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("keep the later result-expiry recovery assertion inside its recovery window");

    let primary = task_id(&fixture, first.accepted.request_id, 0).await;
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_a,
                primary,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                1,
                "unheld-decision",
            )
            .await,
        Err(ReviewRuntimeError::TaskNotHeld)
    ));
    fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, primary, None, "", 1, "claim-primary")
        .await
        .expect("claim primary review");
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_a,
                primary,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                2,
                "decide-primary",
            )
            .await,
        Ok(ReviewTransition::StageAdvanced { .. })
    ));

    let readback = fixture
        .service_v2
        .review_task(&fixture.reviewer_a, primary, None, "")
        .await
        .expect("read own decision through changed active policy");
    let receipt = readback
        .decision_receipt
        .expect("retained first-stage decision receipt");
    assert_eq!(receipt.policy, first.accepted.policy);
    assert_eq!(
        receipt.decision,
        registry_casework_core::ReviewDecisionType::Approve
    );
    assert_eq!(receipt.outcome, "approved");
    assert_eq!(readback.decided_by_caller, Some(true));

    let secondary = task_id(&fixture, first.accepted.request_id, 1).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_b,
            secondary,
            None,
            "",
            1,
            "claim-secondary",
        )
        .await
        .expect("claim secondary review");
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_b,
                secondary,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                2,
                "decide-secondary",
            )
            .await,
        Ok(ReviewTransition::Settled { .. })
    ));
    let accountability_event: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
            &[&secondary],
        )
        .await
        .expect("protected accountability event")
        .get(0);
    let accountability = fixture
        .service_v1
        .review_accountability(&fixture.supervisor, accountability_event)
        .await
        .expect("supervisor accountability read");
    assert_eq!(accountability.actor, fixture.reviewer_b.principal);
    assert_eq!(accountability.request_id, first.accepted.request_id);
    assert!(matches!(
        fixture
            .service_v1
            .review_accountability(&fixture.reviewer_b, accountability_event)
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));

    let result = fixture
        .service_v1
        .review_result(&fixture.producer, first.accepted.request_id)
        .await
        .expect("read terminal result");
    assert!(matches!(
        result,
        ReviewResultRead::Available(result) if result.status == ReviewResultStatus::Approved
    ));
    let request_view = fixture
        .service_v1
        .review_request(&fixture.producer, first.accepted.request_id)
        .await
        .expect("read terminal request");
    assert_eq!(request_view.lifecycle, ReviewRequestLifecycle::Approved);
    let feed = fixture
        .service_v1
        .review_result_feed(&fixture.producer, None, 10)
        .await
        .expect("read result feed");
    assert_eq!(feed.items.len(), 1);
    assert_eq!(feed.items[0].request_id, first.accepted.request_id);
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_terminal_events",
            first.accepted.request_id,
        )
        .await,
        1
    );
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_completion_outbox",
            first.accepted.request_id,
        )
        .await,
        1
    );

    let first_lease =
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("lease completion delivery")
            .expect("a due completion delivery");
    assert_eq!(first_lease.attempt(), 1);
    let event_id = first_lease.event().event_id;
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("do not lease active delivery twice")
            .is_none()
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET attempt_started_at=now() - interval '2 seconds',
                 lease_expires_at=now() - interval '1 second'
             WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("expire completion lease after simulated lost acknowledgement");
    assert!(
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("recover expired completion lease")
            .is_none(),
        "a lapsed attempt is retried after its delay, not at once"
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox SET next_attempt_at=now() WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("make recovered completion attempt due");
    let recovered_lease =
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("lease recovered completion delivery")
            .expect("the recovered completion delivery");
    assert_eq!(recovered_lease.attempt(), 2);
    assert_eq!(recovered_lease.event(), first_lease.event());
    assert_eq!(
        recovered_lease.destination_id(),
        first_lease.destination_id()
    );
    assert_eq!(
        recovered_lease.recipient_binding(),
        first_lease.recipient_binding()
    );
    assert!(
        finish_review_completion_for_test(
            fixture.store.clone(),
            "registry-completion",
            3,
            &first_lease,
            true,
        )
        .await
        .is_err(),
        "a finish under a lapsed lease token is refused"
    );
    let still_leased = fixture
        .database
        .query_one(
            "SELECT state,attempt FROM casework_review_completion_outbox WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("completion delivery after a stale finish");
    assert_eq!(still_leased.get::<_, String>(0), "leased");
    assert_eq!(still_leased.get::<_, i16>(1), 2);
    finish_review_completion_for_test(
        fixture.store.clone(),
        "registry-completion",
        3,
        &recovered_lease,
        false,
    )
    .await
    .expect("schedule bounded completion retry");
    let pending = fixture
        .database
        .query_one(
            "SELECT state,attempt FROM casework_review_completion_outbox WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("pending completion retry");
    assert_eq!(pending.get::<_, String>(0), "pending");
    assert_eq!(pending.get::<_, i16>(1), 2);
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox SET next_attempt_at=now() WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("make final completion attempt due");
    let final_lease =
        claim_review_completion_for_test(fixture.store.clone(), "registry-completion", 3)
            .await
            .expect("lease final completion attempt")
            .expect("the final completion attempt");
    assert_eq!(final_lease.event().event_id, event_id);
    assert_eq!(final_lease.attempt(), 3);
    finish_review_completion_for_test(
        fixture.store.clone(),
        "registry-completion",
        3,
        &final_lease,
        false,
    )
    .await
    .expect("exhaust bounded completion delivery");
    let exhausted = fixture
        .database
        .query_one(
            "SELECT state,attempt,lease_token,last_failure_class
             FROM casework_review_completion_outbox WHERE event_id=$1",
            &[&event_id],
        )
        .await
        .expect("exhausted completion delivery");
    assert_eq!(exhausted.get::<_, String>(0), "dead-lettered");
    assert_eq!(exhausted.get::<_, i16>(1), 3);
    assert!(exhausted.get::<_, Option<Uuid>>(2).is_none());
    assert_eq!(
        exhausted.get::<_, Option<String>>(3).as_deref(),
        Some("delivery_failed")
    );

    let now = Utc::now();
    fixture
        .database
        .execute(
            "UPDATE casework_review_results
             SET completed_at=$2,available_until=$3 WHERE request_id=$1",
            &[
                &first.accepted.request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire result");
    fixture
        .database
        .execute(
            "UPDATE casework_review_terminal_events
             SET completed_at=$2,retained_until=$3 WHERE request_id=$1",
            &[
                &first.accepted.request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire terminal event");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=CASE WHEN state='pending' THEN $2::timestamptz END,retained_until=$3 WHERE request_id=$1",
            &[
                &first.accepted.request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire completion outbox");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=$2,result_available_until=$3,
                 context_strategy='current-source',
                 context=jsonb_build_object('reference','breg:registry:record:expired:1')
             WHERE request_id=$1",
            &[
                &first.accepted.request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire request result");
    let exponent_values = vec![1e100_f64; 400];
    assert!(serde_json::to_vec(&exponent_values).unwrap().len() < 32_768);
    fixture
        .database
        .execute(
            "UPDATE casework_review_results
                SET status='changes-requested',outcome='needs-correction',
                    result=jsonb_build_object('numericExpansionProbe',$2::jsonb)
              WHERE request_id=$1",
            &[&first.accepted.request_id, &json!(exponent_values)],
        )
        .await
        .expect("store bounded result whose PostgreSQL numeric rendering exceeds 32 KiB");
    let stored_result_bytes: i32 = fixture
        .database
        .query_one(
            "SELECT octet_length(result::text) FROM casework_review_results WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("measure PostgreSQL result representation")
        .get(0);
    assert!(stored_result_bytes > 32_768);
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("erase expired review payloads");
    assert!(matches!(
        fixture
            .service_v1
            .review_result(&fixture.producer, first.accepted.request_id)
            .await,
        Ok(ReviewResultRead::Expired)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .create_review_request(
                &fixture.producer,
                create.clone(),
                "recover-after-result-expiry",
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_submission_reservations
             SET recovery_deadline=$2 WHERE request_id=$1",
            &[&first.accepted.request_id, &(now - TimeDelta::seconds(1))],
        )
        .await
        .expect("expire only the creation recovery window");
    assert!(matches!(
        fixture
            .service_v1
            .create_review_request(&fixture.producer, create.clone(), "recover-after-deadline",)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_terminal_events",
            first.accepted.request_id,
        )
        .await,
        0
    );
    let redacted_context: serde_json::Value = fixture
        .database
        .query_one(
            "SELECT context FROM casework_review_requests WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("retained accountability tombstone")
        .get(0);
    assert_eq!(redacted_context, json!({}));
    let scrubbed = fixture
        .database
        .query_one(
            "SELECT submission_digest,producer_issuer,producer_subject,source_namespace,
                    subject_source,subject_type,subject_id,subject_version,subject_digest,
                    requester_reference,initiator_issuer,initiator_subject,
                    completion_destination,completion_recipient_binding
             FROM casework_review_requests WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("inspect payload-free request tombstone");
    let tombstone: String = scrubbed.get(0);
    let producer_tombstone = scrubbed.get::<_, String>(1);
    assert!(producer_tombstone.starts_with("sha256:"));
    assert_eq!(scrubbed.get::<_, String>(2), producer_tombstone);
    assert_ne!(producer_tombstone, fixture.producer.principal.issuer);
    assert_ne!(producer_tombstone, fixture.producer.principal.subject);
    for column in 3..=9 {
        assert_eq!(scrubbed.get::<_, String>(column), tombstone);
    }
    // The initiator survives only as a tombstone of their identity, distinct
    // from the producer's, so they alone can still learn the result expired.
    let initiator_tombstone = scrubbed.get::<_, String>(10);
    assert!(initiator_tombstone.starts_with("sha256:"));
    assert_eq!(scrubbed.get::<_, String>(11), initiator_tombstone);
    assert_ne!(initiator_tombstone, producer_tombstone);
    assert_ne!(initiator_tombstone, "initiator");
    for column in 12..=13 {
        assert!(scrubbed.get::<_, Option<String>>(column).is_none());
    }
    let reservation = fixture
        .database
        .query_one(
            "SELECT binding_digest,submission_digest,source_namespace,subject_source,
                    subject_type,subject_id,subject_version
             FROM casework_review_submission_reservations WHERE request_id=$1",
            &[&first.accepted.request_id],
        )
        .await
        .expect("inspect payload-free submission tombstone");
    assert!(reservation.get::<_, String>(0).starts_with("sha256:"));
    let reservation_tombstone: String = reservation.get(1);
    for column in 2..=6 {
        assert_eq!(reservation.get::<_, String>(column), reservation_tombstone);
    }
    assert!(
        count_for_request(
            &fixture,
            "casework_review_accountability",
            first.accepted.request_id,
        )
        .await
            > 0
    );

    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET accountability_retained_until=$2 WHERE request_id=$1",
            &[&first.accepted.request_id, &(now - TimeDelta::seconds(1))],
        )
        .await
        .expect("expire accountability tombstone");
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability
             SET occurred_at=$2,retained_until=$3 WHERE request_id=$1",
            &[
                &first.accepted.request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire protected accountability");
    fixture
        .database
        .execute(
            "UPDATE casework_review_submission_reservations
             SET retained_until=$2,recovery_deadline=$2 WHERE request_id=$1",
            &[&first.accepted.request_id, &(now - TimeDelta::seconds(1))],
        )
        .await
        .expect("expire submission tombstone");
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("erase expired accountability state");
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_clock_occurrences",
            first.accepted.request_id,
        )
        .await,
        0
    );
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_requests",
            first.accepted.request_id,
        )
        .await,
        0
    );
}

#[tokio::test]
async fn activation_preflight_counts_in_flight_reviews_a_package_would_strand() {
    let fixture = fixture().await;
    for index in 0..3 {
        fixture
            .service_v1
            .create_review_request(
                &fixture.producer,
                request(
                    &format!("record-pinned-{index}"),
                    &format!("producer-ref-pinned-{index}"),
                ),
                &format!("create-pinned-{index}"),
            )
            .await
            .expect("create pinned review");
    }
    let cancelled = request("record-pinned-cancelled", "producer-ref-pinned-cancelled");
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            cancelled.clone(),
            "create-pinned-cancelled",
        )
        .await
        .expect("create cancelled review");
    fixture
        .service_v1
        .cancel_review_request(
            &fixture.producer,
            created.accepted.request_id,
            ReviewCancelRequest {
                subject: cancelled.subject,
                reason: "no longer needed".to_owned(),
            },
            "cancel-pinned",
        )
        .await
        .expect("cancel the fourth review");

    let stranded = |candidate: CaseworkProject| {
        let store = fixture.store.clone();
        async move {
            candidate.check().expect("candidate project");
            registry_casework::stranded_pinned_work(&store, &candidate, &[])
                .await
                .expect("preflight")
        }
    };

    assert!(stranded(project("1")).await.is_empty());

    let mut moved_queue = project("2");
    moved_queue.queues[0].id = "triage".to_owned();
    moved_queue.teams[0].serves = vec!["triage".into()];
    for stage in &mut moved_queue.review_policies[0].stages {
        stage.queue = "triage".to_owned();
    }
    assert_eq!(
        stranded(moved_queue).await,
        vec![registry_casework::StrandedWork {
            policy: "registry-correction".into(),
            version: "1".into(),
            reviews: 3,
            reason: "queue review is removed".into()
        }]
    );

    let mut renamed_profile = project("2");
    renamed_profile.access_profiles[0].id = "clerk".to_owned();
    renamed_profile.teams[0].member_profiles = vec!["clerk".into()];
    for stage in &mut renamed_profile.review_policies[0].stages {
        stage.deciding_profiles = vec!["clerk".to_owned()];
    }
    assert_eq!(
        stranded(renamed_profile).await,
        vec![registry_casework::StrandedWork {
            policy: "registry-correction".into(),
            version: "1".into(),
            reviews: 3,
            reason: "a required reviewer profile is removed".into()
        }]
    );

    let mut edited_in_place = project("1");
    edited_in_place.review_policies[0].stages[1].deciding_profiles = vec!["supervisor".to_owned()];
    assert!(
        stranded(edited_in_place).await.is_empty(),
        "accepted reviews keep their pinned stage rules when a policy changes"
    );
}

#[tokio::test]
async fn activation_preserves_the_claim_binding_of_retained_initiators() {
    let fixture = fixture().await;
    let cancelled = request(
        "record-retained-initiator",
        "producer-ref-retained-initiator",
    );
    let request_id = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            cancelled.clone(),
            "create-retained-initiator",
        )
        .await
        .expect("create review with an initiator")
        .accepted
        .request_id;
    fixture
        .service_v1
        .cancel_review_request(
            &fixture.producer,
            request_id,
            ReviewCancelRequest {
                subject: cancelled.subject,
                reason: "no longer needed".to_owned(),
            },
            "cancel-retained-initiator",
        )
        .await
        .expect("retain the cancelled review result");

    let mut changed = project("2");
    for profile in &mut changed.access_profiles {
        if profile.id != "producer" {
            profile.principal_claim = "registry_principal".to_owned();
        }
    }
    changed.trusted_producers[0].trusted_initiator_principal_claim =
        Some("registry_principal".to_owned());
    changed.check().expect("candidate project");
    assert_eq!(
        registry_casework::stranded_pinned_work(&fixture.store, &changed, &[])
            .await
            .expect("preflight changed initiator claim"),
        vec![registry_casework::StrandedWork {
            policy: "registry-correction".into(),
            version: "1".into(),
            reviews: 1,
            reason: "the retained initiator principal claim changed".into(),
        }]
    );

    let legacy_snapshot = serde_json::to_value(pre_binding_policy_snapshot())
        .expect("serialize a pre-binding retained policy");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET policy_snapshot=$2
             WHERE request_id=$1",
            &[&request_id, &legacy_snapshot],
        )
        .await
        .expect("model a retained request admitted before the claim binding was stored");
    assert_eq!(
        registry_casework::stranded_pinned_work(&fixture.store, &project("2"), &[])
            .await
            .expect("preflight legacy retained initiator"),
        vec![registry_casework::StrandedWork {
            policy: "registry-correction".into(),
            version: "1".into(),
            reviews: 1,
            reason: "the retained initiator principal claim cannot be established".into(),
        }]
    );
}

#[tokio::test]
async fn activation_uses_the_accepted_producers_pin_in_a_multi_producer_project() {
    let fixture = fixture().await;
    let retained_project = multi_producer_project("1");
    let service = CaseworkService::new(
        fixture.store.clone(),
        retained_project,
        Vec::<Arc<dyn registry_casework_core::ReviewContextProvider>>::new(),
    )
    .expect("multi-producer service");
    let cancelled = bind_request(
        &service,
        request(
            "record-retained-multi-producer",
            "producer-ref-retained-multi-producer",
        ),
    );
    let request_id = service
        .create_review_request(
            &fixture.producer,
            cancelled.clone(),
            "create-retained-multi-producer",
        )
        .await
        .expect("create review under the primary producer")
        .accepted
        .request_id;
    service
        .cancel_review_request(
            &fixture.producer,
            request_id,
            ReviewCancelRequest {
                subject: cancelled.subject,
                reason: "no longer needed".to_owned(),
            },
            "cancel-retained-multi-producer",
        )
        .await
        .expect("retain the cancelled review result");

    assert!(
        registry_casework::stranded_pinned_work(&fixture.store, &multi_producer_project("2"), &[],)
            .await
            .expect("preflight the retained multi-producer review")
            .is_empty(),
        "an unrelated producer profile is not a human claim"
    );
}

/// Removing a bound producer must not orphan its open review. The candidate
/// becomes safe only once the producer has settled or cancelled that review.
#[tokio::test]
async fn activation_plan_refuses_a_package_that_drops_the_producer_of_an_in_flight_review() {
    let fixture = fixture().await;
    let in_flight = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-producer-open", "producer-ref-producer-open"),
            "create-producer-open",
        )
        .await
        .expect("create the in-flight review")
        .accepted
        .request_id;
    let cancelled = request(
        "record-producer-cancelled",
        "producer-ref-producer-cancelled",
    );
    let cancelled_id = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            cancelled.clone(),
            "create-producer-cancelled",
        )
        .await
        .expect("create the review to cancel")
        .accepted
        .request_id;
    fixture
        .service_v1
        .cancel_review_request(
            &fixture.producer,
            cancelled_id,
            ReviewCancelRequest {
                subject: cancelled.subject,
                reason: "no longer needed".to_owned(),
            },
            "cancel-producer-cancelled",
        )
        .await
        .expect("cancel the second review");
    let mut renamed = project("1");
    renamed.trusted_producers[0].id = "registry-service".to_owned();
    renamed.check().expect("candidate project");
    let digest = format!("sha256:{}", "c".repeat(64));
    let candidate = registry_casework::ActivationCandidate {
        posture: registry_platform_config::Posture::Production,
        database_id: "casework-review-test",
        package_digest: &digest,
        project: &renamed,
        providers: &[],
        document_store: false,
    };

    let plan = fixture
        .store
        .plan_activation(&candidate)
        .await
        .expect("plan while the review is in flight");
    let stranded: Vec<_> = plan
        .refusals
        .iter()
        .filter(|refusal| refusal.code == "casework.activation.stranded-work")
        .collect();
    assert_eq!(stranded.len(), 1, "{:?}", plan.refusals);
    assert_eq!(stranded[0].path, "casework.yaml:/reviewPolicies");
    assert!(
        stranded[0]
            .message
            .contains("the bound producer can no longer recover or cancel this review"),
        "{}",
        stranded[0].message
    );
    assert!(
        !stranded[0].message.contains("record-producer-open"),
        "the refusal names the producer and a count, never a subject"
    );
    assert!(!plan.changes_pending);
    let pinned = plan.effects.expect("effects").pinned_work;
    assert_eq!(pinned.verdict, "refused");
    // The cancelled review is terminal, so the producer the package still
    // lacks for it is not a conflict.
    assert_eq!(
        pinned.stranded,
        vec![registry_casework::StrandedWork {
            policy: "registry-correction".into(),
            version: "1".into(),
            reviews: 1,
            reason: "the bound producer can no longer recover or cancel this review".into()
        }]
    );

    for (stage_index, reviewer) in [(0, &fixture.reviewer_a), (1, &fixture.reviewer_b)] {
        let task = task_id(&fixture, in_flight, stage_index).await;
        fixture
            .service_v1
            .claim_review_task(
                reviewer,
                task,
                None,
                "",
                1,
                &format!("claim-producer-open-{stage_index}"),
            )
            .await
            .expect("claim the stage task");
        fixture
            .service_v1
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
                &format!("approve-producer-open-{stage_index}"),
            )
            .await
            .expect("approve the stage task");
    }
    let lifecycle: String = fixture
        .database
        .query_one(
            "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
            &[&in_flight],
        )
        .await
        .expect("settled review")
        .get(0);
    assert_eq!(lifecycle, "approved");

    let plan = fixture
        .store
        .plan_activation(&candidate)
        .await
        .expect("plan after the review settled");
    assert!(
        plan.refusals
            .iter()
            .all(|refusal| refusal.code != "casework.activation.stranded-work"),
        "{:?}",
        plan.refusals
    );
    let pinned = plan.effects.expect("effects").pinned_work;
    assert_eq!(pinned.verdict, "clear");
    assert!(pinned.stranded.is_empty());
}

#[tokio::test]
async fn retained_reviews_remain_bound_to_the_admitted_producer_identity() {
    let fixture = fixture().await;
    let request = request("record-producer-rebind", "producer-ref-rebind");
    let created = fixture
        .service_v1
        .create_review_request(&fixture.producer, request.clone(), "create-producer-rebind")
        .await
        .expect("create retained review");

    let mut rebound_project = project("1");
    rebound_project.trusted_producers[0].subject = "replacement-service".to_owned();
    let rebound = CaseworkService::new(
        fixture.store.clone(),
        rebound_project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("replacement producer service");
    let replacement = actor("replacement-service", CaseworkActsAs::Requester, "producer");
    let request_id = created.accepted.request_id;

    assert!(matches!(
        rebound.review_request(&replacement, request_id).await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        rebound.review_result(&replacement, request_id).await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(rebound
        .review_result_feed(&replacement, None, 10)
        .await
        .expect("replacement feed")
        .items
        .is_empty());
    assert!(matches!(
        rebound
            .review_history(&replacement, request_id, None, "", None, 10)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        rebound
            .review_clocks(&replacement, request_id, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        rebound
            .add_review_note(
                &replacement,
                request_id,
                None,
                "",
                ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Requester,
                    note: "replacement note".to_owned(),
                },
                "replacement-note",
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        rebound
            .cancel_review_request(
                &replacement,
                request_id,
                ReviewCancelRequest {
                    subject: request.subject,
                    reason: "replacement cancellation".to_owned(),
                },
                "replacement-cancel",
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
}

#[tokio::test]
async fn active_review_keeps_early_accountability_readable_past_provisional_expiry() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(
                "record-active-accountability",
                "producer-ref-active-accountability",
            ),
            "create-active-accountability",
        )
        .await
        .expect("create multi-stage review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-active-accountability",
        )
        .await
        .expect("claim first stage");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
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
            "decide-active-accountability",
        )
        .await
        .expect("advance to second stage");
    let event_id: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("early accountability event")
        .get(0);
    let occurred = Utc::now() - TimeDelta::days(2);
    let expired = Utc::now() - TimeDelta::days(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability
             SET occurred_at=$2,retained_until=$3 WHERE event_id=$1",
            &[&event_id, &occurred, &expired],
        )
        .await
        .expect("expire provisional accountability row");
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("run retention cleanup");
    let accountability = fixture
        .service_v1
        .review_accountability(&fixture.supervisor, event_id)
        .await
        .expect("active accountability remains readable");
    assert_eq!(accountability.request_id, created.accepted.request_id);
}

#[tokio::test]
async fn terminal_retention_scrubs_private_work_and_expires_owned_idempotency() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-retention", "producer-ref-retention"),
            "create-retention-review",
        )
        .await
        .expect("create retention review");
    let request_id = created.accepted.request_id;
    let primary = task_id(&fixture, request_id, 0).await;
    let claimed_primary = fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            primary,
            None,
            "",
            1,
            "claim-retention-primary",
        )
        .await
        .expect("claim retention primary task");
    let draft_a = fixture
        .service_v1
        .save_review_task_draft(
            &fixture.reviewer_a,
            primary,
            None,
            "",
            claimed_primary.revision,
            ReviewTaskDraftInput {
                body: json!({"private": "reviewer A draft"}),
            },
            "draft-retention-a",
        )
        .await
        .expect("save reviewer A draft");
    let delegated = fixture
        .service_v1
        .delegate_review_task(
            &fixture.reviewer_a,
            primary,
            None,
            "",
            claimed_primary.revision + 1,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("continue review".to_owned()),
            },
            "delegate-retention-primary",
        )
        .await
        .expect("delegate retention primary task");
    let draft_b = fixture
        .service_v1
        .save_review_task_draft(
            &fixture.reviewer_b,
            primary,
            None,
            "",
            delegated.revision,
            ReviewTaskDraftInput {
                body: json!({"private": "reviewer B draft"}),
            },
            "draft-retention-b",
        )
        .await
        .expect("save reviewer B draft");
    assert_eq!(draft_a.revision, 1);
    assert_eq!(draft_b.revision, 1);
    let retained_drafts: Vec<serde_json::Value> = fixture
        .database
        .query(
            "SELECT body FROM casework_review_task_drafts
             WHERE task_id=$1 ORDER BY actor_subject",
            &[&primary],
        )
        .await
        .expect("read author-keyed drafts")
        .into_iter()
        .map(|row| row.get(0))
        .collect();
    assert_eq!(
        retained_drafts,
        vec![
            json!({"private": "reviewer A draft"}),
            json!({"private": "reviewer B draft"})
        ]
    );

    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_b,
            primary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            delegated.revision + 1,
            "decide-retention-primary",
        )
        .await
        .expect("advance retention review");
    let secondary = task_id(&fixture, request_id, 1).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            secondary,
            None,
            "",
            1,
            "claim-retention-secondary",
        )
        .await
        .expect("claim retention secondary task");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
            secondary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".to_owned(),
                    public_reason: Some("The record could not be matched.".to_owned()),
                    reason: Some("private retained reason".to_owned()),
                    result: Some(json!({"correction": "bounded correction"})),
                },
            },
            None,
            "",
            2,
            "decide-retention-secondary",
        )
        .await
        .expect("settle retention review");

    let grant_id = Uuid::new_v4();
    let primary_revision: i64 = fixture
        .database
        .query_one(
            "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
            &[&primary],
        )
        .await
        .expect("read retained task revision")
        .get(0);
    fixture
        .database
        .execute(
            "INSERT INTO casework_review_task_grants(
                grant_id,task_id,request_id,task_revision,holder_issuer,holder_subject,
                approver_profile,approver_role,idempotency_key,request_hash,record,
                approved_at,expires_at)
             VALUES($1,$2,$3,$4,$5,$6,'staff','staff','retention-grant',
                    repeat('a',64),$7,now(),now()+interval '10 minutes')",
            &[
                &grant_id,
                &primary,
                &request_id,
                &primary_revision,
                &fixture.reviewer_b.principal.issuer,
                &fixture.reviewer_b.principal.subject,
                &json!({
                    "holder": fixture.reviewer_b.principal,
                    "subject": {
                        "source": "registry",
                        "subjectType": "record",
                        "id": "record-retention"
                    }
                }),
            ],
        )
        .await
        .expect("retain identity-bearing review task grant");

    let deadlines = fixture
        .database
        .query_one(
            "SELECT r.accountability_retained_until,
                    count(DISTINCT a.retained_until),min(a.retained_until)
             FROM casework_review_requests r
             JOIN casework_review_accountability a USING(request_id)
             WHERE r.request_id=$1 GROUP BY r.accountability_retained_until",
            &[&request_id],
        )
        .await
        .expect("read terminal accountability deadlines");
    assert_eq!(deadlines.get::<_, i64>(1), 1);
    assert_eq!(
        deadlines.get::<_, chrono::DateTime<Utc>>(0),
        deadlines.get::<_, chrono::DateTime<Utc>>(2),
        "every decision, including an earlier-stage decision, expires from terminal settlement"
    );

    let now = Utc::now();
    fixture
        .database
        .execute(
            "UPDATE casework_review_results
             SET completed_at=$2,available_until=$3 WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire retained result");
    fixture
        .database
        .execute(
            "UPDATE casework_review_terminal_events
             SET completed_at=$2,retained_until=$3 WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire terminal feed event");
    fixture
        .database
        .execute(
            "UPDATE casework_review_completion_outbox
             SET next_attempt_at=CASE WHEN state='pending' THEN $2::timestamptz END,retained_until=$3 WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire completion event");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=$2,result_available_until=$3
             WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire terminal review before cleanup runs");
    assert!(matches!(
        fixture
            .service_v1
            .review_task(&fixture.reviewer_b, primary, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_task_context(&fixture.reviewer_b, primary, None, "")
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_task_draft(&fixture.reviewer_b, primary, None, "")
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    for actor in [&fixture.producer, &fixture.reviewer_b] {
        assert!(matches!(
            fixture
                .service_v1
                .review_history(actor, request_id, None, "", None, 100)
                .await,
            Err(ReviewRuntimeError::ResultExpired)
        ));
    }

    let identity = fixture
        .database
        .query_one(
            "SELECT producer_id,producer_issuer,producer_subject
             FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("read producer identity before fabricating erasure");
    let tombstone = producer_tombstone(
        request_id,
        identity.get::<_, &str>(0),
        identity.get::<_, &str>(1),
        identity.get::<_, &str>(2),
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET result_available_until=$2,result_erased_at=$3,
                 producer_issuer=$4,producer_subject=$4
             WHERE request_id=$1",
            &[
                &request_id,
                &(now + TimeDelta::days(1)),
                &(now - TimeDelta::seconds(1)),
                &tombstone,
            ],
        )
        .await
        .expect("mark terminal result erased while task rows remain");
    assert!(matches!(
        fixture
            .service_v1
            .review_task(&fixture.reviewer_b, primary, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_history(
                &fixture.producer,
                request_id,
                None,
                "producer-token",
                None,
                100,
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET result_available_until=$2,result_erased_at=$2
             WHERE request_id=$1",
            &[&request_id, &(now - TimeDelta::days(1))],
        )
        .await
        .expect("restore expired retention markers for cleanup");
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("scrub terminal review payloads");

    for table in [
        "casework_review_results",
        "casework_review_decisions",
        "casework_review_history",
    ] {
        assert_eq!(
            count_for_request(&fixture, table, request_id).await,
            0,
            "{table}"
        );
    }
    let retained_draft_count: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_task_drafts d
             JOIN casework_review_tasks t USING(task_id) WHERE t.request_id=$1",
            &[&request_id],
        )
        .await
        .expect("count scrubbed review drafts")
        .get(0);
    assert_eq!(retained_draft_count, 0);
    assert_eq!(
        count_for_request(&fixture, "casework_review_tasks", request_id).await,
        0,
        "terminal-expired task rows must not retain holder or assigner identities"
    );
    let retained_grant_count: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_task_grants WHERE grant_id=$1",
            &[&grant_id],
        )
        .await
        .expect("count terminal-expired review task grant")
        .get(0);
    assert_eq!(
        retained_grant_count, 0,
        "terminal-expired grants must not retain holder or governed subjects"
    );
    assert_eq!(
        count_for_request(&fixture, "casework_review_accountability", request_id).await,
        2
    );
    let accountability = fixture
        .database
        .query_one(
            "SELECT count(*),bool_and(task_id IS NOT NULL),bool_and(retained_until>now())
             FROM casework_review_accountability WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("inspect protected accountability rows");
    assert_eq!(accountability.get::<_, i64>(0), 2);
    assert!(accountability.get::<_, bool>(1));
    assert!(
        accountability.get::<_, bool>(2),
        "terminalDays expires before accountabilityDays in this fixture"
    );
    let retained_accountability_event: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability
             WHERE request_id=$1 ORDER BY occurred_at,event_id LIMIT 1",
            &[&request_id],
        )
        .await
        .expect("select retained accountability event")
        .get(0);
    let retained_accountability = fixture
        .service_v1
        .review_accountability(&fixture.supervisor, retained_accountability_event)
        .await
        .expect("supervisor reads accountability after task cleanup");
    assert_eq!(retained_accountability.request_id, request_id);
    assert_eq!(
        count_for_request(&fixture, "casework_review_requests", request_id).await,
        1
    );
    assert!(matches!(
        fixture
            .service_v1
            .review_task(&fixture.reviewer_b, primary, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_request(&fixture.producer, request_id)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(matches!(
        fixture
            .service_v1
            .review_clocks(&fixture.producer, request_id, None, "producer-token")
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    let idempotency = fixture
        .database
        .query_one(
            "SELECT count(*),bool_and(response IS NULL)
             FROM casework_idempotency WHERE review_request_id=$1",
            &[&request_id],
        )
        .await
        .expect("inspect retained review idempotency tombstones");
    assert!(idempotency.get::<_, i64>(0) > 0);
    assert!(idempotency.get::<_, bool>(1));

    assert!(matches!(
        fixture
            .service_v1
            .add_review_note(
                &fixture.producer,
                request_id,
                None,
                "producer-token",
                ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Requester,
                    note: "must not resurrect erased history".to_owned(),
                },
                "note-after-terminal-retention",
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("repeat terminal cleanup after refused note");
    assert_eq!(
        count_for_request(&fixture, "casework_review_history", request_id).await,
        0
    );
    let resurrected_idempotency: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_idempotency
             WHERE review_request_id=$1 AND idempotency_key='note-after-terminal-retention'",
            &[&request_id],
        )
        .await
        .expect("check refused note replay state")
        .get(0);
    assert_eq!(resurrected_idempotency, 0);

    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET accountability_retained_until=$2 WHERE request_id=$1",
            &[&request_id, &(now - TimeDelta::seconds(1))],
        )
        .await
        .expect("expire review accountability boundary");
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability
             SET occurred_at=$2,retained_until=$3 WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire minimized accountability rows");
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("erase accountability-expired review");
    assert_eq!(
        count_for_request(&fixture, "casework_review_requests", request_id).await,
        0
    );
    let owned_idempotency: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_idempotency WHERE review_request_id=$1",
            &[&request_id],
        )
        .await
        .expect("inspect erased review idempotency")
        .get(0);
    assert_eq!(owned_idempotency, 0);
}

fn subject_clock_retention_service(fixture: &Fixture) -> CaseworkService {
    let mut project = activity_clock_project();
    project.review_policies[0].clocks =
        vec!["review-deadline".to_owned(), "subject-deadline".to_owned()];
    project.clocks.push(ClockPolicy::Subject {
        id: "subject-deadline".to_owned(),
        anchor: registry_casework_core::SubjectClockAnchor {
            kind: registry_casework_core::SubjectClockAnchorType::RequestAccepted,
        },
        after: registry_casework_core::ElapsedDuration::Hours(1),
    });
    project.trusted_producers[0].completion = None;
    let retention = &project.review_policies[0].retention;
    assert!(
        retention.terminal_retention_days < retention.accountability_retention_days,
        "the clock rows must be erased at terminalDays, before accountabilityDays"
    );
    project.check().expect("clock retention project");
    CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("clock retention service")
}

fn clock_retention_request(subject: &str, version: u32) -> ReviewCreateRequest {
    let mut round = request(subject, &format!("producer-ref-{subject}-{version}"));
    round.subject.version = version.to_string();
    round.subject.digest = ContentDigest::for_bytes(format!("{subject}-v{version}").as_bytes());
    round
}

async fn settle_clock_retention_round(
    fixture: &Fixture,
    service: &CaseworkService,
    subject: &str,
    version: u32,
    outcome: &str,
) -> Uuid {
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(service, clock_retention_request(subject, version)),
            &format!("create-{subject}-{version}"),
        )
        .await
        .expect("create clock retention review");
    let request_id = created.accepted.request_id;
    let task = task_id(fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            &format!("claim-{subject}-{version}"),
        )
        .await
        .expect("claim clock retention task");
    let decision = if outcome == "needs-correction" {
        DecisionKind::ChangesRequested {
            outcome: outcome.to_owned(),
            public_reason: Some("Correct the submitted record.".to_owned()),
            reason: Some("private clock retention reason".to_owned()),
            result: Some(json!({"correction": "bounded correction"})),
        }
    } else {
        DecisionKind::Reject {
            outcome: outcome.to_owned(),
            public_reason: Some("The record could not be matched.".to_owned()),
            reason: Some("private clock retention reason".to_owned()),
            result: Some(json!({"correction": "bounded correction"})),
        }
    };
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest { decision },
            None,
            "",
            2,
            &format!("decide-{subject}-{version}"),
        )
        .await
        .expect("settle clock retention review");
    request_id
}

async fn clock_occurrences_for_request(
    fixture: &Fixture,
    request_id: Uuid,
) -> Vec<(String, String)> {
    fixture
        .database
        .query(
            "SELECT scope,state FROM casework_review_clock_occurrences
             WHERE request_id=$1 ORDER BY scope,state",
            &[&request_id],
        )
        .await
        .expect("read review clock occurrences")
        .into_iter()
        .map(|row| (row.get(0), row.get(1)))
        .collect()
}

/// Every subject clock occurrence for one subject, as (occurrence, bound request, state).
async fn subject_clocks_for_subject(fixture: &Fixture, subject: &str) -> Vec<(Uuid, Uuid, String)> {
    fixture
        .database
        .query(
            "SELECT clock_occurrence_id,request_id,state FROM casework_review_clock_occurrences
             WHERE subject_id=$1 AND scope='subject' ORDER BY clock_occurrence_id",
            &[&subject],
        )
        .await
        .expect("read subject clock occurrences")
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2)))
        .collect()
}

/// Moves the given rounds past their result window, the state a retention pass finds
/// `terminalDays` after settlement.
async fn expire_review_results(fixture: &Fixture, request_ids: &[Uuid]) {
    let now = Utc::now();
    let expired = request_ids.to_vec();
    for statement in [
        "UPDATE casework_review_results SET completed_at=$2,available_until=$3
         WHERE request_id=ANY($1)",
        "UPDATE casework_review_terminal_events SET completed_at=$2,retained_until=$3
         WHERE request_id=ANY($1)",
        "UPDATE casework_review_requests SET terminal_at=$2,result_available_until=$3
         WHERE request_id=ANY($1)",
    ] {
        fixture
            .database
            .execute(
                statement,
                &[
                    &expired,
                    &(now - TimeDelta::days(2)),
                    &(now - TimeDelta::days(1)),
                ],
            )
            .await
            .expect("expire terminal results before cleanup runs");
    }
}

#[tokio::test]
async fn terminal_retention_erases_every_clock_occurrence_bound_to_an_expired_round() {
    let fixture = fixture().await;
    let service = subject_clock_retention_service(&fixture);

    // A rejected round completes both clocks; a changes-requested round
    // completes both request-owned clocks, and no later
    // round continues it. The third round is left in the state an earlier
    // retention pass produced: result erased and tasks gone, clocks kept.
    let rejected = settle_clock_retention_round(
        &fixture,
        &service,
        "clock-retention-rejected",
        1,
        "incorrect",
    )
    .await;
    let changes = settle_clock_retention_round(
        &fixture,
        &service,
        "clock-retention-changes",
        1,
        "needs-correction",
    )
    .await;
    let already_erased =
        settle_clock_retention_round(&fixture, &service, "clock-retention-erased", 1, "incorrect")
            .await;
    let settled = vec![
        ("activity".to_owned(), "completed".to_owned()),
        ("subject".to_owned(), "completed".to_owned()),
    ];
    assert_eq!(
        clock_occurrences_for_request(&fixture, rejected).await,
        settled
    );
    assert_eq!(
        clock_occurrences_for_request(&fixture, already_erased).await,
        settled
    );
    assert_eq!(
        clock_occurrences_for_request(&fixture, changes).await,
        vec![
            ("activity".to_owned(), "completed".to_owned()),
            ("subject".to_owned(), "completed".to_owned()),
        ]
    );

    expire_review_results(&fixture, &[rejected, changes, already_erased]).await;
    fixture
        .database
        .execute(
            "DELETE FROM casework_review_tasks WHERE request_id=$1",
            &[&already_erased],
        )
        .await
        .expect("remove tasks as an earlier retention pass did");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests SET result_erased_at=$2 WHERE request_id=$1",
            &[&already_erased, &(Utc::now() - TimeDelta::hours(1))],
        )
        .await
        .expect("mark the result erased by an earlier retention pass");

    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("scrub terminal review payloads");

    for request_id in [rejected, changes, already_erased] {
        assert_eq!(
            clock_occurrences_for_request(&fixture, request_id).await,
            Vec::new(),
            "a clock occurrence carries the subject identifiers past terminalDays"
        );
    }
    assert_eq!(
        subject_clocks_for_subject(&fixture, "clock-retention-changes").await,
        Vec::new(),
        "each completed clock expires with its own request"
    );
    let orphaned_effects: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_clock_effects e
             WHERE NOT EXISTS(SELECT 1 FROM casework_review_clock_occurrences o
                              WHERE o.clock_occurrence_id=e.clock_occurrence_id)",
            &[],
        )
        .await
        .expect("count clock effects")
        .get(0);
    assert_eq!(orphaned_effects, 0);
    for request_id in [rejected, changes, already_erased] {
        assert_eq!(
            count_for_request(&fixture, "casework_review_requests", request_id).await,
            1,
            "the request is kept for its accountability period"
        );
        assert_eq!(
            count_for_request(&fixture, "casework_review_accountability", request_id).await,
            1,
            "clock erasure leaves minimized accountability in place"
        );
    }
}

#[tokio::test]
async fn request_clock_retention_is_independent_for_successive_requests() {
    let fixture = fixture().await;
    let service = subject_clock_retention_service(&fixture);
    let subject = "clock-retention-window";

    let first =
        settle_clock_retention_round(&fixture, &service, subject, 1, "needs-correction").await;
    let prior_clocks = subject_clocks_for_subject(&fixture, subject).await;
    assert_eq!(prior_clocks.len(), 1);
    let (prior_clock, bound_to, state) = prior_clocks[0].clone();
    assert_eq!((bound_to, state.as_str()), (first, "completed"));

    // A successor owns a distinct clock even while the prior result is retained.
    let second =
        settle_clock_retention_round(&fixture, &service, subject, 2, "needs-correction").await;
    let retained = subject_clocks_for_subject(&fixture, subject).await;
    assert_eq!(retained.len(), 2);
    let second_clock = retained
        .iter()
        .find(|(_, request, _)| *request == second)
        .unwrap()
        .0;
    assert_ne!(prior_clock, second_clock);
    assert!(retained.iter().all(|(_, _, state)| state == "completed"));
    expire_review_results(&fixture, &[first]).await;
    fixture.service_v1.erase_expired_reviews().await.unwrap();
    assert_eq!(
        subject_clocks_for_subject(&fixture, subject).await,
        vec![(second_clock, second, "completed".into())]
    );

    // No resubmission arrives inside the second round's window.
    expire_review_results(&fixture, &[second]).await;
    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("expire the second round");
    assert_eq!(
        subject_clocks_for_subject(&fixture, subject).await,
        Vec::new()
    );

    let resubmitted_at = Utc::now();
    let third = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, clock_retention_request(subject, 3)),
            &format!("create-{subject}-3"),
        )
        .await
        .expect("a round after clock erasure is accepted");
    let clocks = service
        .review_clocks(
            &fixture.producer,
            third.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read the fresh round's clocks");
    let subject_clock = clocks
        .iter()
        .find(|clock| clock.clock_id == "subject-deadline")
        .expect("the fresh round has a subject clock");
    assert_ne!(subject_clock.clock_occurrence_id, prior_clock);
    assert_eq!(subject_clock.state, ReviewClockState::Running);
    assert!(subject_clock.anchor_at >= resubmitted_at);
    assert_eq!(
        subject_clock.due_at,
        Some(subject_clock.anchor_at + TimeDelta::hours(1)),
        "the fresh subject clock computes a full deadline from the resubmission"
    );
}

/// Even if retention cleanup lags, a successor receives a distinct clock budget.
/// The expired request's clock remains independently erasable without changing it.
#[tokio::test]
async fn a_new_request_clock_never_reuses_an_expired_requests_budget() {
    let fixture = fixture().await;
    let service = subject_clock_retention_service(&fixture);
    let subject = "clock-retention-late-round";

    let first =
        settle_clock_retention_round(&fixture, &service, subject, 1, "needs-correction").await;
    let prior_clocks = subject_clocks_for_subject(&fixture, subject).await;
    assert_eq!(prior_clocks.len(), 1);
    let (prior_clock, bound_to, state) = prior_clocks[0].clone();
    assert_eq!((bound_to, state.as_str()), (first, "completed"));

    // Push the first round's result window into the past without running
    // retention, reproducing a retention pass that has not caught up yet (or
    // skipped a locked request) by the time the next round arrives.
    expire_review_results(&fixture, &[first]).await;

    let resubmitted_at = Utc::now();
    let second = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, clock_retention_request(subject, 2)),
            &format!("create-{subject}-2"),
        )
        .await
        .expect("a round after the bound round's expiry is accepted");
    let clocks = service
        .review_clocks(
            &fixture.producer,
            second.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read the fresh round's clocks");
    let subject_clock = clocks
        .iter()
        .find(|clock| clock.clock_id == "subject-deadline")
        .expect("the fresh round has a subject clock");

    assert_ne!(
        subject_clock.clock_occurrence_id, prior_clock,
        "an occurrence bound to an expired round is erased, not rebound"
    );
    assert_eq!(subject_clock.request_id, second.accepted.request_id);
    assert_eq!(subject_clock.state, ReviewClockState::Running);
    assert!(subject_clock.anchor_at >= resubmitted_at);
    assert_eq!(
        subject_clock.due_at,
        Some(subject_clock.anchor_at + TimeDelta::hours(1)),
        "the fresh subject clock computes a full deadline from the new round"
    );

    fixture
        .service_v1
        .erase_expired_reviews()
        .await
        .expect("erase the expired request clock independently");
    let old_still_exists: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_clock_occurrences
             WHERE clock_occurrence_id=$1",
            &[&prior_clock],
        )
        .await
        .expect("check the expired occurrence")
        .get(0);
    assert_eq!(
        old_still_exists, 0,
        "the occurrence bound to the expired round is erased, not left behind"
    );
}

#[tokio::test]
async fn canonical_json_bounds_allow_safe_postgresql_expansion_for_context_and_drafts() {
    let fixture = fixture().await;
    let mut project = project("canonical-storage");
    let schema_examples = vec![1e100_f64; 8_000];
    project.review_policies[0].display_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["summary", "numbers"],
        "properties": {
            "summary": {"type": "string", "maxLength": 160},
            "numbers": {
                "type": "array",
                "maxItems": 1200,
                "items": {"type": "number"}
            }
        },
        "examples": schema_examples
    });
    project.review_policies[0]
        .result_schema
        .as_mut()
        .expect("result schema")
        .as_object_mut()
        .expect("object result schema")
        .insert("examples".to_owned(), json!(vec![1e100_f64; 8_000]));
    project.check().expect("canonical storage project");
    for schema in [
        &project.review_policies[0].display_schema,
        project.review_policies[0]
            .result_schema
            .as_ref()
            .expect("result schema"),
    ] {
        let bytes =
            registry_platform_canonical_json::canonicalize_json(schema).expect("canonical schema");
        assert!(bytes.len() > 48 * 1024);
        assert!(bytes.len() <= 64 * 1024);
    }
    let policy_snapshot = project.review_policies[0]
        .compile(&project)
        .expect("bounded policy snapshot");
    assert!(
        registry_platform_canonical_json::canonicalize_json(
            &serde_json::to_value(policy_snapshot).expect("policy snapshot value")
        )
        .expect("canonical policy snapshot")
        .len()
            <= MAXIMUM_REVIEW_POLICY_CLOSURE_BYTES
    );
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("canonical storage service");
    let numbers = vec![1e100_f64; 1_000];
    let expanded = json!({"numbers": numbers, "summary": "bounded expansion"});
    assert!(
        registry_platform_canonical_json::canonicalize_json(&expanded)
            .expect("canonical expansion")
            .len()
            < 16 * 1024
    );
    let mut create = request("record-canonical-storage", "producer-ref-canonical-storage");
    create.context = ReviewContext::Submitted {
        snapshot: expanded.clone(),
    };
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, create),
            "create-canonical-storage",
        )
        .await
        .expect("store admitted submitted context");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-canonical-storage",
        )
        .await
        .expect("claim canonical storage task");
    service
        .save_review_task_draft(
            &fixture.reviewer_a,
            task,
            None,
            "",
            claimed.revision,
            ReviewTaskDraftInput {
                body: expanded.clone(),
            },
            "draft-canonical-storage",
        )
        .await
        .expect("store admitted canonical draft");
    let stored = fixture
        .database
        .query_one(
            "SELECT octet_length(r.context::text),octet_length(d.body::text),
                    octet_length(r.policy_snapshot::text)
             FROM casework_review_requests r
             JOIN casework_review_tasks t USING(request_id)
             JOIN casework_review_task_drafts d USING(task_id)
             WHERE r.request_id=$1",
            &[&created.accepted.request_id],
        )
        .await
        .expect("measure expanded PostgreSQL jsonb storage");
    assert!(stored.get::<_, i32>(0) > 65_536);
    assert!(stored.get::<_, i32>(1) > 65_536);
    assert!(stored.get::<_, i32>(2) > 262_144);
    assert!(stored.get::<_, i32>(2) <= 16 * 1024 * 1024);
    assert!(matches!(
        service
            .save_review_task_draft(
                &fixture.reviewer_a,
                task,
                None,
                "",
                claimed.revision + 1,
                ReviewTaskDraftInput {
                    body: json!({"oversized": "x".repeat(17 * 1024)}),
                },
                "draft-canonical-storage-too-large",
            )
            .await,
        Err(ReviewRuntimeError::Validation(error)) if error.reason==ReviewValidationReason::MaximumBytesExceeded
    ));
}

#[tokio::test]
async fn retention_cleanup_skips_locked_rows_and_processes_one_bounded_batch() {
    let mut fixture = fixture().await;
    let mut request_ids = Vec::new();
    for index in 0..102 {
        let request_id = Uuid::new_v4();
        let producer_id = format!("retention-batch-{index}");
        let subject_id = format!("retention-subject-{index}");
        fixture
            .database
            .execute(
                "INSERT INTO casework_review_requests(
                    request_id,producer_id,producer_issuer,producer_subject,source_namespace,
                    subject_source,subject_type,subject_id,subject_version,subject_digest,
                    requester_reference,context_strategy,context,policy_id,policy_version,
                    policy_digest,policy_snapshot,submission_digest,lifecycle,active_stage_index,
                    revision,created_at,updated_at,terminal_at,result_available_until,
                    accountability_retained_until)
                 VALUES($1,$2,'https://issuer.test','retention-service','registry','registry',
                    'record',$3,'1',$4,$3,'submitted','{}'::jsonb,'retention','1',$4,
                    '{}'::jsonb,$4,'approved',NULL,1,now()-interval '4 days',
                    now()-interval '3 days',now()-interval '3 days',
                    now()-interval '2 days',now()-interval '1 day')",
                &[
                    &request_id,
                    &producer_id,
                    &subject_id,
                    &format!("sha256:{}", "a".repeat(64)),
                ],
            )
            .await
            .expect("insert retention batch request");
        request_ids.push(request_id);
    }
    let service = fixture.service_v1.clone();
    let locked_request = request_ids[0];
    let locking = fixture
        .database
        .transaction()
        .await
        .expect("begin retention row lock");
    locking
        .query_one(
            "SELECT request_id FROM casework_review_requests
             WHERE request_id=$1 FOR UPDATE",
            &[&locked_request],
        )
        .await
        .expect("lock one expired request");
    assert_eq!(
        service
            .erase_expired_reviews()
            .await
            .expect("run bounded retention batch around lock"),
        100
    );
    let remaining: i64 = locking
        .query_one("SELECT count(*) FROM casework_review_requests", &[])
        .await
        .expect("count requests after bounded batch")
        .get(0);
    assert_eq!(remaining, 2);
    locking.commit().await.expect("release retention row lock");
    assert_eq!(
        service
            .erase_expired_reviews()
            .await
            .expect("finish retention batch"),
        2
    );
}

/// A review service over the fixture's database whose audit destination is
/// a fresh capture, so a test can refuse entries without stopping the
/// fixture's own writer.
fn service_with_audit(
    fixture: &Fixture,
    project: CaseworkProject,
) -> (CaseworkService, registry_casework::AuditCapture) {
    let (audit, capture) = registry_casework::CaseworkAudit::capture();
    let service = CaseworkService::new(
        fixture.store.clone().with_audit(audit),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("audited review service");
    (service, capture)
}

/// The single response entry for `event` naming `field`, after checking the
/// operation wrote its request entry first under the same correlation.
fn audited_response(
    capture: &registry_casework::AuditCapture,
    event: &str,
    field: &str,
    value: &str,
) -> serde_json::Value {
    let entries = capture.entries();
    let matching: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| {
            entry["phase"] == "response"
                && entry["record"]["event"] == format!("casework.{event}")
                && entry["record"][field] == value
        })
        .map(|(position, _)| position)
        .collect();
    assert_eq!(matching.len(), 1, "one {event} response entry");
    let response = &entries[matching[0]];
    assert_eq!(response["schema"], "registry-casework-audit/v1");
    assert!(
        entries[..matching[0]].iter().any(|entry| {
            entry["phase"] == "request"
                && entry["correlation"] == response["correlation"]
                && entry["record"]["event"] == format!("casework.{event}")
        }),
        "the {event} request entry precedes its response under one correlation"
    );
    response["record"].clone()
}

/// The replayed operation wrote exactly its request entry and one response
/// entry naming the replayed outcome, under one correlation.
fn assert_replay_audited(capture: &registry_casework::AuditCapture, event: &str) {
    let entries = capture.entries();
    assert_eq!(
        entries.len(),
        2,
        "one request and one response entry for the {event} replay"
    );
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[0]["record"]["event"], format!("casework.{event}"));
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
    assert_eq!(
        entries[1]["record"],
        json!({"event": format!("casework.{event}"), "outcome": "replayed"})
    );
}

async fn history_event(fixture: &Fixture, request_id: Uuid, task: Uuid, kind: &str) -> Uuid {
    fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_history
             WHERE request_id=$1 AND task_id=$2 AND kind=$3",
            &[&request_id, &task, &kind],
        )
        .await
        .unwrap_or_else(|error| panic!("{kind} history event: {error}"))
        .get(0)
}

#[tokio::test]
async fn accountability_read_requires_live_retention_and_a_committed_audit() {
    let fixture = fixture().await;
    let (service, audit) = service_with_audit(&fixture, answer_project(false));
    let mut answer_request = request("accountability-record", "accountability-ref");
    answer_request.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(&fixture.producer, answer_request, "create-accountability")
        .await
        .expect("create accountability review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-accountability",
        )
        .await
        .expect("claim accountability review");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Answer {
                    outcome: "found".to_owned(),
                    public_reason: None,
                    reason: Some("private accountability reason".to_owned()),
                    result: Some(json!({"correction": "accountable answer"})),
                },
            },
            None,
            "",
            2,
            "decide-accountability",
        )
        .await
        .expect("decide accountability review");
    let accountability_event: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("accountability event")
        .get(0);

    let accountability = service
        .review_accountability(&fixture.supervisor, accountability_event)
        .await
        .expect("audited accountability read");
    assert_eq!(accountability.actor, fixture.reviewer_a.principal);
    assert_eq!(
        accountability.private_reason.as_deref(),
        Some("private accountability reason")
    );
    let read_audit = audited_response(
        &audit,
        "review-accountability-read",
        "accountabilityEventId",
        &accountability_event.to_string(),
    );
    assert_eq!(
        read_audit["principalPseudonym"],
        audit.principal(
            &fixture.supervisor.principal.issuer,
            &fixture.supervisor.principal.subject
        )
    );
    assert_eq!(read_audit["profileId"], fixture.supervisor.profile_id);
    let audit_text = serde_json::to_string(&audit.entries()).expect("audit entries");
    assert!(!audit_text.contains("private accountability reason"));
    assert!(!audit_text.contains(&fixture.reviewer_a.principal.subject));

    // The request entry is refused: the protected record is never read.
    let (refusing, refused) = service_with_audit(&fixture, answer_project(false));
    refused.refuse_after(0);
    assert!(matches!(
        refusing
            .review_accountability(&fixture.supervisor, accountability_event)
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    assert!(refused.entries().is_empty());

    // The response entry is refused: the record is read but not returned.
    let (refusing, refused) = service_with_audit(&fixture, answer_project(false));
    refused.refuse_after(1);
    assert!(matches!(
        refusing
            .review_accountability(&fixture.supervisor, accountability_event)
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    let entries = refused.entries();
    assert_eq!(entries.len(), 1, "only the request entry was accepted");
    assert_eq!(entries[0]["phase"], "request");

    let now = Utc::now();
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability
             SET occurred_at=$2,retained_until=$3 WHERE event_id=$1",
            &[
                &accountability_event,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("expire accountability record");
    assert!(matches!(
        service
            .review_accountability(&fixture.supervisor, accountability_event)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let reads_after_expiry = audit
        .responses("review-accountability-read")
        .into_iter()
        .filter(|record| record["accountabilityEventId"] == accountability_event.to_string())
        .count();
    assert_eq!(reads_after_expiry, 1, "an absent record discloses nothing");
}

#[tokio::test]
async fn accountability_receipts_pin_selected_outcomes_through_independent_retention() {
    let fixture = fixture().await;
    let mut policy = answer_project(false);
    policy.review_policies[0].outcomes =
        [("confirm", "Confirm"), ("return", "Return for correction")]
            .into_iter()
            .map(|(id, label)| ReviewOutcomePolicy {
                id: id.to_owned(),
                label: label.to_owned(),
                settlement: ReviewOutcomeSettlement::Answered,
                reason_required: true,
                public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
                result_required: false,
            })
            .collect();
    let (service, audit) = service_with_audit(&fixture, policy.clone());
    let mut records = Vec::new();
    for (code, label) in [("confirm", "Confirm"), ("return", "Return for correction")] {
        let mut input = request(&format!("selected-{code}"), &format!("BATCH-{code}"));
        input.policy = service
            .review_policy_description(&fixture.producer, "registry-answer")
            .unwrap()
            .binding()
            .into();
        let accepted = service
            .create_review_request(&fixture.producer, input, &format!("create-{code}"))
            .await
            .unwrap()
            .accepted;
        let task = task_id(&fixture, accepted.request_id, 0).await;
        service
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                1,
                &format!("claim-{code}"),
            )
            .await
            .unwrap();
        service
            .decide_review_task(
                &fixture.reviewer_a,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Answer {
                        outcome: code.to_owned(),
                        public_reason: None,
                        reason: Some("PRIVATE_REASON_CANARY".to_owned()),
                        result: None,
                    },
                },
                None,
                "",
                2,
                &format!("decide-{code}"),
            )
            .await
            .unwrap();
        let event: Uuid = fixture
            .database
            .query_one(
                "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
                &[&task],
            )
            .await
            .unwrap()
            .get(0);
        records.push((accepted, task, event, code, label));
    }
    policy.review_policies[0].version = "later".to_owned();
    for outcome in &mut policy.review_policies[0].outcomes {
        outcome.label = "Changed current label".to_owned();
    }
    let (changed, _) = service_with_audit(&fixture, policy);
    for (accepted, task, event, code, label) in &records {
        let accountability = changed
            .review_accountability(&fixture.supervisor, *event)
            .await
            .unwrap();
        let receipt = accountability.decision_receipt.unwrap();
        assert_eq!(receipt.policy, accepted.policy);
        assert_eq!(receipt.outcome, *code);
        assert_eq!(receipt.outcome_label.as_deref(), Some(*label));
        assert_eq!(receipt.decided_at, accountability.occurred_at);
        assert_eq!(accountability.decision, "answer");
        assert_eq!(
            accountability.private_reason.as_deref(),
            Some("PRIVATE_REASON_CANARY")
        );
        let own = changed
            .review_task(&fixture.reviewer_a, *task, None, "")
            .await
            .unwrap()
            .decision_receipt
            .unwrap();
        assert_eq!(own, receipt);
    }
    let (accepted, task, event, _, _) = &records[0];
    assert!(matches!(
        service
            .review_accountability(&fixture.reviewer_b, *event)
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    let outsider = actor("outside-team", CaseworkActsAs::Supervisor, "supervisor");
    assert!(matches!(
        service.review_accountability(&outsider, *event).await,
        Err(ReviewRuntimeError::NotFound)
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability SET outcome=NULL WHERE event_id=$1",
            &[event],
        )
        .await
        .unwrap();
    assert!(
        service
            .review_accountability(&fixture.supervisor, *event)
            .await
            .unwrap()
            .decision_receipt
            .is_none(),
        "a legacy missing selection must never be inferred from its action"
    );
    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability SET outcome='confirm' WHERE event_id=$1",
            &[event],
        )
        .await
        .unwrap();
    fixture.database.execute("UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',result_available_until=now()-interval '1 day' WHERE request_id=$1", &[&accepted.request_id]).await.unwrap();
    let before = service
        .review_accountability(&fixture.supervisor, *event)
        .await
        .unwrap()
        .decision_receipt
        .unwrap();
    service.erase_expired_reviews().await.unwrap();
    assert_eq!(
        count_for_request(&fixture, "casework_review_decisions", accepted.request_id).await,
        0
    );
    assert!(matches!(
        service
            .review_task(&fixture.reviewer_a, *task, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert_eq!(
        service
            .review_accountability(&fixture.supervisor, *event)
            .await
            .unwrap()
            .decision_receipt,
        Some(before)
    );
    fixture.database.execute("UPDATE casework_review_accountability SET occurred_at=now()-interval '366 days',retained_until=now()-interval '1 day' WHERE event_id=$1", &[event]).await.unwrap();
    assert!(matches!(
        service
            .review_accountability(&fixture.supervisor, *event)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(!serde_json::to_string(&audit.entries())
        .unwrap()
        .contains("PRIVATE_REASON_CANARY"));
}

#[tokio::test]
async fn own_decisions_filter_authors_scope_and_continue_past_hidden_source_candidates() {
    let fixture = fixture().await;
    let mut policy = project("own-history");
    policy.review_policies[0].stages.truncate(1);
    policy.inbox = InboxPolicy {
        default_page_size: 1,
        maximum_candidate_scan: 2,
        maximum_source_reads: 2,
        maximum_concurrent_source_reads: 1,
        page_deadline_milliseconds: 5_000,
    };
    let build = |policy: CaseworkProject| {
        policy.check().expect("bounded own-history project");
        CaseworkService::new(
            fixture.store.clone(),
            policy,
            [Arc::new(ReviewSource {
                revoked: Arc::clone(&fixture.source_revoked),
                state: Arc::clone(&fixture.source_state),
                read_blocked: Arc::clone(&fixture.source_read_blocked),
                read_started: Arc::clone(&fixture.source_read_started),
                read_continue: Arc::clone(&fixture.source_read_continue),
                advanced: Arc::clone(&fixture.source_advanced),
            }) as Arc<dyn ReviewContextProvider>],
        )
        .unwrap()
    };
    let submitted = build(policy.clone());
    current_source(&mut policy);
    let source = build(policy.clone());
    let mut own = Vec::new();
    let mut requests = Vec::new();
    for index in 0..5 {
        let service = if (1..4).contains(&index) {
            &source
        } else {
            &submitted
        };
        let mut input = request(&format!("own-history-{index}"), &format!("BATCH-{index}"));
        if (1..4).contains(&index) {
            input.context = ReviewContext::CurrentSource {
                binding: SourceContextBinding {
                    reference: format!("registry:record:own-history-{index}"),
                },
            };
        }
        let accepted = service
            .create_review_request(
                &fixture.producer,
                bind_request(service, input),
                &format!("create-own-{index}"),
            )
            .await
            .unwrap()
            .accepted;
        let task = task_id(&fixture, accepted.request_id, 0).await;
        let profile = (1..4).contains(&index).then_some("staff");
        let author = if index == 4 {
            &fixture.reviewer_b
        } else {
            &fixture.reviewer_a
        };
        // A previous holder cannot discover the colleague's eventual receipt.
        let revision = if index == 4 {
            service
                .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim-prior-author")
                .await
                .unwrap();
            service
                .release_review_task(&fixture.reviewer_a, task, 2, "release-prior-author")
                .await
                .unwrap();
            3
        } else {
            1
        };
        service
            .claim_review_task(
                author,
                task,
                profile,
                "human-bearer",
                revision,
                &format!("claim-own-{index}"),
            )
            .await
            .unwrap();
        service
            .decide_review_task(
                author,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None,
                    },
                },
                profile,
                "human-bearer",
                revision + 1,
                &format!("decide-own-{index}"),
            )
            .await
            .unwrap();
        if index != 4 {
            own.push(task);
            requests.push(accepted.request_id);
        }
    }
    // A fresh service instance has no decision-time session state or saved link.
    let source = build(policy);
    let fresh = fixture.reviewer_a.clone();
    let first = source
        .own_review_decisions(
            &fresh,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            1,
        )
        .await
        .unwrap();
    assert_eq!(first.items[0].task_id, own[3]);
    assert_eq!(first.items[0].requester_reference, "BATCH-3");
    let reopened = source
        .review_task(
            &fresh,
            first.items[0].task_id,
            Some("staff"),
            "human-bearer",
        )
        .await
        .unwrap();
    assert_eq!(
        Some(first.items[0].decision_receipt.clone()),
        reopened.decision_receipt
    );
    let context = source
        .review_task_context(
            &fresh,
            first.items[0].task_id,
            Some("staff"),
            "human-bearer",
        )
        .await
        .unwrap();
    assert_eq!(context.request_id, first.items[0].request_id);
    assert_eq!(
        context.requester_reference,
        first.items[0].requester_reference
    );
    assert!(matches!(
        context.context,
        registry_casework_core::ReviewTaskContextData::CurrentSource {
            binding_status: registry_casework_core::ReviewSourceBindingStatus::Current,
            projection: Some(_),
            ..
        }
    ));
    let next = source
        .own_review_decisions(
            &fresh,
            Some("staff"),
            "human-bearer",
            Some("review"),
            first.next_cursor,
            1,
        )
        .await
        .unwrap();
    assert_eq!(next.items[0].task_id, own[2]);
    // A timestamp tie must neither skip nor repeat an authored decision.
    let tied_at: chrono::DateTime<Utc> = fixture
        .database
        .query_one("SELECT now()", &[])
        .await
        .unwrap()
        .get(0);
    let mut tied_tasks = vec![own[2], own[3]];
    tied_tasks.sort_by_key(|task| std::cmp::Reverse(*task));
    for statement in [
        "UPDATE casework_review_decisions SET decided_at=$2 WHERE task_id=ANY($1)",
        "UPDATE casework_review_accountability SET occurred_at=$2 WHERE task_id=ANY($1)",
    ] {
        fixture
            .database
            .execute(statement, &[&tied_tasks, &tied_at])
            .await
            .unwrap();
    }
    let tied_first = source
        .own_review_decisions(
            &fresh,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            1,
        )
        .await
        .unwrap();
    assert_eq!(tied_first.items.len(), 1);
    assert_eq!(tied_first.items[0].task_id, tied_tasks[0]);
    assert_eq!(tied_first.items[0].decision_receipt.decided_at, tied_at);
    let tied_next = source
        .own_review_decisions(
            &fresh,
            Some("staff"),
            "human-bearer",
            Some("review"),
            tied_first.next_cursor,
            1,
        )
        .await
        .unwrap();
    assert_eq!(tied_next.items.len(), 1);
    assert_eq!(tied_next.items[0].task_id, tied_tasks[1]);
    assert_eq!(tied_next.items[0].decision_receipt.decided_at, tied_at);
    assert!(
        tied_next.next_cursor.is_some(),
        "older decisions remain pageable"
    );
    fixture.database.batch_execute("INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('intake','review-team',1)").await.unwrap();
    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
            &[&own[0]],
        )
        .await
        .unwrap();
    let selected = source
        .own_review_decisions(&fresh, Some("staff"), "", Some("intake"), None, 1)
        .await
        .unwrap();
    assert_eq!(
        selected
            .items
            .iter()
            .map(|row| row.task_id)
            .collect::<Vec<_>>(),
        [own[0]],
        "the older authored task is selected before pagination"
    );
    assert_eq!(selected.next_cursor, None);
    assert_eq!(
        selected.status,
        registry_casework_core::PageStatus::Complete
    );
    let reopened = source
        .review_task(&fresh, selected.items[0].task_id, None, "")
        .await
        .unwrap();
    assert_eq!(
        reopened.decision_receipt,
        Some(selected.items[0].decision_receipt.clone())
    );
    let context = source
        .review_task_context(&fresh, selected.items[0].task_id, None, "")
        .await
        .unwrap();
    assert_eq!(context.request_id, selected.items[0].request_id);
    assert_eq!(
        context.requester_reference,
        selected.items[0].requester_reference
    );
    assert!(matches!(
        context.context,
        registry_casework_core::ReviewTaskContextData::Submitted { snapshot }
            if snapshot == json!({"summary": "Review own-history-0"})
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='review' WHERE task_id=$1",
            &[&own[0]],
        )
        .await
        .unwrap();
    let mut foreign_issuer = fresh.clone();
    foreign_issuer.principal.issuer = "https://another-issuer.test".to_owned();
    set_review_membership(&fixture, &foreign_issuer, "staff", true).await;
    assert_eq!(
        serde_json::to_value(
            source
                .own_review_decisions(&foreign_issuer, Some("staff"), "", None, None, 1)
                .await
                .unwrap()
        )
        .unwrap(),
        json!({"items": [], "status": "complete"}),
        "the same eligible subject under another issuer is not the decision author"
    );
    assert!(matches!(
        source
            .own_review_decisions(&foreign_issuer, Some("staff"), "", None, Some(own[3]), 1)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(matches!(
        source
            .own_review_decisions(&fixture.producer, None, "", None, None, 1)
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert!(matches!(
        source
            .own_review_decisions(
                &actor("reviewer-a", CaseworkActsAs::Administrator, "administrator"),
                None,
                "",
                None,
                None,
                1
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    let wrong_profile = actor("reviewer-a", CaseworkActsAs::Staff, "not-pinned");
    assert!(source
        .own_review_decisions(&wrong_profile, None, "", None, None, 1)
        .await
        .unwrap()
        .items
        .is_empty());
    assert!(matches!(
        source
            .own_review_decisions(
                &fixture.reviewer_b,
                Some("staff"),
                "",
                None,
                Some(own[3]),
                1
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    fixture.source_revoked.store(true, Ordering::SeqCst);
    // The source's refusal is told apart from a task Casework does not show.
    assert!(matches!(
        source
            .review_task_context(&fresh, own[3], Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
    assert!(matches!(
        source
            .review_task_context(&fresh, Uuid::new_v4(), Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let hidden = source
        .own_review_decisions(
            &fresh,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            1,
        )
        .await
        .unwrap();
    assert!(hidden.items.is_empty());
    assert_eq!(
        hidden.status,
        registry_casework_core::PageStatus::BudgetExhausted
    );
    let checkpoint = hidden.next_cursor.unwrap();
    assert!(!own.contains(&checkpoint));
    assert!(matches!(
        source
            .own_review_decisions(
                &fresh,
                Some("another"),
                "",
                Some("review"),
                Some(checkpoint),
                1
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(
        matches!(
            source
                .own_review_decisions(&fresh, Some("staff"), "", Some("review"), Some(own[3]), 1)
                .await,
            Err(ReviewRuntimeError::ResultExpired)
        ),
        "a raw anchor still requires current source visibility"
    );
    for (caller, queue) in [
        (&fixture.reviewer_b, Some("review")),
        (&fresh, None),
        (&wrong_profile, Some("review")),
    ] {
        assert!(matches!(
            source
                .own_review_decisions(caller, Some("staff"), "", queue, Some(checkpoint), 1)
                .await,
            Err(ReviewRuntimeError::ResultExpired)
        ));
    }
    assert!(matches!(
        source
            .review_tasks(
                &fresh,
                Some("staff"),
                "",
                Some("review"),
                Some(checkpoint),
                1
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    let mut cursor = Some(checkpoint);
    let mut found = Vec::new();
    for _ in 0..5 {
        let page = source
            .own_review_decisions(
                &fresh,
                Some("staff"),
                "human-bearer",
                Some("review"),
                cursor,
                1,
            )
            .await
            .unwrap();
        found.extend(page.items.iter().map(|row| row.task_id));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(found, [own[0]]);
    assert_eq!(cursor, None);
    fixture.source_revoked.store(false, Ordering::SeqCst);
    fixture.source_advanced.store(true, Ordering::SeqCst);
    assert!(
        matches!(
            source
                .own_review_decisions(&fresh, Some("staff"), "", Some("review"), Some(own[3]), 1)
                .await,
            Err(ReviewRuntimeError::ResultExpired)
        ),
        "a readable old source projection cannot authorize an advanced occurrence"
    );
    fixture.source_advanced.store(false, Ordering::SeqCst);
    set_review_membership(&fixture, &fresh, "staff", false).await;
    assert!(matches!(
        source.review_task(&fresh, own[3], Some("staff"), "").await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        source
            .review_task_context(&fresh, own[3], Some("staff"), "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(source
        .own_review_decisions(&fresh, Some("staff"), "", None, None, 1)
        .await
        .unwrap()
        .items
        .is_empty());
    set_review_membership(&fixture, &fresh, "staff", true).await;
    fixture
        .database
        .batch_execute("DELETE FROM casework_queue_service WHERE queue_id='review'")
        .await
        .unwrap();
    assert!(source
        .own_review_decisions(&fresh, Some("staff"), "", None, None, 1)
        .await
        .unwrap()
        .items
        .is_empty());
    fixture.database.batch_execute("INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('review','review-team',1)").await.unwrap();
    // Age the whole retained lifecycle, including completion delivery. The
    // real erasure must expire its recipient binding before scrubbing it.
    assert_eq!(
        count_for_request(&fixture, "casework_review_completion_outbox", requests[0]).await,
        1,
        "completion remains present until real retention erasure"
    );
    let now = Utc::now();
    for statement in [
        "UPDATE casework_review_results SET completed_at=$2,available_until=$3 WHERE request_id=ANY($1)",
        "UPDATE casework_review_terminal_events SET completed_at=$2,retained_until=$3 WHERE request_id=ANY($1)",
        "UPDATE casework_review_completion_outbox SET next_attempt_at=CASE WHEN state='pending' THEN $2::timestamptz END,retained_until=$3 WHERE request_id=ANY($1)",
        "UPDATE casework_review_requests SET terminal_at=$2,result_available_until=$3 WHERE request_id=ANY($1)",
    ] {
        fixture
            .database
            .execute(
                statement,
                &[
                    &requests,
                    &(now - TimeDelta::days(91)),
                    &(now - TimeDelta::days(1)),
                ],
            )
            .await
            .expect("expire the retained own-decision lifecycle before real erasure");
    }
    assert_eq!(
        serde_json::to_value(
            source
                .own_review_decisions(&fresh, Some("staff"), "", None, None, 1)
                .await
                .unwrap()
        )
        .unwrap(),
        json!({"items": [], "status": "complete"})
    );
    source.erase_expired_reviews().await.unwrap();
    for table in [
        "casework_review_completion_outbox",
        "casework_review_decisions",
    ] {
        assert_eq!(count_for_request(&fixture, table, requests[0]).await, 0);
    }
    assert_eq!(
        count_for_request(&fixture, "casework_review_accountability", requests[0]).await,
        1,
        "the independently retained accountability is not erased with results"
    );
    assert!(matches!(
        source
            .own_review_decisions(&fresh, Some("staff"), "", None, Some(own[0]), 1)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(source
        .own_review_decisions(&fresh, Some("staff"), "", None, None, 1)
        .await
        .unwrap()
        .items
        .is_empty());
}

/// A source stops calling its subject reviewable once it acted on the
/// outcome. Decided Casework-owned state stays readable under current
/// Casework authority and retention after source concealment, while source
/// context stays hidden. Open work still needs a reviewable subject.
#[tokio::test]
async fn decided_review_state_stays_readable_after_the_source_conceals_context() {
    let fixture = fixture().await;
    let mut policy = project("decided-visible");
    policy.review_policies[0].stages.truncate(1);
    current_source(&mut policy);
    let service = CaseworkService::new(
        fixture.store.clone(),
        policy,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let mut created = Vec::new();
    for index in 0..2 {
        let mut input = request(
            &format!("decided-visible-{index}"),
            &format!("DECIDED-{index}"),
        );
        input.context = ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:decided-visible-{index}"),
            },
        };
        let accepted = service
            .create_review_request(
                &fixture.producer,
                bind_request(&service, input),
                &format!("create-decided-visible-{index}"),
            )
            .await
            .unwrap()
            .accepted;
        created.push((
            accepted.request_id,
            task_id(&fixture, accepted.request_id, 0).await,
        ));
    }
    let (request_id, decided) = created[0];
    let (_, open) = created[1];
    service
        .claim_review_task(
            &fixture.reviewer_a,
            decided,
            Some("staff"),
            "human-bearer",
            1,
            "claim-decided-visible",
        )
        .await
        .unwrap();
    service
        .decide_review_task(
            &fixture.reviewer_a,
            decided,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".to_owned(),
                    public_reason: Some("The record could not be matched.".to_owned()),
                    reason: Some("retained reason".to_owned()),
                    result: Some(json!({"correction": "bounded correction"})),
                },
            },
            Some("staff"),
            "human-bearer",
            2,
            "decide-decided-visible",
        )
        .await
        .unwrap();
    // The source acted on the outcome: it still shows the subject to the
    // caller but no longer offers it for review.
    *fixture.source_state.lock().unwrap() = false;

    let own = service
        .own_review_decisions(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        own.items.iter().map(|row| row.task_id).collect::<Vec<_>>(),
        [decided]
    );
    let supervised = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            None,
            10,
        )
        .await
        .unwrap();
    assert_eq!(
        supervised
            .items
            .iter()
            .map(|row| row.task_id)
            .collect::<Vec<_>>(),
        [decided],
        "open work the source no longer offers stays out of supervision"
    );
    let read = service
        .review_task(&fixture.reviewer_a, decided, Some("staff"), "human-bearer")
        .await
        .unwrap();
    assert_eq!(read.state, ReviewTaskState::Decided);
    let history = service
        .review_history(
            &fixture.reviewer_a,
            request_id,
            Some("staff"),
            "human-bearer",
            None,
            100,
        )
        .await
        .unwrap();
    assert!(!history.items.is_empty());
    service
        .add_review_note(
            &fixture.reviewer_a,
            request_id,
            Some("staff"),
            "human-bearer",
            ReviewNoteRequest {
                audience: ReviewHistoryAudience::Reviewers,
                note: "after the decision".to_owned(),
            },
            "note-decided-visible",
        )
        .await
        .unwrap();
    // Commands keep requiring a reviewable subject.
    assert!(service
        .claim_review_task(
            &fixture.reviewer_a,
            decided,
            Some("staff"),
            "human-bearer",
            3,
            "reclaim-decided-visible",
        )
        .await
        .is_err());
    assert!(matches!(
        service
            .claim_review_task(
                &fixture.reviewer_a,
                open,
                Some("staff"),
                "human-bearer",
                1,
                "claim-open-not-reviewable",
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        service
            .review_task(&fixture.reviewer_a, open, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));

    // Concealment still removes source-gated discovery and context, while the
    // retained Casework-owned decision and history remain available.
    fixture.source_revoked.store(true, Ordering::SeqCst);
    assert!(service
        .own_review_decisions(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            10,
        )
        .await
        .unwrap()
        .items
        .is_empty());
    assert!(service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            None,
            10,
        )
        .await
        .unwrap()
        .items
        .is_empty());
    let concealed_read = service
        .review_task(&fixture.reviewer_a, decided, Some("staff"), "human-bearer")
        .await
        .expect("retained decision is Casework-owned");
    assert_eq!(concealed_read.state, ReviewTaskState::Decided);
    assert!(concealed_read.decision_receipt.is_some());
    let concealed_history = service
        .review_history(
            &fixture.reviewer_a,
            request_id,
            Some("staff"),
            "human-bearer",
            None,
            100,
        )
        .await
        .expect("retained history is Casework-owned");
    assert!(concealed_history
        .items
        .iter()
        .any(|entry| entry.detail["note"] == "after the decision"));
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer",)
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
    assert!(matches!(
        service
            .add_review_note(
                &fixture.reviewer_a,
                request_id,
                Some("staff"),
                "human-bearer",
                ReviewNoteRequest {
                    audience: ReviewHistoryAudience::Reviewers,
                    note: "while concealed".to_owned(),
                },
                "note-concealed",
            )
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
}

/// Once the source acts on a decision, only that decision's author may recover
/// still-disclosed current-source context. Casework authority and authorship
/// must hold before and after provider I/O, the source must still disclose the
/// binding, and terminal retention still ends the read.
#[tokio::test]
async fn decided_current_source_context_is_retained_only_for_its_author() {
    let fixture = fixture().await;
    let mut policy = project("decided-context-author");
    policy.review_policies[0].stages.truncate(1);
    current_source(&mut policy);
    let service = CaseworkService::new(
        fixture.store.clone(),
        policy,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("decided context author service");
    let mut tasks = Vec::new();
    for suffix in ["decided", "open"] {
        let mut input = request(
            &format!("decided-context-{suffix}"),
            &format!("DECIDED-CONTEXT-{suffix}"),
        );
        input.context = ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:decided-context-{suffix}"),
            },
        };
        let accepted = service
            .create_review_request(
                &fixture.producer,
                bind_request(&service, input),
                &format!("create-decided-context-{suffix}"),
            )
            .await
            .expect("create current-source review")
            .accepted;
        tasks.push((
            accepted.request_id,
            task_id(&fixture, accepted.request_id, 0).await,
        ));
    }
    let (request_id, decided) = tasks[0];
    let (_, open) = tasks[1];
    service
        .claim_review_task(
            &fixture.reviewer_a,
            decided,
            Some("staff"),
            "human-bearer",
            1,
            "claim-decided-context-author",
        )
        .await
        .expect("claim decision-author task");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            decided,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".to_owned(),
                    public_reason: Some("The record could not be matched.".to_owned()),
                    reason: Some("retained author reason".to_owned()),
                    result: Some(json!({"correction": "bounded correction"})),
                },
            },
            Some("staff"),
            "human-bearer",
            2,
            "decide-decided-context-author",
        )
        .await
        .expect("record decision author");

    *fixture.source_state.lock().unwrap() = false;
    let context = service
        .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer")
        .await
        .expect("decision author recovers retained current-source context");
    assert_eq!(context.task_id, decided);
    assert_eq!(context.request_id, request_id);
    assert_eq!(context.requester_reference, "DECIDED-CONTEXT-decided");
    assert!(matches!(
        context.context,
        ReviewTaskContextData::CurrentSource {
            binding_status: ReviewSourceBindingStatus::Current,
            projection: Some(_),
            ..
        }
    ));
    for (actor, task) in [(&fixture.reviewer_b, decided), (&fixture.reviewer_a, open)] {
        assert!(matches!(
            service
                .review_task_context(actor, task, Some("staff"), "human-bearer")
                .await,
            Err(ReviewRuntimeError::NotFound)
        ));
    }

    let mut wrong_profile = fixture.reviewer_a.clone();
    wrong_profile.profile_id = "other-profile".to_owned();
    assert!(matches!(
        service
            .review_task_context(&wrong_profile, decided, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    fixture.source_revoked.store(true, Ordering::SeqCst);
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer",)
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
    fixture.source_revoked.store(false, Ordering::SeqCst);
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer",)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;

    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let pending_service = service.clone();
    let pending_reviewer = fixture.reviewer_a.clone();
    let pending = tokio::spawn(async move {
        pending_service
            .review_task_context(&pending_reviewer, decided, Some("staff"), "human-bearer")
            .await
    });
    fixture.source_read_started.notified().await;
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    fixture.source_read_continue.notify_one();
    assert!(matches!(
        pending.await.expect("context read joins"),
        Err(ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;

    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=now()-interval '2 seconds',
                 result_available_until=now()-interval '1 second'
             WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("expire retained decision context");
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer",)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET result_available_until=now()+interval '1 day', result_erased_at=now()
             WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("erase retained decision context");
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, decided, Some("staff"), "human-bearer",)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}

/// Builds a current-source service over the fixture's source with the
/// two-stage policy, creates one request and approves its first stage as
/// reviewer A. The request is still reviewing when this returns.
async fn current_source_primary_decided(
    fixture: &Fixture,
    suffix: &str,
) -> (CaseworkService, Uuid, Uuid) {
    let mut policy = project(&format!("staged-context-{suffix}"));
    current_source(&mut policy);
    let service = CaseworkService::new(
        fixture.store.clone(),
        policy,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("staged current-source service");
    let mut input = request(
        &format!("staged-context-{suffix}"),
        &format!("STAGED-CONTEXT-{suffix}"),
    );
    input.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: format!("registry:record:staged-context-{suffix}"),
        },
    };
    let request_id = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, input),
            &format!("create-staged-context-{suffix}"),
        )
        .await
        .expect("create staged current-source review")
        .accepted
        .request_id;
    let primary = task_id(fixture, request_id, 0).await;
    approve_staged_task(fixture, &service, &fixture.reviewer_a, primary, suffix).await;
    (service, request_id, primary)
}

async fn approve_staged_task(
    fixture: &Fixture,
    service: &CaseworkService,
    actor: &ActorContext,
    task: Uuid,
    suffix: &str,
) {
    assert!(*fixture.source_state.lock().unwrap());
    service
        .claim_review_task(
            actor,
            task,
            Some("staff"),
            "human-bearer",
            1,
            &format!("claim-staged-context-{suffix}-{task}"),
        )
        .await
        .expect("claim staged task");
    service
        .decide_review_task(
            actor,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            Some("staff"),
            "human-bearer",
            2,
            &format!("approve-staged-context-{suffix}-{task}"),
        )
        .await
        .expect("approve staged task");
}

/// A second-stage claim and the detail read straight after it agree while
/// the source still authorises the reviewer: the read returns the held task at
/// the claim's revision, never a concealed answer.
#[tokio::test]
async fn a_detail_read_right_after_a_current_source_claim_returns_the_held_task() {
    let fixture = fixture().await;
    let (service, request_id, _) = current_source_primary_decided(&fixture, "claim-read").await;
    let second = task_id(&fixture, request_id, 1).await;
    let claimed = service
        .claim_review_task(
            &fixture.reviewer_b,
            second,
            Some("staff"),
            "human-bearer",
            1,
            "claim-read-second",
        )
        .await
        .expect("claim the second stage");
    assert!(claimed.held_by_caller);
    let context = service
        .review_task_context(&fixture.reviewer_b, second, Some("staff"), "human-bearer")
        .await
        .expect("the detail read agrees with the claim");
    assert_eq!(context.task_id, second);
    let read = service
        .review_task(&fixture.reviewer_b, second, Some("staff"), "human-bearer")
        .await
        .expect("the held task reads back");
    assert!(read.held_by_caller);
    assert_eq!(read.revision, claimed.revision);
}

/// An earlier stage's decision does not release context while the request is
/// still in review: a source that stops calling the subject reviewable before
/// the request settles leaves the earlier stage's author with not found.
#[tokio::test]
async fn earlier_stage_author_gets_no_context_while_the_request_is_still_reviewing() {
    let fixture = fixture().await;
    let (service, _, primary) = current_source_primary_decided(&fixture, "reviewing").await;

    *fixture.source_state.lock().unwrap() = false;
    assert!(matches!(
        service
            .review_task_context(&fixture.reviewer_a, primary, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
}

/// After the request settles, each decision's author recovers only the context
/// of the task they decided. Another stage's author, and the same subject
/// under a different issuer, receive not found.
#[tokio::test]
async fn retained_context_authorship_is_scoped_to_the_decided_task_and_issuer() {
    let fixture = fixture().await;
    let (service, request_id, primary) = current_source_primary_decided(&fixture, "terminal").await;
    let secondary = task_id(&fixture, request_id, 1).await;
    approve_staged_task(
        &fixture,
        &service,
        &fixture.reviewer_b,
        secondary,
        "terminal",
    )
    .await;
    let lifecycle: String = fixture
        .database
        .query_one(
            "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("request lifecycle")
        .get(0);
    assert_ne!(lifecycle, "reviewing");

    *fixture.source_state.lock().unwrap() = false;
    for (actor, task) in [
        (&fixture.reviewer_a, primary),
        (&fixture.reviewer_b, secondary),
    ] {
        let context = service
            .review_task_context(actor, task, Some("staff"), "human-bearer")
            .await
            .expect("decision author reads their own task's retained context");
        assert_eq!(context.task_id, task);
    }
    for (actor, task) in [
        (&fixture.reviewer_a, secondary),
        (&fixture.reviewer_b, primary),
    ] {
        assert!(matches!(
            service
                .review_task_context(actor, task, Some("staff"), "human-bearer")
                .await,
            Err(ReviewRuntimeError::NotFound)
        ));
    }

    // The same subject under another issuer is a different principal, even
    // with its own current membership in the deciding team.
    let mut other_issuer = fixture.reviewer_a.clone();
    other_issuer.principal.issuer = "https://other-issuer.test".to_owned();
    set_review_membership(&fixture, &other_issuer, "staff", true).await;
    let other_task = service
        .review_task(&other_issuer, primary, Some("staff"), "human-bearer")
        .await
        .expect("other-issuer member reads the retained task");
    assert_eq!(other_task.decided_by_caller, Some(false));
    assert!(matches!(
        service
            .review_task_context(&other_issuer, primary, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
}

#[tokio::test]
async fn review_decisions_are_audited_after_the_decision_commits() {
    let fixture = fixture().await;
    let (service, audit) = service_with_audit(&fixture, answer_project(false));
    let mut answer_request = request("decision-audit", "decision-audit-ref");
    answer_request.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(&fixture.producer, answer_request, "create-decision-audit")
        .await
        .expect("create decision audit review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-decision-audit",
        )
        .await
        .expect("claim decision audit review");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Answer {
                    outcome: "found".to_owned(),
                    public_reason: Some("public decision reason".to_owned()),
                    reason: Some("private decision reason".to_owned()),
                    result: Some(json!({"correction": "accountable answer"})),
                },
            },
            None,
            "",
            2,
            "decide-decision-audit",
        )
        .await
        .expect("decide decision audit review");
    let accountability_event: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("decision accountability event")
        .get(0);
    let decision_audit = audited_response(
        &audit,
        "review-decided",
        "accountabilityEventId",
        &accountability_event.to_string(),
    );
    assert_eq!(
        decision_audit["eventId"],
        history_event(
            &fixture,
            created.accepted.request_id,
            task,
            "review-decided"
        )
        .await
        .to_string()
    );
    assert_eq!(
        decision_audit["principalPseudonym"],
        audit.principal(
            &fixture.reviewer_a.principal.issuer,
            &fixture.reviewer_a.principal.subject
        )
    );
    assert_eq!(decision_audit["profileId"], fixture.reviewer_a.profile_id);
    // The audit trail carries who decided, not what they saw: the private
    // reason and the structured result stay in the protected accountability
    // record only.
    let audit_text = serde_json::to_string(&audit.entries()).expect("audit entries");
    assert!(!audit_text.contains("private decision reason"));
    assert!(!audit_text.contains("accountable answer"));
    // The public reason is released with the ReviewResult only; the journal
    // records that one was given.
    assert_eq!(decision_audit["publicReasonGiven"], true);
    assert!(!audit_text.contains("public decision reason"));
    assert!(!audit_text.contains(&task.to_string()));

    let mut second_request = request("decision-audit-2", "decision-audit-2-ref");
    second_request.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let second_created = service
        .create_review_request(&fixture.producer, second_request, "create-decision-audit-2")
        .await
        .expect("create second decision audit review");
    let second_task = task_id(&fixture, second_created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            second_task,
            None,
            "",
            1,
            "claim-decision-audit-2",
        )
        .await
        .expect("claim second decision audit review");
    let second_decision = || ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: None,
            result: Some(json!({"correction": "second answer"})),
        },
    };
    let decided_history = || async {
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_history
                 WHERE request_id=$1 AND kind='review-decided'",
                &[&second_created.accepted.request_id],
            )
            .await
            .expect("count decision history")
            .get::<_, i64>(0)
    };

    // A refused request entry opens no decision transaction.
    let (refusing, refused) = service_with_audit(&fixture, answer_project(false));
    refused.refuse_after(0);
    assert!(matches!(
        refusing
            .decide_review_task(
                &fixture.reviewer_a,
                second_task,
                second_decision(),
                None,
                "",
                2,
                "decide-decision-audit-2",
            )
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_accountability",
            second_created.accepted.request_id
        )
        .await,
        0
    );
    assert_eq!(decided_history().await, 0);

    // A refused response entry reports the destination unavailable while
    // the committed decision stands.
    let (refusing, refused) = service_with_audit(&fixture, answer_project(false));
    refused.refuse_after(1);
    assert!(matches!(
        refusing
            .decide_review_task(
                &fixture.reviewer_a,
                second_task,
                second_decision(),
                None,
                "",
                2,
                "decide-decision-audit-2",
            )
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_accountability",
            second_created.accepted.request_id
        )
        .await,
        1
    );
    assert_eq!(decided_history().await, 1);
    let entries = refused.entries();
    assert_eq!(entries.len(), 1, "only the request entry was accepted");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[0]["record"]["event"], "casework.review-decided");

    // Retrying the same idempotency key replays the committed decision; it
    // writes a request entry and a replayed outcome, never a second decision
    // response.
    let responses_before = audit.responses("review-decided");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            second_task,
            second_decision(),
            None,
            "",
            2,
            "decide-decision-audit-2",
        )
        .await
        .expect("a retried decision replays");
    assert_eq!(decided_history().await, 1);
    let responses_after = audit.responses("review-decided");
    assert_eq!(responses_after.len(), responses_before.len() + 1);
    assert_eq!(
        responses_after[responses_before.len()],
        json!({"event": "casework.review-decided", "outcome": "replayed"}),
        "the replay appends only its terminal outcome"
    );
}

#[tokio::test]
async fn advisory_rejection_advances_to_final_approval_without_releasing_its_reason() {
    let fixture = fixture().await;
    let mut advisory_project = project("advisory-1");
    advisory_project.review_policies[0].stages[0].negative_decisions =
        ReviewNegativeDecisionMode::Advise;
    advisory_project.review_policies[0].stages[0]
        .deciding_profiles
        .push("supervisor".to_owned());
    advisory_project.check().expect("advisory review project");
    let (service, audit) = service_with_audit(&fixture, advisory_project.clone());
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, request("advisory-review", "advisory-review-ref")),
            "create-advisory-review",
        )
        .await
        .expect("create advisory review");
    let request_id = created.accepted.request_id;
    let advisory_task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            advisory_task,
            None,
            "",
            1,
            "claim-advisory-review",
        )
        .await
        .expect("claim advisory task");
    assert_eq!(
        service
            .decide_review_task(
                &fixture.reviewer_a,
                advisory_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Reject {
                        outcome: "incorrect".to_owned(),
                        reason: Some("advisory private reason".to_owned()),
                        public_reason: Some("advisory public reason".to_owned()),
                        result: Some(json!({
                            "correction": "advisory structured result"
                        })),
                    },
                },
                None,
                "",
                2,
                "reject-advisory-review",
            )
            .await
            .expect("record advisory rejection"),
        ReviewTransition::StageAdvanced {
            completed_stage: "primary".to_owned(),
            next_stage: "secondary".to_owned(),
        }
    );

    let accountability_event: Uuid = fixture
        .database
        .query_one(
            "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
            &[&advisory_task],
        )
        .await
        .expect("advisory accountability event")
        .get(0);
    let (refusing, refused) = service_with_audit(&fixture, advisory_project.clone());
    refused.refuse_after(0);
    assert!(matches!(
        refusing
            .review_history(&fixture.reviewer_b, request_id, None, "", None, 100)
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    assert!(refused.entries().is_empty());
    for (actor, label) in [
        (&fixture.reviewer_a, "earlier-stage reviewer"),
        (&fixture.supervisor, "earlier-stage supervisor"),
    ] {
        let ordinary_history = refusing
            .review_history(actor, request_id, None, "", None, 100)
            .await
            .unwrap_or_else(|error| {
                panic!("{label} reads ordinary history while audit is unavailable: {error}")
            });
        let ordinary_advisory = ordinary_history
            .items
            .iter()
            .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
            .unwrap_or_else(|| panic!("advisory decision is visible to {label}"));
        assert_eq!(ordinary_advisory.detail["decision"], "reject");
        assert!(ordinary_advisory.detail.get("outcome").is_none());
        assert!(ordinary_advisory.detail.get("privateReason").is_none());
    }
    assert!(
        refused.entries().is_empty(),
        "redacted history does not touch the unavailable audit writer"
    );

    let (refusing, refused) = service_with_audit(&fixture, advisory_project);
    refused.refuse_after(1);
    assert!(matches!(
        refusing
            .review_history(&fixture.reviewer_b, request_id, None, "", None, 100)
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    let refused_entries = refused.entries();
    assert_eq!(
        refused_entries.len(),
        1,
        "only the audit request was accepted"
    );
    assert_eq!(refused_entries[0]["phase"], "request");

    let reviewer_history = service
        .review_history(&fixture.reviewer_b, request_id, None, "", None, 100)
        .await
        .expect("later reviewer reads advisory history");
    let advisory_history = reviewer_history
        .items
        .iter()
        .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
        .expect("advisory decision is in reviewer history");
    assert_eq!(advisory_history.detail["decision"], "reject");
    assert_eq!(advisory_history.detail["outcome"], "incorrect");
    assert_eq!(
        advisory_history.detail["privateReason"],
        "advisory private reason"
    );
    let accountability_read = audited_response(
        &audit,
        "review-accountability-read",
        "accountabilityEventId",
        &accountability_event.to_string(),
    );
    assert_eq!(
        accountability_read["profileId"],
        fixture.reviewer_b.profile_id
    );

    for (actor, label) in [
        (&fixture.reviewer_a, "earlier-stage reviewer"),
        (&fixture.supervisor, "earlier-stage supervisor"),
    ] {
        let ordinary_history = service
            .review_history(actor, request_id, None, "", None, 100)
            .await
            .unwrap_or_else(|error| panic!("{label} reads ordinary history: {error}"));
        let ordinary_advisory = ordinary_history
            .items
            .iter()
            .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
            .unwrap_or_else(|| panic!("advisory decision is visible to {label}"));
        assert_eq!(ordinary_advisory.detail["decision"], "reject");
        assert!(ordinary_advisory.detail.get("outcome").is_none());
        assert!(ordinary_advisory.detail.get("privateReason").is_none());
    }

    let producer_history = service
        .review_history(&fixture.producer, request_id, None, "", None, 100)
        .await
        .expect("producer reads bounded history");
    let producer_history = serde_json::to_string(&producer_history).expect("producer history JSON");
    assert!(!producer_history.contains("advisory private reason"));
    assert!(!producer_history.contains("incorrect"));

    fixture
        .database
        .execute(
            "UPDATE casework_review_accountability
             SET occurred_at=now()-interval '2 days',
                 retained_until=now()-interval '1 day'
             WHERE event_id=$1",
            &[&accountability_event],
        )
        .await
        .expect("expire provisional advisory accountability");
    let active_history = service
        .review_history(&fixture.reviewer_b, request_id, None, "", None, 100)
        .await
        .expect("active review preserves advisory accountability past provisional expiry");
    let active_advisory = active_history
        .items
        .iter()
        .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
        .expect("advisory decision remains in ordinary history");
    assert_eq!(active_advisory.detail["outcome"], "incorrect");
    assert_eq!(
        active_advisory.detail["privateReason"],
        "advisory private reason"
    );

    let final_task = task_id(&fixture, request_id, 1).await;
    service
        .claim_review_task(
            &fixture.reviewer_b,
            final_task,
            None,
            "",
            1,
            "claim-final-review",
        )
        .await
        .expect("claim final task");
    assert!(matches!(
        service
            .decide_review_task(
                &fixture.reviewer_b,
                final_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".to_owned(),
                        public_reason: None,
                    },
                },
                None,
                "",
                2,
                "approve-final-review",
            )
            .await,
        Ok(ReviewTransition::Settled {
            settlement: ReviewSettlement::Approved { .. }
        })
    ));

    let ReviewResultRead::Available(result) = service
        .review_result(&fixture.producer, request_id)
        .await
        .expect("producer reads approved result")
    else {
        panic!("approved result is available");
    };
    assert_eq!(result.status, ReviewResultStatus::Approved);
    assert_eq!(result.outcome.as_deref(), Some("approved"));
    assert!(result.public_reason.is_none());
    assert!(result.result.is_none());
    let producer_result = serde_json::to_string(&result).expect("producer result JSON");
    for advisory_value in [
        "advisory private reason",
        "advisory public reason",
        "advisory structured result",
        "incorrect",
    ] {
        assert!(!producer_result.contains(advisory_value));
    }

    let terminal_history = service
        .review_history(&fixture.reviewer_b, request_id, None, "", None, 100)
        .await
        .expect("later reviewer reads terminal ordinary history");
    let terminal_advisory = terminal_history
        .items
        .iter()
        .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
        .expect("advisory decision remains in terminal ordinary history");
    assert!(terminal_advisory.detail.get("outcome").is_none());
    assert!(terminal_advisory.detail.get("privateReason").is_none());

    let advisory_event = history_event(&fixture, request_id, advisory_task, "review-decided").await;
    let final_event = history_event(&fixture, request_id, final_task, "review-decided").await;
    let decision_audits = [advisory_event, final_event].map(|event_id| {
        audited_response(&audit, "review-decided", "eventId", &event_id.to_string())
    });
    for record in decision_audits {
        let encoded = record.to_string();
        assert!(!encoded.contains("advisory private reason"));
        assert!(!encoded.contains("advisory public reason"));
        assert!(!encoded.contains("advisory structured result"));
    }
}

#[tokio::test]
async fn advisory_history_uses_the_active_tasks_routed_queue() {
    let fixture = fixture().await;
    let mut routed_project = project("routed-advisory-1");
    routed_project.queues.push(QueuePolicy {
        id: "specialist-review".to_owned(),
        label: "Specialist review".to_owned(),
    });
    routed_project.teams.push(TeamPolicy {
        id: "specialist-team".to_owned(),
        label: "Specialist team".to_owned(),
        serves: vec!["specialist-review".to_owned()],
        member_profiles: vec!["staff".to_owned()],
        supervisor_profiles: vec!["supervisor".to_owned()],
    });
    let policy = &mut routed_project.review_policies[0];
    policy.stages[0].negative_decisions = ReviewNegativeDecisionMode::Advise;
    policy.stages[1].exclude_previous_stage_reviewers = false;
    policy.routing.push(RoutingRule {
        id: "specialist-stage".to_owned(),
        label: None,
        because: "Route the authorization stage to its specialist team".to_owned(),
        when: RoutingCondition {
            stage: Some("secondary".to_owned()),
            fields: BTreeMap::new(),
        },
        queue: "specialist-review".to_owned(),
    });
    routed_project.check().expect("routed advisory project");
    fixture
        .database
        .batch_execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('specialist-team',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('specialist-review','specialist-team',1);
             INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('specialist-team','https://issuer.test','specialist','staff');",
        )
        .await
        .expect("seed the routed queue's separate team");
    let specialist = actor("specialist", CaseworkActsAs::Staff, "staff");
    let (service, audit) = service_with_audit(&fixture, routed_project);
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, request("routed-advisory", "routed-advisory-ref")),
            "create-routed-advisory",
        )
        .await
        .expect("create routed advisory review");
    let request_id = created.accepted.request_id;
    let advisory_task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            advisory_task,
            None,
            "",
            1,
            "claim-routed-advisory",
        )
        .await
        .expect("claim initial advisory task");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            advisory_task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".to_owned(),
                    reason: Some("private specialist finding".to_owned()),
                    public_reason: Some("Review the correction".to_owned()),
                    result: Some(json!({"correction": "synthetic correction"})),
                },
            },
            None,
            "",
            2,
            "decide-routed-advisory",
        )
        .await
        .expect("advance to the routed authorization stage");
    let active_task = task_id(&fixture, request_id, 1).await;
    let effective_queue: String = fixture
        .database
        .query_one(
            "SELECT queue_id FROM casework_review_tasks WHERE task_id=$1",
            &[&active_task],
        )
        .await
        .expect("active task's effective queue")
        .get(0);
    assert_eq!(effective_queue, "specialist-review");

    let audit_before = audit.entries().len();
    let ordinary = service
        .review_history(&fixture.reviewer_a, request_id, None, "", None, 100)
        .await
        .expect("a prior task still permits ordinary history");
    let decision = ordinary
        .items
        .iter()
        .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
        .expect("ordinary advisory decision");
    assert_eq!(decision.detail["decision"], "reject");
    assert!(
        decision.detail.get("privateReason").is_none(),
        "serving the default queue does not authorize the routed stage's advisory details"
    );
    assert!(decision.detail.get("outcome").is_none());
    assert_eq!(audit.entries().len(), audit_before);

    let privileged = service
        .review_history(&specialist, request_id, None, "", None, 100)
        .await
        .expect("the routed queue's member reads advisory details");
    let decision = privileged
        .items
        .iter()
        .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
        .expect("advisory decision for the routed reviewer");
    assert_eq!(decision.detail["outcome"], "incorrect");
    assert_eq!(
        decision.detail["privateReason"],
        "private specialist finding"
    );
    let read = audited_response(
        &audit,
        "review-accountability-read",
        "accountabilityEventId",
        decision.detail["accountabilityEventId"].as_str().unwrap(),
    );
    assert_eq!(read["profileId"], "staff");
    assert!(read["principalPseudonym"].as_str().is_some());
    assert!(read.get("actor").is_none());
    assert!(!audit
        .entries()
        .iter()
        .any(|entry| { entry.to_string().contains("private specialist finding") }));

    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='review' WHERE task_id=$1",
            &[&active_task],
        )
        .await
        .expect("move the active task to a different currently served queue");
    assert!(matches!(
        service
            .review_history(&specialist, request_id, None, "", None, 100)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let moved = service
        .review_history(&fixture.reviewer_a, request_id, None, "", None, 100)
        .await
        .expect("the destination queue's member gains advisory access");
    assert!(moved.items.iter().any(|entry| {
        entry.task_id == Some(advisory_task)
            && entry.detail["privateReason"] == "private specialist finding"
    }));
}

#[tokio::test]
async fn review_cancellation_is_audited_after_the_cancel_commits() {
    let fixture = fixture().await;
    let (service, audit) = service_with_audit(&fixture, answer_project(false));
    let mut create = request("cancel-audit", "cancel-audit-ref");
    create.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(&fixture.producer, create.clone(), "create-cancel-audit")
        .await
        .expect("create cancel audit review");
    service
        .cancel_review_request(
            &fixture.producer,
            created.accepted.request_id,
            ReviewCancelRequest {
                subject: create.subject,
                reason: "private cancellation reason".to_owned(),
            },
            "cancel-cancel-audit",
        )
        .await
        .expect("cancel audit review");
    let cancellations = audit.responses("review-cancelled");
    assert_eq!(cancellations.len(), 1, "one cancellation response");
    let cancel_audit = &cancellations[0];
    assert_eq!(
        cancel_audit["principalPseudonym"],
        audit.principal(
            &fixture.producer.principal.issuer,
            &fixture.producer.principal.subject
        )
    );
    assert_eq!(cancel_audit["profileId"], fixture.producer.profile_id);
    // The audit trail carries who cancelled, not why: the private reason
    // stays in the review history row only.
    let audit_text = serde_json::to_string(&audit.entries()).expect("audit entries");
    assert!(!audit_text.contains("private cancellation reason"));
    assert!(!audit_text.contains(&created.accepted.request_id.to_string()));
}

#[tokio::test]
async fn review_notes_are_audited_without_their_text() {
    let fixture = fixture().await;
    let (service, audit) = service_with_audit(&fixture, project("1"));
    let created = service
        .create_review_request(
            &fixture.producer,
            request("note-audit", "producer-ref-note-audit"),
            "create-note-audit",
        )
        .await
        .expect("create note audit review");
    let request_id = created.accepted.request_id;
    let note = |text: &str| ReviewNoteRequest {
        audience: ReviewHistoryAudience::Requester,
        note: text.to_owned(),
    };
    let added = service
        .add_review_note(
            &fixture.producer,
            request_id,
            None,
            "producer-token",
            note("a note that stays out of the audit"),
            "note-audit",
        )
        .await
        .expect("add note");
    let record = audited_response(
        &audit,
        "review-note-added",
        "eventId",
        &added.event_id.to_string(),
    );
    let audit_text = serde_json::to_string(&audit.entries()).expect("audit JSON");
    assert!(!audit_text.contains("stays out of the audit"));
    assert!(!audit_text.contains(&request_id.to_string()));
    assert!(record.get("principalPseudonym").is_some());
    // The request entry names the review request only by its pseudonym.
    let requested: Vec<_> = audit
        .entries()
        .into_iter()
        .filter(|entry| {
            entry["phase"] == "request" && entry["record"]["event"] == "casework.review-note-added"
        })
        .collect();
    assert_eq!(requested.len(), 1, "{requested:?}");
    assert_eq!(
        requested[0]["record"]["reviewRequestPseudonym"],
        audit.reference("reviewRequestId", &request_id.to_string())
    );

    let (replay_service, replay_audit) = service_with_audit(&fixture, project("1"));
    replay_service
        .add_review_note(
            &fixture.producer,
            request_id,
            None,
            "producer-token",
            note("a note that stays out of the audit"),
            "note-audit",
        )
        .await
        .expect("replay note");
    assert_replay_audited(&replay_audit, "review-note-added");

    // A refused note still pairs the request entry it wrote.
    let (refused_service, refused_audit) = service_with_audit(&fixture, project("1"));
    assert!(matches!(
        refused_service
            .add_review_note(
                &fixture.producer,
                request_id,
                None,
                "producer-token",
                note(" "),
                "note-audit-refused",
            )
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
    let entries = refused_audit.entries();
    assert_eq!(entries.len(), 2, "{entries:?}");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[1]["phase"], "response");
    assert_eq!(entries[1]["correlation"], entries[0]["correlation"]);
    assert_eq!(
        entries[1]["record"],
        json!({"event": "casework.review-note-added", "outcome": "unfinished"})
    );
}

#[tokio::test]
async fn review_task_ownership_transitions_are_audited() {
    let fixture = fixture().await;
    let (service, audit) = service_with_audit(&fixture, project("1"));
    let created = service
        .create_review_request(
            &fixture.producer,
            request("ownership-audit", "producer-ref-ownership-audit"),
            "create-ownership-audit",
        )
        .await
        .expect("create ownership audit review");
    let request_id = created.accepted.request_id;
    let task = task_id(&fixture, request_id, 0).await;
    let assigned = service
        .assign_review_task(
            &fixture.supervisor,
            task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: Some("nominate for the audit trail".to_owned()),
            },
            "assign-ownership-audit",
        )
        .await
        .expect("assign ownership audit task");
    let delegated = service
        .delegate_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            assigned.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("hand off for the audit trail".to_owned()),
            },
            "delegate-ownership-audit",
        )
        .await
        .expect("delegate ownership audit task");
    let released = service
        .release_review_task(
            &fixture.reviewer_b,
            task,
            delegated.revision,
            "release-ownership-audit",
        )
        .await
        .expect("release ownership audit task");
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            released.revision,
            "claim-ownership-audit",
        )
        .await
        .expect("claim ownership audit task");
    for (event, actor) in [
        ("task-assigned", &fixture.supervisor),
        ("task-delegated", &fixture.reviewer_a),
        ("task-released", &fixture.reviewer_b),
        ("task-claimed", &fixture.reviewer_a),
    ] {
        // The response entry names the protected history row's event id, so
        // the audit destination records who took or transferred
        // responsibility even after the review history is erased at result
        // expiry.
        let event_id = history_event(&fixture, request_id, task, event).await;
        let audit_record = audited_response(&audit, event, "eventId", &event_id.to_string());
        assert_eq!(
            audit_record["principalPseudonym"],
            audit.principal(&actor.principal.issuer, &actor.principal.subject)
        );
        assert_eq!(audit_record["profileId"], actor.profile_id);
    }
    // The audit trail carries pseudonymous responsibility, not the private
    // reason recorded beside it or a raw principal.
    let audit_text = serde_json::to_string(&audit.entries()).expect("audit entries");
    assert!(!audit_text.contains("nominate for the audit trail"));
    assert!(!audit_text.contains("hand off for the audit trail"));
    assert!(!audit_text.contains(&fixture.reviewer_b.principal.subject));
    assert!(!audit_text.contains(&task.to_string()));
}

#[tokio::test]
async fn review_reads_check_access_before_disclosing_retention_expiry() {
    let fixture = fixture().await;
    let project = answer_project(false);
    project.check().expect("retention ordering test project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("retention ordering test service");
    let mut answer_request = request("retention-ordering", "retention-ordering-ref");
    answer_request.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(
            &fixture.producer,
            answer_request,
            "create-retention-ordering",
        )
        .await
        .expect("create retention ordering review");
    let request_id = created.accepted.request_id;
    let task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-retention-ordering",
        )
        .await
        .expect("claim retention ordering review");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Answer {
                    outcome: "found".to_owned(),
                    public_reason: None,
                    reason: Some("private settled reason".to_owned()),
                    result: Some(json!({"correction": "settled answer"})),
                },
            },
            None,
            "",
            2,
            "decide-retention-ordering",
        )
        .await
        .expect("settle retention ordering review");
    let now = Utc::now();
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=$2,result_available_until=$3
             WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
            ],
        )
        .await
        .expect("cross the retention boundary");

    // An authenticated caller outside the review (a supervisor whose profile
    // decides nothing in this kind) must be refused on access grounds alone:
    // the retention boundary of a request they cannot see is not theirs to
    // learn.
    assert!(matches!(
        service
            .review_history(&fixture.supervisor, request_id, None, "", None, 10)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        service
            .review_clocks(&fixture.supervisor, request_id, None, "")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    // Entitled readers keep learning the retention state itself.
    assert!(matches!(
        service
            .review_history(&fixture.reviewer_a, request_id, None, "", None, 10)
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(matches!(
        service
            .review_clocks(&fixture.reviewer_a, request_id, None, "")
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(matches!(
        service
            .review_history(
                &fixture.producer,
                request_id,
                None,
                "producer-token",
                None,
                10
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}

#[tokio::test]
async fn an_initiator_learns_their_own_result_expired_before_and_after_erasure() {
    let fixture = fixture().await;
    let mut project = answer_project(false);
    project
        .access_profiles
        .push(profile("initiator", CaseworkActsAs::Requester));
    project.trusted_producers[0].initiator_profile = Some("initiator".to_owned());
    project.check().expect("initiator retention test project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("initiator retention test service");
    let initiator = actor("initiator", CaseworkActsAs::Requester, "initiator");
    let another_person = actor("another-person", CaseworkActsAs::Requester, "initiator");
    let mut same_subject_elsewhere = actor("initiator", CaseworkActsAs::Requester, "initiator");
    same_subject_elsewhere.principal.issuer = "https://other-issuer.test".to_owned();
    let mut answer_request = request("initiator-retention", "initiator-retention-ref");
    answer_request.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(
            &fixture.producer,
            answer_request,
            "create-initiator-retention",
        )
        .await
        .expect("create initiator retention review");
    let request_id = created.accepted.request_id;
    assert!(!service
        .review_history(&initiator, request_id, None, "", None, 10)
        .await
        .expect("initiator reads an active request")
        .items
        .is_empty());
    assert!(matches!(
        service
            .review_history(&same_subject_elsewhere, request_id, None, "", None, 10)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-initiator-retention",
        )
        .await
        .expect("claim initiator retention review");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Answer {
                    outcome: "found".to_owned(),
                    public_reason: None,
                    reason: None,
                    result: Some(json!({"correction": "settled answer"})),
                },
            },
            None,
            "",
            2,
            "decide-initiator-retention",
        )
        .await
        .expect("settle initiator retention review");
    let now = Utc::now();
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=$2,result_available_until=$3,
                 accountability_retained_until=$4
             WHERE request_id=$1",
            &[
                &request_id,
                &(now - TimeDelta::days(2)),
                &(now - TimeDelta::days(1)),
                &(now + TimeDelta::days(30)),
            ],
        )
        .await
        .expect("cross the result retention boundary");

    for phase in ["expired", "erased"] {
        assert!(
            matches!(
                service
                    .review_history(&initiator, request_id, None, "", None, 10)
                    .await,
                Err(ReviewRuntimeError::ResultExpired)
            ),
            "{phase}"
        );
        assert!(
            matches!(
                service
                    .review_history(&fixture.producer, request_id, None, "", None, 10)
                    .await,
                Err(ReviewRuntimeError::ResultExpired)
            ),
            "{phase}"
        );
        assert!(
            matches!(
                service
                    .review_history(&another_person, request_id, None, "", None, 10)
                    .await,
                Err(ReviewRuntimeError::NotFound)
            ),
            "{phase}"
        );
        assert!(
            matches!(
                service
                    .review_history(&same_subject_elsewhere, request_id, None, "", None, 10)
                    .await,
                Err(ReviewRuntimeError::NotFound)
            ),
            "{phase}"
        );
        if phase == "expired" {
            service
                .erase_expired_reviews()
                .await
                .expect("erase the expired result");
        }
    }
    let stored = fixture
        .database
        .query_one(
            "SELECT initiator_issuer,initiator_subject,result_erased_at IS NOT NULL
             FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("inspect erased initiator");
    let tombstone = stored.get::<_, String>(0);
    assert!(stored.get::<_, bool>(2));
    assert!(tombstone.starts_with("sha256:"));
    assert_eq!(stored.get::<_, String>(1), tombstone);
    assert_ne!(tombstone, initiator.principal.issuer);
    assert_ne!(tombstone, initiator.principal.subject);
}

#[tokio::test]
async fn standalone_structured_answers_support_polling_and_completion_modes() {
    let fixture = fixture().await;
    for (completion, subject) in [(false, "answer-poll"), (true, "answer-completion")] {
        let project = answer_project(completion);
        project.check().expect("answer project");
        let service = CaseworkService::new(
            fixture.store.clone(),
            project,
            Vec::<Arc<dyn ReviewContextProvider>>::new(),
        )
        .expect("answer service");
        let mut answer_request = request(subject, &format!("producer-ref-{subject}"));
        answer_request.policy = service
            .review_policy_description(&fixture.producer, "registry-answer")
            .unwrap()
            .binding()
            .into();
        let created = service
            .create_review_request(
                &fixture.producer,
                answer_request,
                &format!("create-{subject}"),
            )
            .await
            .expect("create standalone answer");
        let task = task_id(&fixture, created.accepted.request_id, 0).await;
        service
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                1,
                &format!("claim-{subject}"),
            )
            .await
            .expect("claim standalone answer");
        service
            .decide_review_task(
                &fixture.reviewer_a,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Answer {
                        outcome: "found".to_owned(),
                        public_reason: None,
                        reason: None,
                        result: Some(json!({"correction":format!("answer for {subject}")})),
                    },
                },
                None,
                "",
                2,
                &format!("answer-{subject}"),
            )
            .await
            .expect("settle standalone answer");
        let result = service
            .review_result(&fixture.producer, created.accepted.request_id)
            .await
            .expect("poll standalone answer");
        assert!(matches!(
            result,
            ReviewResultRead::Available(result)
                if result.status == ReviewResultStatus::Answered
                    && result.result == Some(json!({"correction":format!("answer for {subject}")}))
        ));
        assert_terminal_atomic(&fixture, created.accepted.request_id, i64::from(completion)).await;
    }
}

#[tokio::test]
async fn rejected_cancelled_and_superseded_results_commit_atomically() {
    let fixture = fixture().await;

    let rejected = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("terminal-rejected", "terminal-rejected"),
            "create-terminal-rejected",
        )
        .await
        .expect("create rejected review");
    let rejected_task = task_id(&fixture, rejected.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            rejected_task,
            None,
            "",
            1,
            "claim-terminal-rejected",
        )
        .await
        .expect("claim rejected review");
    let reject = |public_reason: Option<&str>| ReviewTaskDecisionRequest {
        decision: DecisionKind::Reject {
            outcome: "incorrect".to_owned(),
            public_reason: public_reason.map(str::to_owned),
            reason: Some("Incorrect record".to_owned()),
            result: Some(json!({"correction":"Replace the record"})),
        },
    };
    // The policy requires a public reason on this outcome, so a rejection
    // that tells the applicant nothing is refused before anything settles.
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_a,
                rejected_task,
                reject(None),
                None,
                "",
                2,
                "reject-terminal-without-public-reason",
            )
            .await,
        Err(ReviewRuntimeError::Validation(error))
            if error.path == "$.publicReason"
                && error.reason == ReviewValidationReason::PublicReasonRequired
    ));
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
            rejected_task,
            reject(Some("The record could not be matched.")),
            None,
            "",
            2,
            "reject-terminal",
        )
        .await
        .expect("settle rejected review");
    assert_terminal_atomic(&fixture, rejected.accepted.request_id, 1).await;
    let ReviewResultRead::Available(rejected_result) = fixture
        .service_v1
        .review_result(&fixture.producer, rejected.accepted.request_id)
        .await
        .expect("read rejected result")
    else {
        panic!("rejected result is available");
    };
    assert_eq!(rejected_result.outcome.as_deref(), Some("incorrect"));
    assert_eq!(
        rejected_result.public_reason.as_deref(),
        Some("The record could not be matched.")
    );
    let released = serde_json::to_string(&rejected_result).expect("rejected result");
    assert!(!released.contains("Incorrect record"));

    let cancelled_request = request("terminal-cancelled", "terminal-cancelled");
    let cancelled = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            cancelled_request.clone(),
            "create-terminal-cancelled",
        )
        .await
        .expect("create cancelled review");
    fixture
        .service_v1
        .cancel_review_request(
            &fixture.producer,
            cancelled.accepted.request_id,
            registry_casework_core::ReviewCancelRequest {
                subject: cancelled_request.subject,
                reason: "Requester withdrew".to_owned(),
            },
            "cancel-terminal",
        )
        .await
        .expect("cancel review");
    assert_terminal_atomic(&fixture, cancelled.accepted.request_id, 1).await;

    let first_request = request("terminal-superseded", "terminal-superseded-v1");
    let first = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            first_request,
            "create-terminal-superseded-v1",
        )
        .await
        .expect("create first supersession round");
    let mut second_request = request("terminal-superseded", "terminal-superseded-v2");
    second_request.subject.version = "2".to_owned();
    second_request.subject.digest = ContentDigest::for_bytes(b"terminal-superseded-v2");
    fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            second_request,
            "create-terminal-superseded-v2",
        )
        .await
        .expect("create superseding round");
    let first_result = fixture
        .service_v1
        .review_result(&fixture.producer, first.accepted.request_id)
        .await
        .expect("read superseded result");
    assert!(matches!(
        first_result,
        ReviewResultRead::Available(result) if result.status == ReviewResultStatus::Superseded
    ));
    assert_terminal_atomic(&fixture, first.accepted.request_id, 1).await;
}

#[tokio::test]
async fn concurrent_round_creation_and_duplicate_vote_leave_one_current_state() {
    let fixture = fixture().await;
    let first_service = fixture.service_v1.clone();
    let second_service = fixture.service_v1.clone();
    let producer_a = fixture.producer.clone();
    let producer_b = fixture.producer.clone();
    let first_request = request("concurrent-round", "concurrent-round-v1");
    let mut second_request = request("concurrent-round", "concurrent-round-v2");
    second_request.subject.version = "2".to_owned();
    second_request.subject.digest = ContentDigest::for_bytes(b"concurrent-round-v2");
    let (first, second) = tokio::join!(
        first_service.create_review_request(
            &producer_a,
            first_request,
            "create-concurrent-round-v1",
        ),
        second_service.create_review_request(
            &producer_b,
            second_request,
            "create-concurrent-round-v2",
        )
    );
    let first = first.expect("create first concurrent round");
    let second = second.expect("create second concurrent round");
    assert_ne!(first.accepted.request_id, second.accepted.request_id);
    let lifecycles = fixture
        .database
        .query(
            "SELECT lifecycle,count(*)
             FROM casework_review_requests
             WHERE subject_id='concurrent-round'
             GROUP BY lifecycle ORDER BY lifecycle",
            &[],
        )
        .await
        .expect("read serialized concurrent rounds");
    assert_eq!(lifecycles.len(), 2);
    assert!(lifecycles
        .iter()
        .any(|row| row.get::<_, String>(0) == "reviewing" && row.get::<_, i64>(1) == 1));
    assert!(lifecycles
        .iter()
        .any(|row| row.get::<_, String>(0) == "superseded" && row.get::<_, i64>(1) == 1));

    let answer_service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("answer service");
    let mut answer_request = request("duplicate-vote", "duplicate-vote");
    answer_request.policy = answer_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let answer = answer_service
        .create_review_request(&fixture.producer, answer_request, "create-duplicate-vote")
        .await
        .expect("create duplicate vote review");
    let task = task_id(&fixture, answer.accepted.request_id, 0).await;
    answer_service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-duplicate-vote",
        )
        .await
        .expect("claim duplicate vote review");
    let first_service = answer_service.clone();
    let second_service = answer_service.clone();
    let reviewer_a = fixture.reviewer_a.clone();
    let reviewer_b = fixture.reviewer_a.clone();
    let decision = || ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: None,
            result: Some(json!({"correction":"single terminal answer"})),
        },
    };
    let (first_vote, second_vote) = tokio::join!(
        first_service.decide_review_task(
            &reviewer_a,
            task,
            decision(),
            None,
            "",
            2,
            "duplicate-vote-a",
        ),
        second_service.decide_review_task(
            &reviewer_b,
            task,
            decision(),
            None,
            "",
            2,
            "duplicate-vote-b",
        )
    );
    assert_eq!(
        usize::from(first_vote.is_ok()) + usize::from(second_vote.is_ok()),
        1
    );
    let failure = first_vote
        .err()
        .or_else(|| second_vote.err())
        .expect("one refusal");
    assert!(matches!(
        failure,
        ReviewRuntimeError::NotFound
            | ReviewRuntimeError::RevisionConflict
            | ReviewRuntimeError::TaskNotHeld
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_decisions",
            answer.accepted.request_id,
        )
        .await,
        1
    );
    assert_terminal_atomic(&fixture, answer.accepted.request_id, 0).await;
}

#[tokio::test]
async fn cancellation_and_final_decision_commit_exactly_one_terminal_result() {
    let fixture = fixture().await;
    let service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("answer service");
    let mut create = request("cancel-decision-race", "cancel-decision-race");
    create.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(
            &fixture.producer,
            create.clone(),
            "create-cancel-decision-race",
        )
        .await
        .expect("create cancel-decision race");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-cancel-decision-race",
        )
        .await
        .expect("claim cancel-decision race");

    let cancelling = service.clone();
    let deciding = service.clone();
    let producer = fixture.producer.clone();
    let reviewer = fixture.reviewer_a.clone();
    let request_id = created.accepted.request_id;
    let (cancelled, decided) = tokio::join!(
        cancelling.cancel_review_request(
            &producer,
            request_id,
            ReviewCancelRequest {
                subject: create.subject,
                reason: "Requester withdrew during decision".to_owned(),
            },
            "cancel-decision-race",
        ),
        deciding.decide_review_task(
            &reviewer,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Answer {
                    outcome: "found".to_owned(),
                    public_reason: None,
                    reason: None,
                    result: Some(json!({"correction":"atomic winner"})),
                },
            },
            None,
            "",
            2,
            "decide-cancel-race",
        )
    );

    // Either call may take the request lock first. A cancellation that loses
    // the race still succeeds, reporting the decision's terminal result.
    let cancellation_won = matches!(cancelled, Ok(ReviewCancelResponse::Cancelled { .. }));
    assert_eq!(
        usize::from(cancellation_won) + usize::from(decided.is_ok()),
        1,
        "request lock must serialize cancellation and the final decision"
    );
    if decided.is_ok() {
        assert!(
            matches!(
                &cancelled,
                Ok(ReviewCancelResponse::AlreadyTerminal { result })
                    if result.status == ReviewResultStatus::Answered
            ),
            "a cancellation after the decision reports the answered result: {cancelled:?}"
        );
    }
    let result = service
        .review_result(&fixture.producer, request_id)
        .await
        .expect("read atomic terminal result");
    assert!(matches!(
        result,
        ReviewResultRead::Available(result)
            if (cancellation_won && result.status == ReviewResultStatus::Cancelled)
                || (decided.is_ok() && result.status == ReviewResultStatus::Answered)
    ));
    assert_eq!(
        count_for_request(&fixture, "casework_review_decisions", request_id).await,
        i64::from(decided.is_ok())
    );
    assert_terminal_atomic(&fixture, request_id, 0).await;
}

#[tokio::test]
async fn prior_stage_identity_and_invalid_structured_result_emit_nothing() {
    let fixture = fixture().await;
    let first = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-2", "producer-ref-2"),
            "create-record-2",
        )
        .await
        .expect("create identity review");
    let primary = task_id(&fixture, first.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            primary,
            None,
            "",
            1,
            "claim-identity-primary",
        )
        .await
        .expect("claim primary");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
            primary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "decide-identity-primary",
        )
        .await
        .expect("approve primary");
    let secondary = task_id(&fixture, first.accepted.request_id, 1).await;
    assert!(matches!(
        fixture
            .service_v1
            .claim_review_task(
                &fixture.reviewer_a,
                secondary,
                None,
                "",
                1,
                "claim-excluded-secondary",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties
        ))
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_terminal_events",
            first.accepted.request_id,
        )
        .await,
        0
    );

    let correction = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-3", "producer-ref-3"),
            "create-record-3",
        )
        .await
        .expect("create correction review");
    let correction_task = task_id(&fixture, correction.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_b,
            correction_task,
            None,
            "",
            1,
            "claim-correction",
        )
        .await
        .expect("claim correction review");
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_b,
                correction_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Reject {
                        outcome: "incorrect".to_owned(),
                        public_reason: Some("The record needs a correction.".to_owned()),
                        reason: Some("The record needs a correction".to_owned()),
                        result: None,
                    },
                },
                None,
                "",
                2,
                "invalid-correction",
            )
            .await,
        Err(ReviewRuntimeError::Validation(error))
            if error.path == "$.result"
                && error.reason == ReviewValidationReason::ResultRequired
    ));
    for table in [
        "casework_review_decisions",
        "casework_review_results",
        "casework_review_terminal_events",
        "casework_review_completion_outbox",
    ] {
        assert_eq!(
            count_for_request(&fixture, table, correction.accepted.request_id).await,
            0,
            "{table} must remain empty after a rejected transaction"
        );
    }
}

#[tokio::test]
async fn reclaiming_a_held_task_advances_the_revision_like_the_client_contract_requires() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-reclaim", "producer-ref-reclaim"),
            "create-reclaim",
        )
        .await
        .expect("create reclaim review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "reclaim-first")
        .await
        .expect("claim review task");
    assert_eq!(claimed.revision, 2);
    // A retried claim under a fresh idempotency key (a client that lost its
    // first response) is still a real mutation to the maintained client,
    // which accepts a claim only when the revision advances by exactly one,
    // so the server must advance it too rather than return the unchanged
    // task as success.
    let reclaimed = fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, task, None, "", 2, "reclaim-second")
        .await
        .expect("re-claim by the holder stays a successful transition");
    assert_eq!(reclaimed.revision, claimed.revision + 1);
    assert!(matches!(reclaimed.state, ReviewTaskState::Held { .. }));
    let claim_history: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='task-claimed'",
            &[&created.accepted.request_id],
        )
        .await
        .expect("count claim history")
        .get(0);
    assert_eq!(claim_history, 2);
}

#[tokio::test]
async fn claiming_a_blocked_nomination_clears_the_failed_assigner() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(
                "record-blocked-nomination",
                "producer-ref-blocked-nomination",
            ),
            "create-blocked-nomination",
        )
        .await
        .expect("create blocked nomination review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    // The nominated reviewer is absent and the declared cover is not a member
    // of the deciding queue, so the nomination leaves the task open under the
    // supervisor's name instead of handing it over.
    let absence_id = Uuid::new_v4();
    fixture
        .database
        .execute(
            "INSERT INTO casework_absences(
                absence_id,person_issuer,person_subject,starts_at,ends_at,
                cover_issuer,cover_subject,revision)
             VALUES($1,$2,$3,$4,$5,$6,$7,1)",
            &[
                &absence_id,
                &fixture.reviewer_b.principal.issuer,
                &fixture.reviewer_b.principal.subject,
                &(Utc::now() - TimeDelta::hours(1)),
                &(Utc::now() + TimeDelta::hours(1)),
                &"https://issuer.test",
                &"initiator",
            ],
        )
        .await
        .expect("record absence without eligible cover");
    let assigned = fixture
        .service_v1
        .assign_review_task(
            &fixture.supervisor,
            task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_b.principal.clone(),
                reason: Some("nominate absent reviewer".to_owned()),
            },
            "assign-absent-reviewer",
        )
        .await
        .expect("nominate through the uncovered absence");
    assert!(matches!(assigned.state, ReviewTaskState::Open));
    let blocked = fixture
        .database
        .query_one(
            "SELECT assigned_by_issuer,assigned_by_subject
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("read blocked nomination assigner");
    assert_eq!(
        blocked.get::<_, Option<String>>(0).as_deref(),
        Some(fixture.supervisor.principal.issuer.as_str())
    );
    // A later self-claim establishes the claimant as the assignment owner, so
    // the supervisor who made the failed nomination must not stay on the row
    // as the assigner of a claim they did not make.
    fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, task, None, "", 2, "claim-blocked")
        .await
        .expect("claim the unblocked task");
    let claimed = fixture
        .database
        .query_one(
            "SELECT assigned_by_issuer,assigned_by_subject
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("read claimed task assigner");
    assert!(claimed.get::<_, Option<String>>(0).is_none());
    assert!(claimed.get::<_, Option<String>>(1).is_none());
}

#[tokio::test]
async fn claim_and_decide_require_current_exact_queue_membership() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-membership", "producer-ref-membership"),
            "create-membership",
        )
        .await
        .expect("create membership review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let same_profile_nonmember = actor("not-a-member", CaseworkActsAs::Staff, "staff");
    assert!(matches!(
        fixture
            .service_v1
            .claim_review_task(
                &same_profile_nonmember,
                task,
                None,
                "",
                1,
                "nonmember-claim",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));

    let assigned = fixture
        .service_v1
        .assign_review_task(
            &fixture.supervisor,
            task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: Some("current member".to_owned()),
            },
            "membership-assignment",
        )
        .await
        .expect("assign current member");
    let delegated = fixture
        .service_v1
        .delegate_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            assigned.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("membership handoff".to_owned()),
            },
            "membership-delegation",
        )
        .await
        .expect("delegate to current member");
    fixture
        .database
        .execute(
            "DELETE FROM casework_memberships
             WHERE team_id='review-team' AND issuer=$1 AND subject=$2 AND membership_kind='staff'",
            &[
                &fixture.reviewer_b.principal.issuer,
                &fixture.reviewer_b.principal.subject,
            ],
        )
        .await
        .expect("remove delegated holder membership");
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_b,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                delegated.revision,
                "removed-holder-decision",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    assert_eq!(
        count_for_request(
            &fixture,
            "casework_review_decisions",
            created.accepted.request_id,
        )
        .await,
        0
    );
}

#[tokio::test]
async fn delegation_requires_the_selected_profile_in_pinned_deciding_profiles() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(
                "record-delegation-profile",
                "producer-ref-delegation-profile",
            ),
            "create-delegation-profile",
        )
        .await
        .expect("create delegation profile review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-delegation-profile",
        )
        .await
        .expect("claim delegation profile task");
    let ineligible_selected_profile = ActorContext {
        principal: fixture.reviewer_a.principal.clone(),
        profile_id: "supervisor".to_owned(),
        role: CaseworkActsAs::Supervisor,
    };

    assert!(matches!(
        fixture
            .service_v1
            .delegate_review_task(
                &ineligible_selected_profile,
                task,
                None,
                "",
                claimed.revision,
                DelegateRequest {
                    delegate: fixture.reviewer_b.principal.clone(),
                    reason: Some("wrong selected profile".to_owned()),
                },
                "delegate-ineligible-profile",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    let unchanged = fixture
        .service_v1
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("read unchanged held task");
    assert_eq!(unchanged.revision, claimed.revision);
    assert!(matches!(
        unchanged.state,
        ReviewTaskState::Held { holder } if holder == fixture.reviewer_a.principal
    ));
    let delegation_events: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='task-delegated'",
            &[&created.accepted.request_id],
        )
        .await
        .expect("count refused delegation events")
        .get(0);
    assert_eq!(delegation_events, 0);

    let delegated = fixture
        .service_v1
        .delegate_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            claimed.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("eligible selected profile".to_owned()),
            },
            "delegate-eligible-profile",
        )
        .await
        .expect("delegate through eligible selected profile");
    assert!(matches!(
        delegated.state,
        ReviewTaskState::Held { ref holder } if holder == &fixture.reviewer_b.principal
    ));
}

#[tokio::test]
async fn delegation_requires_membership_matching_the_selected_role_in_a_mixed_stage() {
    let fixture = fixture().await;
    fixture
        .database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team',$1,$2,'supervisor')",
            &[
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("give the holder a second directory role");
    let mut mixed_project = project("mixed-delegation-membership");
    mixed_project.review_policies[0].stages[0]
        .deciding_profiles
        .push("supervisor".to_owned());
    mixed_project.check().expect("mixed-profile review project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        mixed_project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("mixed-profile review service");
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &service,
                request(
                    "record-delegation-membership",
                    "producer-ref-delegation-membership",
                ),
            ),
            "create-delegation-membership",
        )
        .await
        .expect("create mixed-profile review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-delegation-membership",
        )
        .await
        .expect("claim through staff profile and membership");
    fixture
        .database
        .execute(
            "DELETE FROM casework_memberships
             WHERE team_id='review-team' AND issuer=$1 AND subject=$2
               AND membership_kind='staff'",
            &[
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("remove only the holder's selected-role membership");

    assert!(matches!(
        service
            .delegate_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                claimed.revision,
                DelegateRequest {
                    delegate: fixture.reviewer_b.principal.clone(),
                    reason: Some("cross-role directory fallback".to_owned()),
                },
                "delegate-cross-role-membership",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    let persisted = fixture
        .database
        .query_one(
            "SELECT state,revision,holder_issuer,holder_subject
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("read task after refused cross-role delegation");
    assert_eq!(persisted.get::<_, String>(0), "claimed");
    assert_eq!(persisted.get::<_, i64>(1), claimed.revision);
    assert_eq!(
        persisted.get::<_, Option<String>>(2).as_deref(),
        Some(fixture.reviewer_a.principal.issuer.as_str())
    );
    assert_eq!(
        persisted.get::<_, Option<String>>(3).as_deref(),
        Some(fixture.reviewer_a.principal.subject.as_str())
    );
    let delegation_events: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='task-delegated'",
            &[&created.accepted.request_id],
        )
        .await
        .expect("count refused cross-role delegation events")
        .get(0);
    assert_eq!(delegation_events, 0);

    fixture
        .database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team',$1,$2,'staff')",
            &[
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("restore the holder's selected-role membership");
    let delegated = service
        .delegate_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            claimed.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("exact-role membership restored".to_owned()),
            },
            "delegate-exact-role-membership",
        )
        .await
        .expect("delegate with exact selected-role membership");
    assert!(matches!(
        delegated.state,
        ReviewTaskState::Held { ref holder } if holder == &fixture.reviewer_b.principal
    ));

    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert!(matches!(
        service
            .delegate_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                claimed.revision,
                DelegateRequest {
                    delegate: fixture.reviewer_b.principal.clone(),
                    reason: Some("exact-role membership restored".to_owned()),
                },
                "delegate-exact-role-membership",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;
    assert_eq!(
        service
            .delegate_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                claimed.revision,
                DelegateRequest {
                    delegate: fixture.reviewer_b.principal.clone(),
                    reason: Some("exact-role membership restored".to_owned()),
                },
                "delegate-exact-role-membership",
            )
            .await
            .expect("replay delegation through restored exact-role authority"),
        delegated
    );
}

#[tokio::test]
async fn assignment_requires_a_selected_supervisor_profile_despite_directory_membership() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(
                "record-assignment-profile",
                "producer-ref-assignment-profile",
            ),
            "create-assignment-profile",
        )
        .await
        .expect("create assignment profile review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let staff_scoped_supervisor_principal = ActorContext {
        principal: fixture.supervisor.principal.clone(),
        profile_id: "staff".to_owned(),
        role: CaseworkActsAs::Staff,
    };

    assert!(matches!(
        fixture
            .service_v1
            .assign_review_task(
                &staff_scoped_supervisor_principal,
                task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: Some("staff-scoped assignment".to_owned()),
                },
                "assign-staff-scoped-supervisor",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));
    let unchanged = fixture
        .service_v1
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("read unchanged open task");
    assert_eq!(unchanged.revision, 1);
    assert_eq!(unchanged.state, ReviewTaskState::Open);
    let assignment_events: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='task-assigned'",
            &[&created.accepted.request_id],
        )
        .await
        .expect("count refused assignment events")
        .get(0);
    assert_eq!(assignment_events, 0);

    let assigned = fixture
        .service_v1
        .assign_review_task(
            &fixture.supervisor,
            task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: Some("supervisor-scoped assignment".to_owned()),
            },
            "assign-supervisor-scoped",
        )
        .await
        .expect("assign through selected supervisor profile");
    assert!(matches!(
        assigned.state,
        ReviewTaskState::Held { ref holder } if holder == &fixture.reviewer_a.principal
    ));

    set_review_membership(&fixture, &fixture.supervisor, "supervisor", false).await;
    assert!(matches!(
        fixture
            .service_v1
            .assign_review_task(
                &fixture.supervisor,
                task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: Some("supervisor-scoped assignment".to_owned()),
                },
                "assign-supervisor-scoped",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.supervisor, "supervisor", true).await;
    assert_eq!(
        fixture
            .service_v1
            .assign_review_task(
                &fixture.supervisor,
                task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: Some("supervisor-scoped assignment".to_owned()),
                },
                "assign-supervisor-scoped",
            )
            .await
            .expect("replay assignment through restored supervisor authority"),
        assigned
    );
}

#[tokio::test]
async fn reviewer_mutation_replays_require_current_exact_role_authority() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-reviewer-replay", "producer-ref-reviewer-replay"),
            "create-reviewer-replay",
        )
        .await
        .expect("create reviewer replay review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-reviewer-replay",
        )
        .await
        .expect("claim reviewer replay task");
    let claimed_history = fixture
        .database
        .query_one(
            "SELECT actor_ref,detail FROM casework_review_history
             WHERE request_id=$1 AND task_id=$2 AND kind='task-claimed'",
            &[&created.accepted.request_id, &task],
        )
        .await
        .expect("claimed holder transition history");
    let claimed_actor_ref = claimed_history.get::<_, String>(0);
    let claimed_detail = claimed_history.get::<_, serde_json::Value>(1);
    assert!(claimed_actor_ref.starts_with("actor_"));
    assert!(!claimed_actor_ref.contains(&fixture.reviewer_a.principal.subject));
    assert_eq!(claimed_detail["assignmentKind"], "claim");
    assert_eq!(claimed_detail["targetRef"], claimed_actor_ref);
    assert_eq!(claimed_detail["staffingBlocked"], false);

    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert!(matches!(
        fixture
            .service_v1
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                1,
                "claim-reviewer-replay",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;
    let (replay_service, replay_audit) = service_with_audit(&fixture, project("1"));
    assert_eq!(
        replay_service
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                1,
                "claim-reviewer-replay",
            )
            .await
            .expect("replay claim through restored staff authority"),
        claimed
    );
    assert_replay_audited(&replay_audit, "task-claimed");
    let claim_history_count = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND task_id=$2 AND kind='task-claimed'",
            &[&created.accepted.request_id, &task],
        )
        .await
        .expect("count replayed claim history")
        .get::<_, i64>(0);
    assert_eq!(claim_history_count, 1);

    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks
             SET assigned_by_issuer='https://issuer.test',assigned_by_subject='supervisor',
                 assignment_absence_ids=$2 WHERE task_id=$1",
            &[&task, &vec![Uuid::new_v4()]],
        )
        .await
        .expect("seed assignment metadata");
    let released = fixture
        .service_v1
        .release_review_task(
            &fixture.reviewer_a,
            task,
            claimed.revision,
            "release-reviewer-replay",
        )
        .await
        .expect("release reviewer replay task");
    let cleared_assignment = fixture
        .database
        .query_one(
            "SELECT assigned_by_issuer,assigned_by_subject,assignment_absence_ids
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("inspect cleared assignment metadata");
    assert!(cleared_assignment.get::<_, Option<String>>(0).is_none());
    assert!(cleared_assignment.get::<_, Option<String>>(1).is_none());
    assert!(cleared_assignment.get::<_, Vec<Uuid>>(2).is_empty());
    let released_history = fixture
        .database
        .query_one(
            "SELECT actor_ref,detail FROM casework_review_history
             WHERE request_id=$1 AND task_id=$2 AND kind='task-released'",
            &[&created.accepted.request_id, &task],
        )
        .await
        .expect("released holder transition history");
    let released_actor_ref = released_history.get::<_, String>(0);
    let released_detail = released_history.get::<_, serde_json::Value>(1);
    assert_eq!(released_actor_ref, claimed_actor_ref);
    assert_eq!(released_detail["assignmentKind"], "release");
    assert_eq!(released_detail["previousHolderRef"], released_actor_ref);
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert!(matches!(
        fixture
            .service_v1
            .release_review_task(
                &fixture.reviewer_a,
                task,
                claimed.revision,
                "release-reviewer-replay",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;
    let (replay_service, replay_audit) = service_with_audit(&fixture, project("1"));
    assert_eq!(
        replay_service
            .release_review_task(
                &fixture.reviewer_a,
                task,
                claimed.revision,
                "release-reviewer-replay",
            )
            .await
            .expect("replay release through restored staff authority"),
        released
    );
    assert_replay_audited(&replay_audit, "task-released");
    let release_history_count = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND task_id=$2 AND kind='task-released'",
            &[&created.accepted.request_id, &task],
        )
        .await
        .expect("count replayed release history")
        .get::<_, i64>(0);
    assert_eq!(release_history_count, 1);
    let history = fixture
        .service_v1
        .review_history(
            &fixture.reviewer_a,
            created.accepted.request_id,
            None,
            "",
            None,
            100,
        )
        .await
        .expect("reviewer holder transition history");
    let claimed_entry = history
        .items
        .iter()
        .find(|entry| entry.kind == "task-claimed")
        .expect("claimed transition is readable");
    let released_entry = history
        .items
        .iter()
        .find(|entry| entry.kind == "task-released")
        .expect("released transition is readable");
    assert_eq!(
        claimed_entry.actor_ref.as_deref(),
        Some(claimed_actor_ref.as_str())
    );
    assert_eq!(
        released_entry.actor_ref.as_deref(),
        Some(claimed_actor_ref.as_str())
    );
    let holder_history_json = serde_json::to_string(&[claimed_entry, released_entry])
        .expect("holder transition history JSON");
    assert!(!holder_history_json.contains(&fixture.reviewer_a.principal.issuer));
    assert!(!holder_history_json.contains(&fixture.reviewer_a.principal.subject));

    let answer_service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("answer replay service");
    let mut answer_request = request("record-decision-replay", "producer-ref-decision-replay");
    answer_request.policy = answer_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let answer = answer_service
        .create_review_request(&fixture.producer, answer_request, "create-decision-replay")
        .await
        .expect("create decision replay review");
    let answer_task = task_id(&fixture, answer.accepted.request_id, 0).await;
    answer_service
        .claim_review_task(
            &fixture.reviewer_a,
            answer_task,
            None,
            "",
            1,
            "claim-decision-replay",
        )
        .await
        .expect("claim decision replay task");
    let decision = || ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: Some("private replay reason".to_owned()),
            result: Some(json!({"correction": "protected replay result"})),
        },
    };
    let decided = answer_service
        .decide_review_task(
            &fixture.reviewer_a,
            answer_task,
            decision(),
            None,
            "",
            2,
            "decide-reviewer-replay",
        )
        .await
        .expect("settle decision replay review");
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert!(matches!(
        answer_service
            .decide_review_task(
                &fixture.reviewer_a,
                answer_task,
                decision(),
                None,
                "",
                2,
                "decide-reviewer-replay",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation) | ReviewRuntimeError::NotFound)
    ));
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;
    let (replay_service, replay_audit) = service_with_audit(&fixture, answer_project(false));
    assert_eq!(
        replay_service
            .decide_review_task(
                &fixture.reviewer_a,
                answer_task,
                decision(),
                None,
                "",
                2,
                "decide-reviewer-replay",
            )
            .await
            .expect("replay terminal decision through restored staff authority"),
        decided
    );
    assert_replay_audited(&replay_audit, "review-decided");
}

#[tokio::test]
async fn a_retained_decision_replay_is_withheld_until_its_response_entry_is_accepted() {
    let fixture = fixture().await;
    let answer_service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("answer replay service");
    let mut answer_request = request(
        "record-withheld-decision-replay",
        "producer-ref-withheld-decision-replay",
    );
    answer_request.policy = answer_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let answer = answer_service
        .create_review_request(
            &fixture.producer,
            answer_request,
            "create-withheld-decision-replay",
        )
        .await
        .expect("create withheld decision replay review");
    let answer_task = task_id(&fixture, answer.accepted.request_id, 0).await;
    answer_service
        .claim_review_task(
            &fixture.reviewer_a,
            answer_task,
            None,
            "",
            1,
            "claim-withheld-decision-replay",
        )
        .await
        .expect("claim withheld decision replay task");
    let decision = || ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: Some("private withheld replay reason".to_owned()),
            result: Some(json!({"correction": "protected withheld replay result"})),
        },
    };
    answer_service
        .decide_review_task(
            &fixture.reviewer_a,
            answer_task,
            decision(),
            None,
            "",
            2,
            "decide-withheld-decision-replay",
        )
        .await
        .expect("settle withheld decision replay review");

    // The writer accepts the replay's request entry and refuses its response
    // entry: the retained transition is not returned.
    let (refusing, refused) = service_with_audit(&fixture, answer_project(false));
    refused.refuse_after(1);
    assert!(matches!(
        refusing
            .decide_review_task(
                &fixture.reviewer_a,
                answer_task,
                decision(),
                None,
                "",
                2,
                "decide-withheld-decision-replay",
            )
            .await,
        Err(ReviewRuntimeError::Store(StoreError::AuditUnavailable))
    ));
    let entries = refused.entries();
    assert_eq!(entries.len(), 1, "only the request entry was accepted");
    assert_eq!(entries[0]["phase"], "request");
    assert_eq!(entries[0]["record"]["event"], "casework.review-decided");
    let decided_events = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='review-decided'",
            &[&answer.accepted.request_id],
        )
        .await
        .expect("count decision history")
        .get::<_, i64>(0);
    assert_eq!(decided_events, 1, "a replay records no domain event");
}

#[tokio::test]
async fn assignment_and_delegation_replay_use_the_addressed_pinned_stage() {
    let fixture = fixture().await;
    let mut stage_shift_project = project("assignment-replay-stage-shift");
    stage_shift_project.review_policies[0].stages[1].deciding_profiles =
        vec!["supervisor".to_owned()];
    stage_shift_project
        .check()
        .expect("stage-shift replay project");
    let stage_shift_service = CaseworkService::new(
        fixture.store.clone(),
        stage_shift_project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("stage-shift replay service");
    let staged = stage_shift_service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &stage_shift_service,
                request(
                    "record-assignment-stage-replay",
                    "producer-ref-assignment-stage-replay",
                ),
            ),
            "create-assignment-stage-replay",
        )
        .await
        .expect("create assignment stage replay review");
    let first_stage_task = task_id(&fixture, staged.accepted.request_id, 0).await;
    let assigned = stage_shift_service
        .assign_review_task(
            &fixture.supervisor,
            first_stage_task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: Some("advance beyond addressed stage".to_owned()),
            },
            "assign-before-stage-advance",
        )
        .await
        .expect("assign before stage advance");
    assert!(matches!(
        stage_shift_service
            .decide_review_task(
                &fixture.reviewer_a,
                first_stage_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                assigned.revision,
                "decide-before-assignment-replay",
            )
            .await,
        Ok(ReviewTransition::StageAdvanced { .. })
    ));
    assert_eq!(
        stage_shift_service
            .assign_review_task(
                &fixture.supervisor,
                first_stage_task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: Some("advance beyond addressed stage".to_owned()),
                },
                "assign-before-stage-advance",
            )
            .await
            .expect("replay assignment after role-changing stage advance"),
        assigned
    );

    let answer_service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("terminal delegation replay service");
    let mut answer_request = request(
        "record-terminal-delegation-replay",
        "producer-ref-terminal-delegation-replay",
    );
    answer_request.policy = answer_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let answer = answer_service
        .create_review_request(
            &fixture.producer,
            answer_request,
            "create-terminal-delegation-replay",
        )
        .await
        .expect("create terminal delegation replay review");
    let answer_task = task_id(&fixture, answer.accepted.request_id, 0).await;
    let claimed = answer_service
        .claim_review_task(
            &fixture.reviewer_a,
            answer_task,
            None,
            "",
            1,
            "claim-terminal-delegation-replay",
        )
        .await
        .expect("claim terminal delegation replay task");
    let delegated = answer_service
        .delegate_review_task(
            &fixture.reviewer_a,
            answer_task,
            None,
            "",
            claimed.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("settle after delegation".to_owned()),
            },
            "delegate-before-terminal-settlement",
        )
        .await
        .expect("delegate before terminal settlement");
    assert!(matches!(
        answer_service
            .decide_review_task(
                &fixture.reviewer_b,
                answer_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Answer {
                        outcome: "found".to_owned(),
                        public_reason: None,
                        reason: None,
                        result: Some(json!({"correction": "terminal delegated answer"})),
                    },
                },
                None,
                "",
                delegated.revision,
                "settle-terminal-delegation-replay",
            )
            .await,
        Ok(ReviewTransition::Settled { .. })
    ));
    assert_eq!(
        answer_service
            .delegate_review_task(
                &fixture.reviewer_a,
                answer_task,
                None,
                "",
                claimed.revision,
                DelegateRequest {
                    delegate: fixture.reviewer_b.principal.clone(),
                    reason: Some("settle after delegation".to_owned()),
                },
                "delegate-before-terminal-settlement",
            )
            .await
            .expect("replay delegation after terminal settlement"),
        delegated
    );
}

#[tokio::test]
async fn source_disclosure_remains_live_for_lists_open_work_and_context() {
    let fixture = fixture().await;
    let mut source_request = request("record-source-visible", "producer-ref-source-visible");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-source-visible".to_owned(),
        },
    };
    let created = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            bind_request(&fixture.service_v2, source_request.clone()),
            "create-source-visible",
        )
        .await
        .expect("create source-context review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;

    // The only candidate is source-backed, so an inbox read without a source
    // profile names the missing header instead of answering an empty page.
    assert!(matches!(
        fixture
            .service_v2
            .review_tasks(&fixture.reviewer_a, None, "human-bearer", None, None, 10)
            .await,
        Err(ReviewRuntimeError::SourceProfileRequired)
    ));

    let visible = fixture
        .service_v2
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            10,
        )
        .await
        .expect("current caller source read");
    assert_eq!(visible.items.len(), 1);
    assert_eq!(visible.items[0].task_id, task);
    assert!(matches!(
        fixture
            .service_v2
            .review_task(&fixture.reviewer_a, task, None, "human-bearer")
            .await,
        Err(ReviewRuntimeError::SourceProfileRequired)
    ));
    assert_eq!(
        fixture
            .service_v2
            .review_task(&fixture.reviewer_a, task, Some("staff"), "human-bearer")
            .await
            .expect("read source-context task")
            .task_id,
        task
    );

    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let service = fixture.service_v2.clone();
    let reviewer = fixture.reviewer_a.clone();
    let raced_inbox = tokio::spawn(async move {
        service
            .review_tasks(&reviewer, Some("staff"), "human-bearer", None, None, 10)
            .await
    });
    fixture.source_read_started.notified().await;
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    fixture.source_read_continue.notify_one();
    assert!(raced_inbox
        .await
        .expect("inbox task joins")
        .expect("revoked authority conceals the stale task")
        .items
        .is_empty());
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;

    // The blocked-read handshake is one-shot, so re-arm it before the second
    // race or notified().await below waits forever.
    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let service = fixture.service_v2.clone();
    let reviewer = fixture.reviewer_a.clone();
    let raced_terminal_inbox = tokio::spawn(async move {
        service
            .review_tasks(&reviewer, Some("staff"), "human-bearer", None, None, 10)
            .await
    });
    fixture.source_read_started.notified().await;
    fixture
        .service_v2
        .cancel_review_request(
            &fixture.producer,
            created.accepted.request_id,
            registry_casework_core::ReviewCancelRequest {
                subject: source_request.subject,
                reason: "Requester withdrew during source preflight".to_owned(),
            },
            "cancel-during-inbox-preflight",
        )
        .await
        .expect("cancel source-context review during inbox preflight");
    fixture.source_read_continue.notify_one();
    assert!(raced_terminal_inbox
        .await
        .expect("terminal inbox task joins")
        .expect("terminal task is omitted after source preflight")
        .items
        .is_empty());

    fixture.source_revoked.store(true, Ordering::SeqCst);
    let concealed = fixture
        .service_v2
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            10,
        )
        .await
        .expect("revoked source visibility conceals list item");
    assert!(concealed.items.is_empty());
    assert_eq!(
        fixture
            .service_v2
            .review_task(&fixture.reviewer_a, task, Some("staff"), "human-bearer")
            .await
            .expect("terminal Casework task survives source concealment")
            .task_id,
        task
    );
    assert!(matches!(
        fixture
            .service_v2
            .review_task_context(&fixture.reviewer_a, task, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
}

#[tokio::test]
async fn claiming_refuses_a_source_advanced_past_the_pinned_occurrence() {
    let fixture = fixture().await;
    let mut source_request = request("record-source-advanced", "producer-ref-source-advanced");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-source-advanced".to_owned(),
        },
    };
    let created = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            bind_request(&fixture.service_v2, source_request),
            "create-source-advanced",
        )
        .await
        .expect("create source-context review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;

    // The source advances between the caller view and the authoritative
    // reread: the caller-visible binding still matches the pinned version
    // while the authoritative observation describes the newer occurrence.
    fixture.source_advanced.store(true, Ordering::SeqCst);
    assert!(matches!(
        fixture
            .service_v2
            .claim_review_task(
                &fixture.reviewer_a,
                task,
                Some("staff"),
                "human-bearer",
                1,
                "claim-source-advanced",
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));

    fixture.source_advanced.store(false, Ordering::SeqCst);
    let claimed = fixture
        .service_v2
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            Some("staff"),
            "human-bearer",
            1,
            "claim-source-advanced",
        )
        .await
        .expect("the pinned occurrence is claimable again");
    assert_eq!(claimed.task_id, task);
}

#[tokio::test]
async fn source_context_task_inbox_honors_the_configured_source_read_budget() {
    let fixture = fixture().await;
    let mut bounded_project = project("2");
    current_source(&mut bounded_project);
    bounded_project.inbox = InboxPolicy {
        default_page_size: 1,
        maximum_candidate_scan: 3,
        maximum_source_reads: 2,
        maximum_concurrent_source_reads: 1,
        page_deadline_milliseconds: 5_000,
    };
    bounded_project.check().expect("bounded review project");
    let bounded_service = CaseworkService::new(
        fixture.store.clone(),
        bounded_project,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("bounded review service");

    let mut task_ids = Vec::new();
    for index in 0..3 {
        let subject = format!("record-source-budget-{index}");
        let mut source_request = request(&subject, &format!("producer-ref-budget-{index}"));
        source_request.context = ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:{subject}"),
            },
        };
        let created = fixture
            .service_v2
            .create_review_request(
                &fixture.producer,
                bind_request(&fixture.service_v2, source_request),
                &format!("create-source-budget-{index}"),
            )
            .await
            .expect("create budgeted source-context review");
        task_ids.push(task_id(&fixture, created.accepted.request_id, 0).await);
    }

    assert!(
        matches!(
            bounded_service
                .review_tasks(
                    &fixture.reviewer_a,
                    Some("staff"),
                    "human-bearer",
                    None,
                    None,
                    10
                )
                .await,
            Err(ReviewRuntimeError::QueryTooBroad)
        ),
        "ordinary queues refuse the whole page when the source budget cannot fill it"
    );
    let first = bounded_service
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            2,
        )
        .await
        .expect("first bounded task page");
    assert_eq!(first.items.len(), 2);
    let cursor = first.next_cursor.expect("source-read budget continuation");
    let second = bounded_service
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            Some(cursor),
            2,
        )
        .await
        .expect("second bounded task page");
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.next_cursor, None);
    let observed = first
        .items
        .iter()
        .chain(&second.items)
        .map(|task| task.task_id)
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(observed, task_ids.into_iter().collect());
}

#[tokio::test]
async fn malformed_provider_display_is_a_bad_gateway_and_moved_binding_is_concealed() {
    let fixture = fixture().await;
    let mut mismatched_project = project("2");
    current_source(&mut mismatched_project);
    mismatched_project.review_policies[0].display_schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["title"],
        "properties": {"title": {"type": "string", "maxLength": 160}}
    });
    mismatched_project
        .check()
        .expect("a display schema the source does not satisfy still compiles");
    let mismatched_service = CaseworkService::new(
        fixture.store.clone(),
        mismatched_project,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("mismatched review service");
    let subject = "record-display-mismatch";
    let mut source_request = request(subject, "producer-ref-display-mismatch");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: format!("registry:record:{subject}"),
        },
    };
    let created = mismatched_service
        .create_review_request(
            &fixture.producer,
            bind_request(&mismatched_service, source_request),
            "create-display-mismatch",
        )
        .await
        .expect("admission does not read the source");

    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    let refusal = mismatched_service
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            10,
        )
        .with_subscriber(subscriber)
        .await
        .expect_err("invalid upstream display must not masquerade as an empty page");
    assert!(matches!(refusal, ReviewRuntimeError::SourceInvalid));

    let entries = logs.entries();
    let diagnostics = entries
        .iter()
        .filter(|entry| entry.pointer("/fields/validation_reason").is_some())
        .collect::<Vec<_>>();
    assert_eq!(diagnostics.len(), 1, "one operator diagnostic: {entries:?}");
    assert_eq!(diagnostics[0]["level"], "WARN");
    let fields = diagnostics[0]["fields"].as_object().expect("log fields");
    assert_eq!(fields["review_policy"], "registry-correction");
    assert_eq!(fields["validation_reason"], "schema-mismatch");
    assert_eq!(
        fields
            .keys()
            .map(String::as_str)
            .collect::<std::collections::BTreeSet<_>>(),
        std::collections::BTreeSet::from(["message", "review_policy", "validation_reason"])
    );
    let rendered = serde_json::to_string(&entries).expect("render captured logs");
    assert!(!rendered.contains(subject), "no subject data: {rendered}");

    // A pinned binding the source no longer returns hides the task the same
    // way and is reported under its own reason.
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests SET subject_version='stale' WHERE request_id=$1",
            &[&created.accepted.request_id],
        )
        .await
        .expect("pin a binding the source does not return");
    let logs = CapturedLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .without_time()
        .with_ansi(false)
        .with_writer(logs.clone())
        .finish();
    let page = mismatched_service
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            10,
        )
        .with_subscriber(subscriber)
        .await
        .expect("the inbox still answers");
    assert!(page.items.is_empty());
    assert_eq!(page.next_cursor, None);
    let entries = logs.entries();
    let rendered = serde_json::to_string(&entries).unwrap();
    assert!(!rendered.contains(subject));
    assert!(!rendered.contains("human-bearer"));
}

// EXPLAIN expressions can contain bound values. Keep only the access path
// and work counters, including loops for nodes on the inside of a join.
fn report_supervisory_scan(node: &serde_json::Value, depth: usize) {
    let mut summary = json!({});
    for key in [
        "Node Type",
        "Relation Name",
        "Index Name",
        "Sort Method",
        "Actual Rows",
        "Actual Loops",
        "Rows Removed by Filter",
        "Rows Removed by Join Filter",
        "Rows Removed by Index Recheck",
    ] {
        if let Some(value) = node.get(key) {
            summary[key] = value.clone();
        }
    }
    println!("{}{summary}", "  ".repeat(depth));
    if let Some(children) = node["Plans"].as_array() {
        for child in children {
            report_supervisory_scan(child, depth + 1);
        }
    }
}

#[tokio::test]
async fn supervisory_state_filter_large_queue_plan() {
    let fixture = fixture().await;
    let seed = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("latest", "latest"),
            "create-latest",
        )
        .await
        .expect("create the newest open task");

    // One task per request, using the served policy snapshot. In creation
    // order there are 19,000 retained decisions, 880 holdings and 120 open
    // tasks (including the seed), enough to fill a batch plus lookahead.
    let inserted = fixture
        .database
        .execute(
            "WITH backlog AS (
                SELECT gen_random_uuid() AS id, n,
                       CASE WHEN n >= 1000 THEN 'decided'
                            WHEN n >= 120 THEN 'claimed' ELSE 'open' END AS state
                FROM generate_series(19999,1,-1) AS n
             ), requests AS (
                INSERT INTO casework_review_requests(
                    request_id,producer_id,producer_issuer,producer_subject,source_namespace,
                    subject_source,subject_type,subject_id,subject_version,subject_digest,
                    requester_reference,context_strategy,context,policy_id,policy_version,
                    policy_digest,policy_snapshot,submission_digest,lifecycle,active_stage_index,
                    revision,created_at,updated_at,terminal_at,result_available_until,
                    accountability_retained_until)
                SELECT id,producer_id,producer_issuer,producer_subject,source_namespace,
                       subject_source,subject_type,'record-'||n,subject_version,subject_digest,
                       'ref-'||n,context_strategy,context,policy_id,policy_version,
                       policy_digest,policy_snapshot,submission_digest,
                       CASE WHEN state='decided' THEN 'rejected' ELSE 'reviewing' END,
                       CASE WHEN state<>'decided' THEN 0 END,
                       CASE WHEN state='decided' THEN 2 ELSE 1 END,
                       created_at - n * interval '1 minute',created_at,
                       CASE WHEN state='decided' THEN created_at END,
                       CASE WHEN state='decided' THEN created_at + interval '90 days' END,
                       CASE WHEN state='decided' THEN created_at + interval '365 days' END
                FROM casework_review_requests CROSS JOIN backlog WHERE request_id=$1
                RETURNING request_id,created_at,updated_at,terminal_at
             )
             INSERT INTO casework_review_tasks(
                task_id,request_id,stage_index,stage_id,slot,queue_id,state,holder_issuer,
                holder_subject,assignment_kind,revision,created_at,updated_at,settled_at)
             SELECT gen_random_uuid(),request_id,0,'primary',0,'review',state,
                    CASE WHEN state<>'open' THEN $2::text END,
                    CASE WHEN state<>'open' THEN $3::text END,
                    CASE WHEN state<>'open' THEN 'claim' END,
                    CASE state WHEN 'open' THEN 1 WHEN 'claimed' THEN 2 ELSE 3 END,
                    created_at,updated_at,terminal_at
             FROM requests JOIN backlog ON id=request_id",
            &[
                &seed.accepted.request_id,
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("seed supervisory backlog");
    assert_eq!(inserted, 19_999);
    fixture
        .database
        .batch_execute(
            "ANALYZE casework_review_tasks;
             ANALYZE casework_review_requests;
             ANALYZE casework_queue_service;
             ANALYZE casework_memberships;",
        )
        .await
        .expect("collect scan statistics");

    // First supervisory batch for one queue, no cursor or request scope.
    // The limit bounds returned candidates, not work below the limit.
    let actor = &fixture.supervisor;
    let sql = PostgresStore::REVIEW_TASK_SCAN_SQL_FOR_TEST;
    let no_text = None::<&str>;
    let params: &[&(dyn tokio_postgres::types::ToSql + Sync)] = &[
        &actor.principal.issuer,
        &actor.principal.subject,
        &"supervisor",
        &"review",
        &None::<chrono::DateTime<Utc>>,
        &None::<Uuid>,
        &101_i64,
        &actor.profile_id,
        &true,
        &no_text, // ownership
        &None::<Uuid>,
        &no_text, // subject binding
        &no_text,
        &no_text,
        &no_text,
        &no_text,
        &no_text, // ask marker
        &["open"].as_slice(),
    ];
    let explained: serde_json::Value = fixture
        .database
        .query_one(
            &format!("EXPLAIN (ANALYZE, FORMAT JSON, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}"),
            params,
        )
        .await
        .expect("explain open supervisory candidates")
        .get(0);
    let plan = &explained[0]["Plan"];
    report_supervisory_scan(plan, 0);
    assert_eq!(plan["Actual Rows"], 101);
    let rows = fixture
        .database
        .query(sql, params)
        .await
        .expect("scan open tasks");
    assert_eq!(rows.len(), 101);
    for (index, row) in rows.iter().enumerate() {
        assert_eq!(row.get::<_, &str>("state"), "open");
        assert_eq!(
            row.get::<_, &str>("subject_id"),
            format!("record-{}", 119 - index)
        );
    }

    let page = fixture
        .service_v1
        .supervisory_review_tasks_with_state(
            actor,
            None,
            "",
            Some("review"),
            None,
            Some(SupervisoryReviewTaskState::Open),
            None,
            10,
        )
        .await
        .expect("serve the first open page");
    assert_eq!(page.items.len(), 10);
    assert!(page.next_cursor.is_some());
    for (item, row) in page.items.iter().zip(&rows) {
        assert_eq!(item.state, SupervisoryReviewTaskState::Open);
        assert!(item.task_id == row.get::<_, Uuid>("task_id"));
    }
}

async fn supervision_source_pair(fixture: &Fixture) -> [(Uuid, Uuid); 2] {
    for subject in ["scan-first", "scan-second"] {
        let mut input = request(subject, subject);
        input.context = ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:{subject}"),
            },
        };
        fixture
            .service_v2
            .create_review_request(
                &fixture.producer,
                bind_request(&fixture.service_v2, input),
                &format!("create-{subject}"),
            )
            .await
            .expect("create source-backed supervision candidate");
    }
    let rows = fixture
        .database
        .query(
            "SELECT task_id,request_id FROM casework_review_tasks ORDER BY created_at,task_id",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 2);
    std::array::from_fn(|i| (rows[i].get(0), rows[i].get(1)))
}

#[tokio::test]
async fn supervisory_state_filter_rechecks_candidates_after_source_io() {
    use SupervisoryReviewTaskState::{Held, Open};

    let fixture = fixture().await;
    let [(first, request_id), (second, _)] = supervision_source_pair(&fixture).await;
    let service = &fixture.service_v2;
    let read = |state, request| {
        service.supervisory_review_tasks_with_state(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            request,
            Some(state),
            None,
            1,
        )
    };
    for change in ["source", "membership", "claim", "release"] {
        let (state, request) = match change {
            "claim" => (Open, None),
            "release" => (Held, Some(request_id)),
            _ => (Open, Some(request_id)),
        };
        fixture.source_read_blocked.store(true, Ordering::SeqCst);
        let pending = read(state, request);
        tokio::pin!(pending);
        tokio::select! {
            _ = fixture.source_read_started.notified() => {}
            _ = &mut pending => panic!("supervision must await current source disclosure"),
        }
        match change {
            "source" => fixture.source_revoked.store(true, Ordering::SeqCst),
            "membership" => {
                set_review_membership(&fixture, &fixture.supervisor, "supervisor", false).await
            }
            "claim" => {
                service
                    .claim_review_task(
                        &fixture.reviewer_a,
                        first,
                        Some("staff"),
                        "human-bearer",
                        1,
                        "claim-during-scan",
                    )
                    .await
                    .expect("claim while the open scan is pending");
            }
            "release" => {
                service
                    .release_review_task(&fixture.reviewer_a, first, 2, "release-during-scan")
                    .await
                    .expect("release while the held scan is pending");
            }
            _ => unreachable!(),
        }
        fixture.source_read_continue.notify_one();
        let page = pending.await.expect("project only current matches");
        assert_eq!(page.status, PageStatus::Complete);
        assert!(page.next_cursor.is_none());
        if change == "claim" {
            // A stale candidate must not consume the only slot before projection.
            assert_eq!(page.items.len(), 1);
            assert!(page.items[0].task_id == second);
            assert_eq!(page.items[0].state, Open);
        } else {
            assert!(page.items.is_empty());
        }
        if change == "source" {
            fixture.source_revoked.store(false, Ordering::SeqCst);
        } else if change == "membership" {
            set_review_membership(&fixture, &fixture.supervisor, "supervisor", true).await;
        }
    }
}

#[tokio::test]
async fn supervisory_state_filter_rechecks_state_at_projection_and_preserves_progress() {
    use SupervisoryReviewTaskState::{Held, Open};

    let fixture = fixture().await;
    let [(first, _), (second, _)] = supervision_source_pair(&fixture).await;
    let service = &fixture.service_v2;
    let open = |cursor| {
        service.supervisory_review_tasks_with_state(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            Some(Open),
            cursor,
            1,
        )
    };
    // Block the opaque checkpoint write after the scan fills the page but
    // before the supervisor projection takes its own database snapshot.
    fixture
        .database
        .batch_execute("BEGIN; LOCK TABLE casework_review_cursors IN SHARE MODE")
        .await
        .expect("hold checkpoint writes");
    let blocker = fixture
        .database
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0);
    let pending = open(None);
    tokio::pin!(pending);
    tokio::select! {
        _ = c2_wait_for_blocked_session(&fixture, blocker, "supervision checkpoint") => {}
        _ = &mut pending => panic!("filtered cursor must bind the scan before projection"),
    }
    service
        .claim_review_task(
            &fixture.reviewer_a,
            first,
            Some("staff"),
            "human-bearer",
            1,
            "claim-before-projection",
        )
        .await
        .expect("claim the selected row before projection");
    fixture.database.batch_execute("COMMIT").await.unwrap();
    let page = pending.await.expect("project after the claim");
    assert!(page.items.is_empty());
    assert_eq!(page.status, PageStatus::Complete);
    let cursor = page.next_cursor.expect("continue past the changed row");
    assert!(cursor != first && cursor != second);
    let rest = open(Some(cursor)).await.expect("resume the open scan");
    assert_eq!(rest.items.len(), 1);
    assert!(rest.items[0].task_id == second);
    assert_eq!(rest.items[0].state, Open);
    assert!(rest.next_cursor.is_none());

    let all = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            None,
            2,
        )
        .await
        .expect("unfiltered supervision retains both current states");
    assert_eq!(all.items.len(), 2);
    assert!(all.items[0].task_id == first && all.items[1].task_id == second);
    assert_eq!([all.items[0].state, all.items[1].state], [Held, Open]);
}

#[tokio::test]
async fn supervisory_request_lookup_binds_scan_checkpoints_and_conceals_bounded_source_candidates()
{
    let fixture = fixture().await;
    let mut policy = project("2");
    current_source(&mut policy);
    policy.review_policies[0].stages[0].required_approvals = 3;
    policy.inbox = InboxPolicy {
        default_page_size: 1,
        maximum_candidate_scan: 2,
        maximum_source_reads: 2,
        maximum_concurrent_source_reads: 1,
        page_deadline_milliseconds: 5_000,
    };
    policy.check().expect("bounded exact lookup policy");
    let service = CaseworkService::new(
        fixture.store.clone(),
        policy,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("bounded exact lookup service");
    let mut requests = Vec::new();
    for index in 0..2 {
        let subject = format!("record-exact-checkpoint-{index}");
        let mut input = request(&subject, &format!("exact-checkpoint-{index}"));
        input.context = ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:{subject}"),
            },
        };
        let created = service
            .create_review_request(
                &fixture.producer,
                bind_request(&service, input),
                &format!("create-exact-checkpoint-{index}"),
            )
            .await
            .unwrap();
        requests.push(created.accepted.request_id);
    }
    let read = |request_id, cursor, source_profile: Option<&'static str>| {
        let service = service.clone();
        let actor = fixture.supervisor.clone();
        async move {
            service
                .supervisory_review_tasks(
                    &actor,
                    source_profile,
                    "human-bearer",
                    Some("review"),
                    request_id,
                    cursor,
                    1,
                )
                .await
        }
    };
    // Missing source profiles retain the existing bounded list semantics; any
    // undisclosed scan position must be opaque and bind the exact lookup scope.
    let first = read(Some(requests[0]), None, None).await.unwrap();
    assert!(first.items.is_empty());
    assert_eq!(
        first.status,
        registry_casework_core::PageStatus::BudgetExhausted
    );
    let checkpoint = first.next_cursor.expect("scoped opaque checkpoint");
    let rows = fixture.database.query("SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY created_at,task_id", &[&requests[0]]).await.unwrap();
    let tasks = rows
        .iter()
        .map(|row| row.get::<_, Uuid>(0))
        .collect::<Vec<_>>();
    assert!(!tasks.contains(&checkpoint));
    let context: String = fixture
        .database
        .query_one(
            "SELECT context FROM casework_review_cursors WHERE cursor_id=$1",
            &[&checkpoint],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        serde_json::from_str::<serde_json::Value>(&context).unwrap()["requestId"],
        json!(requests[0])
    );
    for changed_scope in [None, Some(requests[1]), Some(Uuid::new_v4())] {
        assert!(matches!(
            read(changed_scope, Some(checkpoint), None).await,
            Err(ReviewRuntimeError::ResultExpired)
        ));
    }
    assert!(matches!(
        read(Some(requests[0]), Some(checkpoint), Some("staff")).await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    assert!(
        matches!(
            read(Some(requests[0]), Some(checkpoint), None).await,
            Err(ReviewRuntimeError::SourceProfileRequired)
        ),
        "request-level reuse reaches the final hidden slot in this bounded page"
    );
    let unfiltered = read(None, None, None).await.unwrap().next_cursor.unwrap();
    assert!(matches!(
        read(Some(requests[0]), Some(unfiltered), None).await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    let outside = task_id(&fixture, requests[1], 0).await;
    assert!(matches!(
        read(Some(requests[0]), Some(outside), Some("staff")).await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
    let mut cursor = None;
    let mut found = Vec::new();
    for _ in 0..4 {
        let page = read(Some(requests[0]), cursor, Some("staff"))
            .await
            .unwrap();
        assert!(page.items.iter().all(|task| task.request_id == requests[0]));
        found.extend(page.items.iter().map(|task| task.task_id));
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    assert_eq!(found, tasks);
    assert_eq!(cursor, None);
    fixture.source_revoked.store(true, Ordering::SeqCst);
    let concealed = read(Some(requests[0]), None, Some("staff")).await.unwrap();
    let unknown = read(Some(Uuid::new_v4()), None, Some("staff"))
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(concealed).unwrap(),
        serde_json::to_value(unknown).unwrap()
    );
    fixture.source_revoked.store(false, Ordering::SeqCst);
    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let pending_service = service.clone();
    let actor = fixture.supervisor.clone();
    let request_id = requests[0];
    let pending = tokio::spawn(async move {
        pending_service
            .supervisory_review_tasks(
                &actor,
                Some("staff"),
                "human-bearer",
                Some("review"),
                Some(request_id),
                None,
                1,
            )
            .await
    });
    fixture.source_read_started.notified().await;
    fixture
        .database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='supervisor'",
            &[],
        )
        .await
        .unwrap();
    fixture.source_read_continue.notify_one();
    let revoked_during_read = pending.await.unwrap().unwrap();
    assert_eq!(
        serde_json::to_value(revoked_during_read).unwrap(),
        json!({
            "items": [], "status": "complete"
        })
    );
}

#[tokio::test]
async fn review_task_scan_checkpoints_bind_scope_and_preserve_hidden_candidate_progress() {
    for supervisory in [false, true] {
        for source_profile in [None, Some("staff")] {
            let fixture = fixture().await;
            let mut bounded_project = project("2");
            current_source(&mut bounded_project);
            bounded_project.inbox = InboxPolicy {
                default_page_size: 1,
                maximum_candidate_scan: 3,
                maximum_source_reads: 2,
                maximum_concurrent_source_reads: 1,
                page_deadline_milliseconds: 5_000,
            };
            bounded_project.check().expect("bounded checkpoint project");
            let service = CaseworkService::new(
                fixture.store.clone(),
                bounded_project,
                [Arc::new(ReviewSource {
                    revoked: Arc::clone(&fixture.source_revoked),
                    state: Arc::clone(&fixture.source_state),
                    read_blocked: Arc::clone(&fixture.source_read_blocked),
                    read_started: Arc::clone(&fixture.source_read_started),
                    read_continue: Arc::clone(&fixture.source_read_continue),
                    advanced: Arc::clone(&fixture.source_advanced),
                }) as Arc<dyn ReviewContextProvider>],
            )
            .expect("bounded checkpoint service");
            let mut hidden = Vec::new();
            for index in 0..5 {
                let subject = format!("record-checkpoint-{index}");
                let mut source_request = request(&subject, &format!("checkpoint-ref-{index}"));
                source_request.context = ReviewContext::CurrentSource {
                    binding: SourceContextBinding {
                        reference: format!("registry:record:{subject}"),
                    },
                };
                let created = service
                    .create_review_request(
                        &fixture.producer,
                        bind_request(&service, source_request.clone()),
                        &format!("create-checkpoint-{index}"),
                    )
                    .await
                    .expect("create source candidate");
                hidden.push((
                    created.accepted.request_id,
                    task_id(&fixture, created.accepted.request_id, 0).await,
                    source_request.subject,
                ));
            }
            let submitted = fixture
                .service_v1
                .create_review_request(
                    &fixture.producer,
                    request("record-checkpoint-visible", "checkpoint-visible-ref"),
                    "create-checkpoint-visible",
                )
                .await
                .expect("create a submitted candidate after hidden source candidates");
            let visible = task_id(&fixture, submitted.accepted.request_id, 0).await;
            let actor = if supervisory {
                fixture.supervisor.clone()
            } else {
                fixture.reviewer_a.clone()
            };
            let read = |actor: ActorContext,
                        source_profile: Option<&'static str>,
                        queue: Option<&'static str>,
                        ownership: Option<registry_casework_core::ReviewTaskOwnership>,
                        supervisory: bool,
                        cursor: Option<Uuid>| {
                let service = service.clone();
                async move {
                    if supervisory {
                        service
                            .supervisory_review_tasks(
                                &actor,
                                source_profile,
                                "human-bearer",
                                queue,
                                None,
                                cursor,
                                10,
                            )
                            .await
                            .map(|page| {
                                (
                                    page.items
                                        .iter()
                                        .map(|task| task.task_id)
                                        .collect::<Vec<_>>(),
                                    page.next_cursor,
                                    page.status,
                                )
                            })
                    } else {
                        service
                            .review_tasks_with_ownership(
                                &actor,
                                source_profile,
                                "human-bearer",
                                queue,
                                ownership,
                                cursor,
                                10,
                            )
                            .await
                            .map(|page| {
                                (
                                    page.items
                                        .iter()
                                        .map(|task| task.task_id)
                                        .collect::<Vec<_>>(),
                                    page.next_cursor,
                                    page.status,
                                )
                            })
                    }
                }
            };
            fixture.source_revoked.store(true, Ordering::SeqCst);
            if !supervisory {
                assert!(matches!(
                    read(
                        actor.clone(),
                        source_profile,
                        Some("review"),
                        None,
                        supervisory,
                        None
                    )
                    .await,
                    Err(ReviewRuntimeError::QueryTooBroad)
                ));
                continue;
            }

            let first = read(
                actor.clone(),
                source_profile,
                Some("review"),
                None,
                supervisory,
                None,
            )
            .await
            .expect("first bounded hidden page");
            assert!(first.0.is_empty());
            assert_eq!(first.2, registry_casework_core::PageStatus::BudgetExhausted);
            let checkpoint = first.1.expect("hidden candidates retain a continuation");
            assert!(hidden.iter().all(|(_, task, _)| *task != checkpoint));
            assert_ne!(checkpoint, visible);
            let bounded_expiry: bool = fixture
                .database
                .query_one(
                    "SELECT expires_at>now() AND expires_at<=now()+interval '15 minutes'
                     FROM casework_review_cursors WHERE cursor_id=$1 AND last_task_id=$2",
                    &[&checkpoint, &hidden[1].1],
                )
                .await
                .expect("checkpoint uses the existing expiring position store")
                .get(0);
            assert!(bounded_expiry);

            let mut different_profile = actor.clone();
            different_profile.profile_id = "other-profile".to_owned();
            for (reader, selected_source, queue, ownership, view) in [
                (
                    fixture.reviewer_b.clone(),
                    source_profile,
                    Some("review"),
                    None,
                    false,
                ),
                (
                    different_profile,
                    source_profile,
                    Some("review"),
                    None,
                    supervisory,
                ),
                (
                    actor.clone(),
                    Some("other-source-profile"),
                    Some("review"),
                    None,
                    supervisory,
                ),
                (actor.clone(), source_profile, None, None, supervisory),
            ] {
                assert!(matches!(
                    read(
                        reader,
                        selected_source,
                        queue,
                        ownership,
                        view,
                        Some(checkpoint)
                    )
                    .await,
                    Err(ReviewRuntimeError::ResultExpired)
                ));
            }
            assert!(matches!(
                read(
                    actor.clone(),
                    source_profile,
                    Some("review"),
                    Some(registry_casework_core::ReviewTaskOwnership::Unclaimed),
                    false,
                    Some(checkpoint),
                )
                .await,
                Err(ReviewRuntimeError::ResultExpired)
            ));
            if supervisory {
                assert!(matches!(
                    read(
                        actor.clone(),
                        source_profile,
                        Some("review"),
                        None,
                        false,
                        Some(checkpoint)
                    )
                    .await,
                    Err(ReviewRuntimeError::ResultExpired)
                ));
            }

            let mut cursor = Some(checkpoint);
            let mut delivered = Vec::new();
            let mut exhausted_continuations = 0usize;
            for _ in 0..3 {
                let page = read(
                    actor.clone(),
                    source_profile,
                    Some("review"),
                    None,
                    supervisory,
                    cursor,
                )
                .await
                .expect("continue past an undisclosed candidate");
                delivered.extend(page.0);
                cursor = page.1;
                if cursor.is_none() {
                    assert_eq!(page.2, registry_casework_core::PageStatus::Complete);
                    break;
                }
                assert_eq!(page.2, registry_casework_core::PageStatus::BudgetExhausted);
                exhausted_continuations += 1;
            }
            assert!(cursor.is_none(), "bounded progress reaches the end");
            assert_eq!(exhausted_continuations, 1);
            assert_eq!(delivered, [visible]);

            let membership = if supervisory { "supervisor" } else { "staff" };
            set_review_membership(&fixture, &actor, membership, false).await;
            assert!(matches!(
                read(
                    actor.clone(),
                    source_profile,
                    Some("review"),
                    None,
                    supervisory,
                    Some(checkpoint)
                )
                .await,
                Err(ReviewRuntimeError::ResultExpired)
            ));
            set_review_membership(&fixture, &actor, membership, true).await;
            fixture.database.execute(
                "UPDATE casework_review_cursors SET expires_at=now()-interval '1 second' WHERE cursor_id=$1",
                &[&checkpoint],
            ).await.expect("expire the checkpoint");
            assert!(matches!(
                read(
                    actor.clone(),
                    source_profile,
                    Some("review"),
                    None,
                    supervisory,
                    Some(checkpoint)
                )
                .await,
                Err(ReviewRuntimeError::ResultExpired)
            ));
            assert!(
                fixture
                    .service_v1
                    .erase_expired_review_staffing()
                    .await
                    .expect("existing cursor cleanup")
                    > 0
            );
            assert!(fixture
                .database
                .query_opt(
                    "SELECT cursor_id FROM casework_review_cursors WHERE cursor_id=$1",
                    &[&checkpoint],
                )
                .await
                .unwrap()
                .is_none());

            let checkpoint = read(
                actor.clone(),
                source_profile,
                Some("review"),
                None,
                supervisory,
                None,
            )
            .await
            .unwrap()
            .1
            .expect("a new checkpoint before review expiry");
            service
                .cancel_review_request(
                    &fixture.producer,
                    hidden[1].0,
                    ReviewCancelRequest {
                        subject: hidden[1].2.clone(),
                        reason: "Settle the checkpoint fixture".to_owned(),
                    },
                    "cancel-checkpoint-anchor",
                )
                .await
                .expect("settle the hidden anchor");
            // Age the whole terminal lifecycle, as in the retention fixtures,
            // so completion delivery does not outlive the backdated result.
            let now = Utc::now();
            for statement in [
                "UPDATE casework_review_results
                 SET completed_at=$2,available_until=$3 WHERE request_id=$1",
                "UPDATE casework_review_terminal_events
                 SET completed_at=$2,retained_until=$3 WHERE request_id=$1",
                "UPDATE casework_review_completion_outbox
                 SET next_attempt_at=CASE WHEN state='pending' THEN $2::timestamptz END,retained_until=$3 WHERE request_id=$1",
                "UPDATE casework_review_requests
                 SET terminal_at=$2,result_available_until=$3 WHERE request_id=$1",
            ] {
                fixture
                    .database
                    .execute(
                        statement,
                        &[
                            &hidden[1].0,
                            &(now - TimeDelta::days(91)),
                            &(now - TimeDelta::days(1)),
                        ],
                    )
                    .await
                    .expect("expire the retained review lifecycle behind the checkpoint");
            }
            assert!(matches!(
                read(
                    actor,
                    source_profile,
                    Some("review"),
                    None,
                    supervisory,
                    Some(checkpoint)
                )
                .await,
                Err(ReviewRuntimeError::ResultExpired)
            ));
            service
                .erase_expired_reviews()
                .await
                .expect("erase expired review and its checkpoint");
            assert!(fixture
                .database
                .query_opt(
                    "SELECT cursor_id FROM casework_review_cursors WHERE cursor_id=$1",
                    &[&checkpoint],
                )
                .await
                .unwrap()
                .is_none());
        }
    }
}

#[tokio::test]
async fn source_context_task_inbox_reports_a_first_read_deadline_without_losing_the_task() {
    let fixture = fixture().await;
    let mut bounded_project = project("2");
    current_source(&mut bounded_project);
    bounded_project.inbox.page_deadline_milliseconds = 100;
    bounded_project
        .check()
        .expect("deadline-bounded review project");
    let bounded_service = CaseworkService::new(
        fixture.store.clone(),
        bounded_project,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("deadline-bounded review service");
    let mut source_request = request("record-source-deadline", "producer-ref-source-deadline");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-source-deadline".to_owned(),
        },
    };
    let created = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            bind_request(&fixture.service_v2, source_request),
            "create-source-deadline",
        )
        .await
        .expect("create deadline-bounded source review");
    let anchor = task_id(&fixture, created.accepted.request_id, 0).await;

    for cursor in [None, Some(anchor)] {
        fixture.source_read_blocked.store(true, Ordering::SeqCst);
        assert!(matches!(
            tokio::time::timeout(
                std::time::Duration::from_secs(5),
                bounded_service.review_tasks(
                    &fixture.reviewer_a,
                    Some("staff"),
                    "human-bearer",
                    None,
                    cursor,
                    10,
                ),
            )
            .await,
            Ok(Err(ReviewRuntimeError::SourceUnavailable))
        ));
    }
    // Recovery observes a healthy source even if the bounded attempt expired
    // during its database work before reaching the one-shot source barrier.
    fixture.source_read_blocked.store(false, Ordering::SeqCst);
    let recovered = fixture
        .service_v2
        .review_tasks(
            &fixture.reviewer_a,
            Some("staff"),
            "human-bearer",
            None,
            None,
            10,
        )
        .await
        .expect("retry without losing the timed-out task");
    assert_eq!(recovered.items[0].task_id, anchor);
}

#[tokio::test]
async fn review_task_lists_recheck_queue_after_source_io() {
    let fixture = fixture().await;
    let mut source_request = request("record-queue-race", "producer-ref-queue-race");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-queue-race".to_owned(),
        },
    };
    let created = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            bind_request(&fixture.service_v2, source_request),
            "create-queue-race",
        )
        .await
        .expect("create source-context review");
    fixture
        .database
        .batch_execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('intake','review-team',1)",
        )
        .await
        .expect("same team serves the destination queue");

    for supervisory in [false, true] {
        fixture
            .database
            .execute(
                "UPDATE casework_review_tasks SET queue_id='review' WHERE request_id=$1",
                &[&created.accepted.request_id],
            )
            .await
            .expect("restore the selected queue");
        fixture.source_read_blocked.store(true, Ordering::SeqCst);
        let service = fixture.service_v2.clone();
        let actor = if supervisory {
            fixture.supervisor.clone()
        } else {
            fixture.reviewer_a.clone()
        };
        let list = tokio::spawn(async move {
            if supervisory {
                service
                    .supervisory_review_tasks(
                        &actor,
                        Some("staff"),
                        "human-bearer",
                        Some("review"),
                        None,
                        None,
                        10,
                    )
                    .await
                    .map(|page| serde_json::to_value(page).unwrap())
            } else {
                service
                    .review_tasks_with_ownership(
                        &actor,
                        Some("staff"),
                        "human-bearer",
                        Some("review"),
                        Some(registry_casework_core::ReviewTaskOwnership::Unclaimed),
                        None,
                        10,
                    )
                    .await
                    .map(|page| serde_json::to_value(page).unwrap())
            }
        });
        fixture.source_read_started.notified().await;
        fixture
            .database
            .execute(
                "UPDATE casework_review_tasks SET queue_id='intake' WHERE request_id=$1",
                &[&created.accepted.request_id],
            )
            .await
            .expect("move the task while its source read is pending");
        fixture.source_read_continue.notify_one();
        assert_eq!(
            list.await.expect("list task joins").expect("current list"),
            json!({"items": [], "status": "complete"}),
            "membership in both queues does not release a moved row from the old queue"
        );
    }
    let destination = fixture
        .service_v2
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("intake"),
            None,
            None,
            10,
        )
        .await
        .expect("discover work in its current queue");
    assert_eq!(destination.items.len(), 1);
    assert_eq!(destination.items[0].queue, "intake");

    let mut policy = project("2");
    current_source(&mut policy);
    policy.review_policies[0].stages[0].required_approvals = 3;
    policy.inbox = InboxPolicy {
        default_page_size: 1,
        maximum_candidate_scan: 2,
        maximum_source_reads: 2,
        maximum_concurrent_source_reads: 1,
        page_deadline_milliseconds: 5_000,
    };
    policy.check().expect("bounded queue race policy");
    let service = CaseworkService::new(
        fixture.store.clone(),
        policy,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::clone(&fixture.source_read_blocked),
            read_started: Arc::clone(&fixture.source_read_started),
            read_continue: Arc::clone(&fixture.source_read_continue),
            advanced: Arc::clone(&fixture.source_advanced),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("bounded queue race service");
    let mut input = request("record-bounded-queue-race", "bounded-queue-race");
    input.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-bounded-queue-race".to_owned(),
        },
    };
    let request_id = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, input),
            "create-bounded-queue-race",
        )
        .await
        .unwrap()
        .accepted
        .request_id;
    let tasks = fixture
        .database
        .query(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY created_at,task_id",
            &[&request_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get::<_, Uuid>(0))
        .collect::<Vec<_>>();
    assert_eq!(tasks.len(), 3);

    for queue in [Some("review"), None] {
        fixture
            .database
            .execute(
                "UPDATE casework_review_tasks SET queue_id='review' WHERE request_id=$1",
                &[&request_id],
            )
            .await
            .unwrap();
        fixture.source_read_blocked.store(true, Ordering::SeqCst);
        let pending_service = service.clone();
        let actor = fixture.supervisor.clone();
        let pending = tokio::spawn(async move {
            pending_service
                .supervisory_review_tasks(
                    &actor,
                    Some("staff"),
                    "human-bearer",
                    queue,
                    Some(request_id),
                    None,
                    1,
                )
                .await
        });
        fixture.source_read_started.notified().await;
        fixture
            .database
            .execute(
                "UPDATE casework_review_tasks SET queue_id='intake' WHERE request_id=$1",
                &[&request_id],
            )
            .await
            .expect("move every candidate during the first source read");
        fixture.source_read_continue.notify_one();
        let mut page = pending.await.unwrap().unwrap();
        if queue.is_some() {
            assert_eq!(
                serde_json::to_value(page).unwrap(),
                json!({"items": [], "status": "complete"}),
                "an exact lookup outside its selected queue has no unusable checkpoint"
            );
            continue;
        }

        // Without a queue filter, the destination remains in scope. Every
        // moved task must still be discoverable through valid continuations.
        for (index, task_id) in tasks.iter().enumerate() {
            let mut expected = json!({
                "items": [{
                    "taskId": task_id,
                    "requestId": request_id,
                    "queue": "intake",
                    "revision": 1,
                    "state": "open",
                    "staffingDiagnostic": "insufficient-distinct-approvers"
                }],
                "status": "complete"
            });
            if index + 1 < tasks.len() {
                expected["nextCursor"] = json!(task_id);
                // One request observation covers both checked slots, so this page is complete.
            }
            assert_eq!(serde_json::to_value(&page).unwrap(), expected);
            if let Some(cursor) = page.next_cursor {
                page = service
                    .supervisory_review_tasks(
                        &fixture.supervisor,
                        Some("staff"),
                        "human-bearer",
                        None,
                        Some(request_id),
                        Some(cursor),
                        1,
                    )
                    .await
                    .expect("the request-wide continuation remains usable");
            }
        }
    }

    for moved_slot in [0, 1] {
        let moved = tasks[moved_slot];
        for (queue, destination_served) in [(Some("review"), true), (None, true), (None, false)] {
            if destination_served {
                fixture
                    .database
                    .batch_execute(
                        "INSERT INTO casework_queue_service(queue_id,team_id,revision)
                         VALUES('intake','review-team',1) ON CONFLICT DO NOTHING",
                    )
                    .await
                    .unwrap();
            } else {
                fixture
                    .database
                    .batch_execute("DELETE FROM casework_queue_service WHERE queue_id='intake'")
                    .await
                    .unwrap();
            }
            fixture
                .database
                .execute(
                    "UPDATE casework_review_tasks SET queue_id='review' WHERE request_id=$1",
                    &[&request_id],
                )
                .await
                .unwrap();
            fixture.source_read_blocked.store(true, Ordering::SeqCst);
            let pending_service = service.clone();
            let actor = fixture.supervisor.clone();
            let pending = tokio::spawn(async move {
                pending_service
                    .supervisory_review_tasks(
                        &actor,
                        Some("staff"),
                        "human-bearer",
                        queue,
                        Some(request_id),
                        None,
                        1,
                    )
                    .await
            });
            fixture.source_read_started.notified().await;
            fixture
                .database
                .execute(
                    "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
                    &[&moved],
                )
                .await
                .expect("move only the selected candidate during its source read");
            fixture.source_read_continue.notify_one();
            let result = pending.await.unwrap();
            // All slots share one current observation. A moved slot is skipped
            // without exhausting the source budget for the remaining slots.
            let mut page = result.expect("retain matching work with a usable continuation");
            let expected_tasks = tasks
                .iter()
                .copied()
                .filter(|task_id| (queue.is_none() && destination_served) || *task_id != moved)
                .collect::<Vec<_>>();
            for (index, task_id) in expected_tasks.iter().enumerate() {
                let mut expected = json!({
                    "items": [{
                        "taskId": task_id,
                        "requestId": request_id,
                        "queue": if *task_id == moved { "intake" } else { "review" },
                        "revision": 1,
                        "state": "open",
                        "staffingDiagnostic": "insufficient-distinct-approvers"
                    }],
                    "status": "complete"
                });
                if index + 1 < expected_tasks.len() {
                    expected["nextCursor"] = json!(task_id);
                    if queue.is_some() || !destination_served {
                        expected["status"] = json!("budget-exhausted");
                    }
                }
                assert_eq!(
                    serde_json::to_value(&page).unwrap(),
                    expected,
                    "partial move of slot {moved_slot}, queue {queue:?}, destination served {destination_served}"
                );
                if let Some(cursor) = page.next_cursor {
                    page = service
                        .supervisory_review_tasks(
                            &fixture.supervisor,
                            Some("staff"),
                            "human-bearer",
                            queue,
                            Some(request_id),
                            Some(cursor),
                            1,
                        )
                        .await
                        .expect("matching work beyond the source budget remains reachable");
                }
            }
        }
    }
}

#[tokio::test]
async fn review_task_cursor_rechecks_scope_after_source_io() {
    for supervisory in [false, true] {
        for change in ["membership", "queue", "retention"] {
            let fixture = fixture().await;
            let mut source_request = request("record-cursor-race", "producer-ref-cursor-race");
            source_request.context = ReviewContext::CurrentSource {
                binding: SourceContextBinding {
                    reference: "registry:record:record-cursor-race".to_owned(),
                },
            };
            let created = fixture
                .service_v2
                .create_review_request(
                    &fixture.producer,
                    bind_request(&fixture.service_v2, source_request.clone()),
                    "create-cursor-race",
                )
                .await
                .expect("create source-context cursor anchor");
            let anchor = task_id(&fixture, created.accepted.request_id, 0).await;
            let mut following = request("record-cursor-following", "producer-ref-cursor-following");
            following.context = ReviewContext::CurrentSource {
                binding: SourceContextBinding {
                    reference: "registry:record:record-cursor-following".to_owned(),
                },
            };
            fixture
                .service_v2
                .create_review_request(
                    &fixture.producer,
                    bind_request(&fixture.service_v2, following),
                    "create-cursor-following",
                )
                .await
                .expect("create a task after the anchor");
            fixture
                .database
                .batch_execute(
                    "INSERT INTO casework_queue_service(queue_id,team_id,revision)
                     VALUES('intake','review-team',1)",
                )
                .await
                .expect("the same team serves both queues");
            if change == "retention" {
                fixture
                    .service_v2
                    .cancel_review_request(
                        &fixture.producer,
                        created.accepted.request_id,
                        ReviewCancelRequest {
                            subject: source_request.subject,
                            reason: "Settle the retained cursor fixture".to_owned(),
                        },
                        "cancel-cursor-race",
                    )
                    .await
                    .expect("a terminal anchor remains valid within retention");
            }
            let actor = if supervisory {
                fixture.supervisor.clone()
            } else {
                fixture.reviewer_a.clone()
            };
            let service = fixture.service_v2.clone();
            let reader = actor.clone();
            fixture.source_read_blocked.store(true, Ordering::SeqCst);
            let list = tokio::spawn(async move {
                if supervisory {
                    service
                        .supervisory_review_tasks(
                            &reader,
                            Some("staff"),
                            "human-bearer",
                            Some("review"),
                            None,
                            Some(anchor),
                            10,
                        )
                        .await
                        .map(|page| page.items.len())
                } else {
                    service
                        .review_tasks(
                            &reader,
                            Some("staff"),
                            "human-bearer",
                            Some("review"),
                            Some(anchor),
                            10,
                        )
                        .await
                        .map(|page| page.items.len())
                }
            });
            fixture.source_read_started.notified().await;
            match change {
                "membership" => {
                    set_review_membership(
                        &fixture,
                        &actor,
                        if supervisory { "supervisor" } else { "staff" },
                        false,
                    )
                    .await;
                }
                "queue" => {
                    fixture
                        .database
                        .execute(
                            "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
                            &[&anchor],
                        )
                        .await
                        .expect("move only the cursor anchor during source I/O");
                }
                "retention" => {
                    fixture
                        .database
                        .execute(
                            "UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',
                             result_available_until=now()-interval '1 day' WHERE request_id=$1",
                            &[&created.accepted.request_id],
                        )
                        .await
                        .expect("expire only the cursor anchor during source I/O");
                }
                _ => unreachable!(),
            }
            fixture.source_read_continue.notify_one();
            assert!(
                matches!(
                    list.await.expect("cursor request joins"),
                    Err(ReviewRuntimeError::ResultExpired)
                ),
                "cursor authority changed during source I/O: {change}, supervisory={supervisory}"
            );
        }
    }
}

#[tokio::test]
async fn source_history_and_clocks_recheck_membership_after_source_io() {
    let fixture = fixture().await;
    let mut source_request = request("record-source-race", "producer-ref-source-race");
    source_request.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-source-race".to_owned(),
        },
    };
    let created = fixture
        .service_v2
        .create_review_request(
            &fixture.producer,
            bind_request(&fixture.service_v2, source_request),
            "create-source-race",
        )
        .await
        .expect("create source-context review");

    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let service = fixture.service_v2.clone();
    let reviewer = fixture.reviewer_a.clone();
    let request_id = created.accepted.request_id;
    let history = tokio::spawn(async move {
        service
            .review_history(
                &reviewer,
                request_id,
                Some("staff"),
                "human-bearer",
                None,
                10,
            )
            .await
    });
    fixture.source_read_started.notified().await;
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    fixture.source_read_continue.notify_one();
    assert!(matches!(
        history.await.expect("history task joins"),
        Err(ReviewRuntimeError::NotFound)
    ));

    set_review_membership(&fixture, &fixture.reviewer_a, "staff", true).await;
    fixture.source_read_blocked.store(true, Ordering::SeqCst);
    let service = fixture.service_v2.clone();
    let reviewer = fixture.reviewer_a.clone();
    let clocks = tokio::spawn(async move {
        service
            .review_clocks(&reviewer, request_id, Some("staff"), "human-bearer")
            .await
    });
    fixture.source_read_started.notified().await;
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    fixture.source_read_continue.notify_one();
    assert!(matches!(
        clocks.await.expect("clock task joins"),
        Err(ReviewRuntimeError::NotFound)
    ));
}

#[tokio::test]
async fn review_task_pagination_rejects_a_cursor_removed_by_retention() {
    let fixture = fixture().await;
    for (subject, key) in [
        ("record-page-one", "create-page-one"),
        ("record-page-two", "create-page-two"),
    ] {
        fixture
            .service_v1
            .create_review_request(&fixture.producer, request(subject, key), key)
            .await
            .expect("create paged review");
    }
    let first = fixture
        .service_v1
        .review_tasks(&fixture.reviewer_a, None, "", Some("review"), None, 1)
        .await
        .expect("read first task page");
    let cursor = first.next_cursor.expect("first page has a cursor");
    fixture
        .database
        .execute(
            "DELETE FROM casework_review_tasks WHERE task_id=$1",
            &[&cursor],
        )
        .await
        .expect("simulate retention removing the cursor task");
    assert!(matches!(
        fixture
            .service_v1
            .review_tasks(
                &fixture.reviewer_a,
                None,
                "",
                Some("review"),
                Some(cursor),
                10,
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}

#[tokio::test]
async fn review_task_pagination_rejects_a_cursor_outside_the_selected_scope() {
    let fixture = fixture().await;
    for (subject, key) in [
        ("record-scope-one", "create-scope-one"),
        ("record-scope-two", "create-scope-two"),
    ] {
        fixture
            .service_v1
            .create_review_request(&fixture.producer, request(subject, key), key)
            .await
            .expect("create scoped review");
    }
    let tasks = fixture
        .service_v1
        .review_tasks(&fixture.reviewer_a, None, "", Some("review"), None, 10)
        .await
        .expect("read the full task page");
    let older = tasks.items[0].task_id;
    let newer = tasks.items[1].task_id;

    // A cursor naming a task outside the selected queue must not become the
    // page anchor: accepting it would silently skip every visible task that
    // sorts before the unrelated cursor.
    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
            &[&newer],
        )
        .await
        .expect("move the cursor task outside the selected queue");
    assert!(matches!(
        fixture
            .service_v1
            .review_tasks(
                &fixture.reviewer_a,
                None,
                "",
                Some("review"),
                Some(newer),
                10
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));

    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='review' WHERE task_id=$1",
            &[&newer],
        )
        .await
        .expect("restore the task to the selected queue");
    let page = fixture
        .service_v1
        .review_tasks(
            &fixture.reviewer_a,
            None,
            "",
            Some("review"),
            Some(older),
            10,
        )
        .await
        .expect("an in-scope cursor still pages");
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].task_id, newer);
}

#[tokio::test]
async fn review_history_rejects_an_unknown_cursor_instead_of_truncating_the_page() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-history-cursor", "producer-ref-history-cursor"),
            "create-history-cursor",
        )
        .await
        .expect("create review with history");

    assert!(matches!(
        fixture
            .service_v1
            .review_history(
                &fixture.producer,
                created.accepted.request_id,
                None,
                "producer-token",
                Some(Uuid::new_v4()),
                10,
            )
            .await,
        Err(ReviewRuntimeError::ResultExpired)
    ));
}

#[tokio::test]
async fn request_clock_completes_for_changes_requested_and_later_request_gets_fresh_budget() {
    let fixture = fixture().await;
    let first = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-clock", "producer-ref-clock-1"),
            "create-clock-1",
        )
        .await
        .expect("create first clock round");
    let initial = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read initial review clocks");
    assert_eq!(initial.len(), 1);
    assert_eq!(initial[0].request_id, first.accepted.request_id);
    assert_eq!(initial[0].state, ReviewClockState::Running);
    let occurrence_id = initial[0].clock_occurrence_id;
    let anchor = initial[0].anchor_at;

    let task = task_id(&fixture, first.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim-clock")
        .await
        .expect("claim first clock round");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::ChangesRequested {
                    outcome: "needs-correction".to_owned(),
                    public_reason: Some("Correct the submitted record.".to_owned()),
                    reason: Some("Please correct the record".to_owned()),
                    result: Some(json!({"correction":"Update the legal name"})),
                },
            },
            None,
            "",
            2,
            "changes-clock",
        )
        .await
        .expect("request changes for first round");
    // The reviewer's own receipt reads the stored decision word back.
    let receipt = fixture
        .service_v1
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("read the changes-requested decision back")
        .decision_receipt
        .expect("retained changes-requested receipt");
    assert_eq!(
        receipt.decision,
        registry_casework_core::ReviewDecisionType::ChangesRequested
    );
    assert_eq!(
        serde_json::to_value(&receipt).unwrap()["decision"],
        json!("changes-requested")
    );
    let prior_clocks = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read completed request clock");
    assert_eq!(prior_clocks[0].state, ReviewClockState::Completed);
    assert_eq!(prior_clocks[0].clock_occurrence_id, occurrence_id);
    assert_terminal_atomic(&fixture, first.accepted.request_id, 1).await;

    let mut next_request = request("record-clock", "producer-ref-clock-2");
    next_request.subject.version = "2".to_owned();
    next_request.subject.digest = ContentDigest::for_bytes(b"record-clock-v2");
    let second = fixture
        .service_v1
        .create_review_request(&fixture.producer, next_request, "create-clock-2")
        .await
        .expect("create corrected clock round");
    let successor = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            second.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read successor request clock");
    assert_eq!(successor.len(), 1);
    assert_eq!(successor[0].request_id, second.accepted.request_id);
    assert_eq!(successor[0].state, ReviewClockState::Running);
    assert_ne!(successor[0].clock_occurrence_id, occurrence_id);
    assert!(successor[0].anchor_at > anchor);
    assert!(successor[0].due_at >= initial[0].due_at);
}

#[tokio::test]
async fn subject_clock_restart_pins_the_policy_that_computed_the_new_deadline() {
    let fixture = fixture().await;
    let mut revised = project("2");
    if let ClockPolicy::Subject { after, .. } = &mut revised.clocks[0] {
        *after = registry_casework_core::ElapsedDuration::Hours(2);
    }
    revised.check().expect("revised clock project");
    let revised_service = CaseworkService::new(
        fixture.store.clone(),
        revised,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("revised clock service");

    let first = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-clock-pin", "producer-ref-clock-pin-1"),
            "create-clock-pin-1",
        )
        .await
        .expect("create first clock round");
    let initial = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read initial review clocks");
    assert_eq!(initial.len(), 1);
    let pinned_before = initial[0].policy_digest.clone();

    let task = task_id(&fixture, first.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(&fixture.reviewer_a, task, None, "", 1, "claim-clock-pin")
        .await
        .expect("claim first clock round");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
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
            "approve-clock-pin",
        )
        .await
        .expect("approve first clock round");
    let follow_on = task_id(&fixture, first.accepted.request_id, 1).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_b,
            follow_on,
            None,
            "",
            1,
            "claim-clock-pin-2",
        )
        .await
        .expect("claim follow-on clock round");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_b,
            follow_on,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "approve-clock-pin-2",
        )
        .await
        .expect("approve follow-on clock round");
    let settled = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read settled subject clock");
    assert_eq!(settled[0].state, ReviewClockState::Completed);

    let mut next_request = request("record-clock-pin", "producer-ref-clock-pin-2");
    next_request.subject.version = "2".to_owned();
    next_request.subject.digest = ContentDigest::for_bytes(b"record-clock-pin-v2");
    let second = revised_service
        .create_review_request(
            &fixture.producer,
            bind_request(&revised_service, next_request),
            "create-clock-pin-2",
        )
        .await
        .expect("create second clock round");
    let restarted = revised_service
        .review_clocks(
            &fixture.producer,
            second.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read restarted subject clock");
    assert_eq!(restarted.len(), 1);
    assert_eq!(restarted[0].state, ReviewClockState::Running);

    // A fresh subject under the revised policy pins that policy's digest at
    // insert; the restarted occurrence must carry the same pin, because its
    // fresh deadline was computed from the revised definition. A stale pin
    // would claim the retired policy governed a deadline it never computed.
    let fresh = revised_service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &revised_service,
                request("record-clock-pin-fresh", "producer-ref-clock-pin-fresh"),
            ),
            "create-clock-pin-fresh",
        )
        .await
        .expect("create fresh clock subject");
    let fresh_clocks = revised_service
        .review_clocks(
            &fixture.producer,
            fresh.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read fresh subject clocks");
    assert_eq!(fresh_clocks.len(), 1);
    assert_eq!(
        restarted[0].policy_digest, fresh_clocks[0].policy_digest,
        "the restarted clock must pin the policy that computed its deadline"
    );
    assert_ne!(restarted[0].policy_digest, pinned_before);
}

#[tokio::test]
async fn subject_clock_restarts_for_a_new_round_after_a_terminal_settlement() {
    let fixture = fixture().await;
    let first = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-terminal-clock", "producer-ref-terminal-1"),
            "create-terminal-clock-1",
        )
        .await
        .expect("create first clock round");
    let initial = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read initial review clocks");
    assert_eq!(initial.len(), 1);
    let occurrence_id = initial[0].clock_occurrence_id;

    let task = task_id(&fixture, first.accepted.request_id, 0).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-terminal-clock",
        )
        .await
        .expect("claim first clock round");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_a,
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
            "approve-terminal-clock",
        )
        .await
        .expect("approve first clock round");
    let follow_on = task_id(&fixture, first.accepted.request_id, 1).await;
    fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_b,
            follow_on,
            None,
            "",
            1,
            "claim-terminal-clock-2",
        )
        .await
        .expect("claim follow-on clock round");
    fixture
        .service_v1
        .decide_review_task(
            &fixture.reviewer_b,
            follow_on,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "approve-terminal-clock-2",
        )
        .await
        .expect("approve follow-on clock round");
    let settled = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            first.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read settled subject clock");
    assert_eq!(settled[0].state, ReviewClockState::Completed);

    let mut next_request = request("record-terminal-clock", "producer-ref-terminal-2");
    next_request.subject.version = "2".to_owned();
    next_request.subject.digest = ContentDigest::for_bytes(b"record-terminal-clock-v2");
    let second = fixture
        .service_v1
        .create_review_request(&fixture.producer, next_request, "create-terminal-clock-2")
        .await
        .expect("create second clock round");
    let restarted = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            second.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read restarted subject clock");
    assert_eq!(restarted.len(), 1);
    assert_eq!(restarted[0].request_id, second.accepted.request_id);
    assert_eq!(restarted[0].state, ReviewClockState::Running);
    assert_ne!(restarted[0].clock_occurrence_id, occurrence_id);
}

#[tokio::test]
async fn subject_clocks_are_independent_across_concurrent_review_policies() {
    let fixture = fixture().await;
    let answer_service = CaseworkService::new(
        fixture.store.clone(),
        answer_project(false),
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("answer service");
    let correction = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("shared-clock-subject", "shared-clock-correction"),
            "create-shared-clock-correction",
        )
        .await
        .expect("create correction review");
    let mut answer_request = request("shared-clock-subject", "shared-clock-answer");
    answer_request.policy = answer_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let answer = answer_service
        .create_review_request(
            &fixture.producer,
            answer_request,
            "create-shared-clock-answer",
        )
        .await
        .expect("create concurrent answer review");

    let correction_clocks = fixture
        .service_v1
        .review_clocks(
            &fixture.producer,
            correction.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read correction clock");
    let answer_clocks = answer_service
        .review_clocks(
            &fixture.producer,
            answer.accepted.request_id,
            None,
            "producer-token",
        )
        .await
        .expect("read answer clock");
    assert_eq!(correction_clocks.len(), 1);
    assert_eq!(answer_clocks.len(), 1);
    assert_ne!(
        correction_clocks[0].clock_occurrence_id, answer_clocks[0].clock_occurrence_id,
        "different review policies must not rebind one subject occurrence"
    );
    assert_eq!(
        correction_clocks[0].request_id,
        correction.accepted.request_id
    );
    assert_eq!(answer_clocks[0].request_id, answer.accepted.request_id);

    let keys = fixture
        .database
        .query(
            "SELECT correlation_key FROM casework_review_clock_occurrences
             WHERE subject_id='shared-clock-subject' AND scope='subject'
             ORDER BY correlation_key",
            &[],
        )
        .await
        .expect("read subject clock identities")
        .into_iter()
        .map(|row| row.get::<_, String>(0))
        .collect::<Vec<_>>();
    assert_eq!(
        keys,
        vec![
            format!(
                "review-policy:registry-answer:{}",
                answer.accepted.request_id
            ),
            format!(
                "review-policy:registry-correction:{}",
                correction.accepted.request_id
            ),
        ]
    );
}

#[tokio::test]
async fn review_activity_clock_recovers_after_holiday_publication_and_applies_effects_once() {
    let fixture = fixture().await;
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
            &[],
        )
        .await
        .expect("serve overdue review queue");
    let project = activity_clock_project();
    project.check().expect("activity clock project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("activity clock service");
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &service,
                request("record-activity-clock", "producer-ref-activity-clock"),
            ),
            "create-activity-clock",
        )
        .await
        .expect("create activity-clock review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-activity-clock",
        )
        .await
        .expect("claim activity-clock task");
    let occurrence = fixture
        .database
        .query_one(
            "SELECT clock_occurrence_id,state
             FROM casework_review_clock_occurrences WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("activity clock occurrence");
    let occurrence_id: Uuid = occurrence.get(0);
    assert_eq!(occurrence.get::<_, String>(1), "source-facts-missing");
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET anchor_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
             WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("place unresolved activity clock in the past");

    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("defer review clock with unavailable holiday facts"),
        0
    );
    assert!(fixture
        .database
        .query_one(
            "SELECT next_action_at>transaction_timestamp()
             FROM casework_review_clock_occurrences WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("deferred review clock retry")
        .get::<_, bool>(0));
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("immediate missing-facts retry is backed off"),
        0
    );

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
             SET next_action_at='2020-01-06T09:00:00Z'
             WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("make the deferred clock eligible after holiday publication");
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("process recovered review clock"),
        2
    );

    let task_row = fixture
        .database
        .query_one(
            "SELECT queue_id,state,holder_issuer,revision
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("reassigned review task");
    assert_eq!(task_row.get::<_, String>(0), "overdue-review");
    assert_eq!(task_row.get::<_, String>(1), "open");
    assert_eq!(task_row.get::<_, Option<String>>(2), None);
    assert_eq!(task_row.get::<_, i64>(3), 3);
    let clock_row = fixture
        .database
        .query_one(
            "SELECT state,next_action_at,holiday_document->>'revision'
             FROM casework_review_clock_occurrences WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("processed review clock occurrence");
    assert_eq!(clock_row.get::<_, String>(0), "running");
    assert_eq!(clock_row.get::<_, Option<chrono::DateTime<Utc>>>(1), None);
    assert_eq!(clock_row.get::<_, String>(2), "1");
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_clock_effects
                 WHERE clock_occurrence_id=$1",
                &[&occurrence_id],
            )
            .await
            .expect("count review clock effects")
            .get::<_, i64>(0),
        2
    );
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_history
                 WHERE request_id=$1 AND kind IN ('clock-reminder','clock-step-applied')",
                &[&created.accepted.request_id],
            )
            .await
            .expect("count review clock history")
            .get::<_, i64>(0),
        2
    );
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("repeat review clock pass"),
        0
    );
}

#[tokio::test]
async fn review_clock_reassignment_to_an_unserved_queue_defers_until_the_queue_is_served() {
    let fixture = fixture().await;
    let project = activity_clock_project();
    project.check().expect("activity clock project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("activity clock service");
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &service,
                request("record-unserved-queue", "producer-ref-unserved-queue"),
            ),
            "create-unserved-queue",
        )
        .await
        .expect("create unserved-queue review");
    let request_id = created.accepted.request_id;
    let task = task_id(&fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-unserved-queue",
        )
        .await
        .expect("claim unserved-queue task");
    let occurrence_id: Uuid = fixture
        .database
        .query_one(
            "SELECT clock_occurrence_id FROM casework_review_clock_occurrences WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("activity clock occurrence")
        .get(0);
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
             WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("make the unserved-queue clock due");

    // The reminder still applies, but the reassignment step cannot: no team
    // serves the target queue, so applying it would drop the task out of
    // every review inbox and record the effect as applied with no retry.
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("process review clock with unserved target queue"),
        1
    );
    let deferred_task = fixture
        .database
        .query_one(
            "SELECT queue_id,state,holder_issuer,holder_subject,revision
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("read deferred review task");
    assert_eq!(deferred_task.get::<_, String>(0), "review");
    assert_eq!(deferred_task.get::<_, String>(1), "claimed");
    assert_eq!(
        deferred_task.get::<_, Option<String>>(2).as_deref(),
        Some(fixture.reviewer_a.principal.issuer.as_str())
    );
    assert_eq!(
        deferred_task.get::<_, Option<String>>(3).as_deref(),
        Some(fixture.reviewer_a.principal.subject.as_str())
    );
    assert_eq!(deferred_task.get::<_, i64>(4), 2);
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_clock_effects
                 WHERE clock_occurrence_id=$1 AND effect_kind='step'",
                &[&occurrence_id],
            )
            .await
            .expect("count deferred review clock steps")
            .get::<_, i64>(0),
        0
    );
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_history
                 WHERE request_id=$1 AND kind='clock-step-applied'",
                &[&request_id],
            )
            .await
            .expect("count deferred review clock step history")
            .get::<_, i64>(0),
        0
    );
    assert!(fixture
        .database
        .query_one(
            "SELECT next_action_at>transaction_timestamp()
             FROM casework_review_clock_occurrences WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("deferred unserved-queue retry")
        .get::<_, bool>(0));
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("immediate unserved-queue retry is backed off"),
        0
    );

    // Once a team serves the target queue again, the deferred step applies.
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
            &[],
        )
        .await
        .expect("serve overdue review queue");
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET next_action_at='2020-01-06T09:00:00Z'
             WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("make the deferred unserved-queue clock due again");
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("apply the deferred reassignment"),
        1
    );
    let reassigned_task = fixture
        .database
        .query_one(
            "SELECT queue_id,state,holder_issuer,revision
             FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("reread reassigned review task");
    assert_eq!(reassigned_task.get::<_, String>(0), "overdue-review");
    assert_eq!(reassigned_task.get::<_, String>(1), "open");
    assert_eq!(reassigned_task.get::<_, Option<String>>(2), None);
    assert_eq!(reassigned_task.get::<_, i64>(3), 3);
    assert_eq!(
        fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_clock_effects
                 WHERE clock_occurrence_id=$1",
                &[&occurrence_id],
            )
            .await
            .expect("count review clock effects after retry")
            .get::<_, i64>(0),
        2
    );
    assert!(fixture
        .database
        .query_one(
            "SELECT next_action_at IS NULL
             FROM casework_review_clock_occurrences WHERE clock_occurrence_id=$1",
            &[&occurrence_id],
        )
        .await
        .expect("completed review clock occurrence")
        .get::<_, bool>(0));
}

#[tokio::test]
async fn source_review_clock_defers_effects_until_the_frozen_binding_is_current() {
    let fixture = fixture().await;
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
            &[],
        )
        .await
        .expect("serve overdue review queue");
    let mut project = activity_clock_project();
    current_source(&mut project);
    project.check().expect("source activity clock project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::new(AtomicBool::new(false)),
            read_started: Arc::new(Notify::new()),
            read_continue: Arc::new(Notify::new()),
            advanced: Arc::new(AtomicBool::new(false)),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("source activity clock service");
    let mut create = request("record-source-activity-clock", "source-clock-reference");
    create.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "breg:registry:record:record-source-activity-clock:1".to_owned(),
        },
    };
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, create),
            "create-source-activity-clock",
        )
        .await
        .expect("create source activity-clock review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            Some("staff"),
            "human-bearer",
            1,
            "claim-source-activity-clock",
        )
        .await
        .expect("claim source activity-clock task");
    service
        .create_holiday_revision(
            &actor("admin", CaseworkActsAs::Administrator, "administrator"),
            &HolidaySetDocument {
                holiday_set: "office-holidays".to_owned(),
                revision: 1,
                dates: Vec::new(),
            },
            "publish-source-clock-holidays",
        )
        .await
        .expect("publish source clock holiday revision");
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET anchor_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("place source activity clock in the past");

    fixture.source_revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("defer stale source review clock"),
        0
    );
    let deferred_effects: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_clock_effects e
              JOIN casework_review_clock_occurrences c USING(clock_occurrence_id)
             WHERE c.task_id=$1",
            &[&task],
        )
        .await
        .expect("count deferred source clock effects")
        .get(0);
    assert_eq!(deferred_effects, 0);

    fixture.source_revoked.store(false, Ordering::SeqCst);

    *fixture.source_state.lock().expect("source state lock") = false;
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET next_action_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("make deferred source activity clock due");
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("defer inactive source review clock"),
        0
    );

    *fixture.source_state.lock().expect("source state lock") = true;
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET next_action_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("make current source activity clock due");
    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("apply current source review clock"),
        2
    );
}

#[tokio::test]
async fn reviewable_source_context_keeps_the_review_clock_current() {
    let fixture = fixture().await;
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
            &[],
        )
        .await
        .expect("serve overdue review queue");
    let mut project = activity_clock_project();
    current_source(&mut project);
    project.check().expect("source activity clock project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&fixture.source_revoked),
            state: Arc::clone(&fixture.source_state),
            read_blocked: Arc::new(AtomicBool::new(false)),
            read_started: Arc::new(Notify::new()),
            read_continue: Arc::new(Notify::new()),
            advanced: Arc::new(AtomicBool::new(false)),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("source activity clock service");
    let mut create = request(
        "record-source-completed-clock",
        "source-completed-clock-reference",
    );
    create.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "breg:registry:record:record-source-completed-clock:1".to_owned(),
        },
    };
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, create),
            "create-source-completed-clock",
        )
        .await
        .expect("create source completed-clock review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            Some("staff"),
            "human-bearer",
            1,
            "claim-source-completed-clock",
        )
        .await
        .expect("claim source completed-clock task");
    service
        .create_holiday_revision(
            &actor("admin", CaseworkActsAs::Administrator, "administrator"),
            &HolidaySetDocument {
                holiday_set: "office-holidays".to_owned(),
                revision: 1,
                dates: Vec::new(),
            },
            "publish-source-completed-clock-holidays",
        )
        .await
        .expect("publish source completed-clock holiday revision");
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences
             SET anchor_at='2020-01-06T09:00:00Z',updated_at='2020-01-06T09:00:00Z'
             WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("place source activity clock in the past");
    *fixture.source_state.lock().expect("source state lock") = true;

    assert_eq!(
        service
            .process_due_review_clocks(100)
            .await
            .expect("apply completed-occurrence source review clock"),
        2
    );
    let applied_effects: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_clock_effects e
              JOIN casework_review_clock_occurrences c USING(clock_occurrence_id)
             WHERE c.task_id=$1",
            &[&task],
        )
        .await
        .expect("count applied source clock effects")
        .get(0);
    assert_eq!(applied_effects, 2, "reminder and reassignment both apply");
    // Every effect is applied, so the clock is finished instead of being
    // deferred for another thirty-second cycle.
    let deferred: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_clock_occurrences
             WHERE task_id=$1 AND next_action_at IS NOT NULL",
            &[&task],
        )
        .await
        .expect("check completed source clock deferral")
        .get(0);
    assert_eq!(deferred, 0);
}

#[tokio::test]
async fn later_stage_activity_clock_uses_the_current_requests_pinned_definition() {
    let fixture = fixture().await;
    fixture
        .database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('overdue-review','review-team',1)",
            &[],
        )
        .await
        .expect("serve overdue review queue");
    let mut stage_project = project("clock-stages");
    let stages = stage_project.review_policies.remove(0).stages;
    let mut old_project = activity_clock_project();
    old_project.review_policies[0].stages.clone_from(&stages);
    old_project.check().expect("old activity clock project");
    let old_service = CaseworkService::new(
        fixture.store.clone(),
        old_project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("old activity clock service");
    old_service
        .create_review_request(
            &fixture.producer,
            bind_request(
                &old_service,
                request("record-clock-definition", "old-clock-definition"),
            ),
            "create-old-clock-definition",
        )
        .await
        .expect("create old clock definition review");

    let mut current_project = activity_clock_project();
    current_project.project.version = "activity-clock-2".to_owned();
    current_project.review_policies[0].version = "activity-clock-2".to_owned();
    current_project.review_policies[0].stages = stages;
    let ClockPolicy::Stage { due_time, .. } = &mut current_project.clocks[0] else {
        panic!("activity clock fixture changed shape");
    };
    *due_time = "18:00".to_owned();
    current_project
        .check()
        .expect("current activity clock project");
    let current_service = CaseworkService::new(
        fixture.store.clone(),
        current_project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("current activity clock service");
    let mut current_request = request("record-clock-definition", "current-clock-definition");
    current_request.subject.version = "2".to_owned();
    current_request.subject.digest = ContentDigest::for_bytes(b"record-clock-definition-v2");
    let current = current_service
        .create_review_request(
            &fixture.producer,
            bind_request(&current_service, current_request),
            "create-current-clock-definition",
        )
        .await
        .expect("create current clock definition review");
    let first_task = task_id(&fixture, current.accepted.request_id, 0).await;
    current_service
        .claim_review_task(
            &fixture.reviewer_a,
            first_task,
            None,
            "",
            1,
            "claim-current-clock-definition",
        )
        .await
        .expect("claim current first stage");
    assert!(matches!(
        current_service
            .decide_review_task(
                &fixture.reviewer_a,
                first_task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                2,
                "advance-current-clock-definition",
            )
            .await,
        Ok(ReviewTransition::StageAdvanced { .. })
    ));
    let second_task = task_id(&fixture, current.accepted.request_id, 1).await;
    let due_time: String = fixture
        .database
        .query_one(
            "SELECT policy->'clock'->>'dueTime'
               FROM casework_review_clock_occurrences
              WHERE request_id=$1 AND task_id=$2",
            &[&current.accepted.request_id, &second_task],
        )
        .await
        .expect("current later-stage activity clock")
        .get(0);
    assert_eq!(due_time, "18:00");
}

#[tokio::test]
async fn review_task_coordination_preserves_exclusions_drafts_history_and_absence_cover() {
    let fixture = fixture().await;
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-coordination", "producer-ref-coordination"),
            "create-coordination",
        )
        .await
        .expect("create coordinated review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests SET context='{}'::jsonb WHERE request_id=$1",
            &[&created.accepted.request_id],
        )
        .await
        .expect("represent a valid live empty submitted snapshot");
    let listed = fixture
        .service_v1
        .review_tasks(&fixture.reviewer_a, None, "", Some("review"), None, 10)
        .await
        .expect("list review tasks");
    assert!(listed.items.iter().any(|item| item.task_id == task));
    assert_eq!(
        fixture
            .service_v1
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .expect("read submitted-context task")
            .task_id,
        task
    );
    let context = fixture
        .service_v1
        .review_task_context(&fixture.reviewer_a, task, None, "")
        .await
        .expect("read frozen submitted task context");
    assert_eq!(context.task_id, task);
    assert_eq!(context.request_id, created.accepted.request_id);
    assert_eq!(context.policy, created.accepted.policy);
    assert_eq!(context.requester_reference, "producer-ref-coordination");
    assert!(matches!(
        context.context,
        registry_casework_core::ReviewTaskContextData::Submitted { snapshot }
            if snapshot == json!({})
    ));

    let initiator = IssuerPrincipal {
        issuer: "https://issuer.test".to_owned(),
        subject: "initiator".to_owned(),
    };
    assert!(matches!(
        fixture
            .service_v1
            .assign_review_task(
                &fixture.supervisor,
                task,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: initiator,
                    reason: Some("nominate initiator".to_owned()),
                },
                "assign-initiator",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties
        ))
    ));
    let assigned = fixture
        .service_v1
        .assign_review_task(
            &fixture.supervisor,
            task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: Some("primary nomination".to_owned()),
            },
            "assign-reviewer-a",
        )
        .await
        .expect("assign review task");
    assert!(matches!(
        assigned.state,
        ReviewTaskState::Held { holder } if holder == fixture.reviewer_a.principal
    ));
    assert!(matches!(
        fixture
            .service_v1
            .delegate_review_task(
                &fixture.reviewer_a,
                task,
                None,
                "",
                assigned.revision,
                DelegateRequest {
                    delegate: IssuerPrincipal {
                        issuer: "https://issuer.test".to_owned(),
                        subject: "initiator".to_owned(),
                    },
                    reason: Some("excluded handoff".to_owned()),
                },
                "delegate-initiator",
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(
            FailedCheck::SeparationOfDuties
        ))
    ));
    let delegated = fixture
        .service_v1
        .delegate_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            assigned.revision,
            DelegateRequest {
                delegate: fixture.reviewer_b.principal.clone(),
                reason: Some("handoff".to_owned()),
            },
            "delegate-reviewer-b",
        )
        .await
        .expect("delegate review task");
    assert!(matches!(
        delegated.state,
        ReviewTaskState::Held { holder } if holder == fixture.reviewer_b.principal
    ));

    let draft = fixture
        .service_v1
        .save_review_task_draft(
            &fixture.reviewer_b,
            task,
            None,
            "",
            delegated.revision,
            ReviewTaskDraftInput {
                body: json!({"private": "working notes"}),
            },
            "save-private-draft",
        )
        .await
        .expect("save private draft");
    assert_eq!(draft.body, json!({"private": "working notes"}));
    let stored_draft = fixture
        .service_v1
        .review_task_draft(&fixture.reviewer_b, task, None, "")
        .await
        .expect("read private draft")
        .expect("draft exists");
    assert_eq!(stored_draft.task_id, draft.task_id);
    assert_eq!(stored_draft.author, draft.author);
    assert_eq!(stored_draft.body, draft.body);
    assert_eq!(stored_draft.revision, draft.revision);
    assert_eq!(
        stored_draft.updated_at.timestamp_micros(),
        draft.updated_at.timestamp_micros()
    );
    assert!(fixture
        .service_v1
        .review_task_draft(&fixture.reviewer_a, task, None, "")
        .await
        .expect("other reviewer draft lookup")
        .is_none());

    fixture
        .service_v1
        .add_review_note(
            &fixture.reviewer_b,
            created.accepted.request_id,
            None,
            "",
            ReviewNoteRequest {
                audience: ReviewHistoryAudience::Reviewers,
                note: "reviewer-only note".to_owned(),
            },
            "reviewer-note",
        )
        .await
        .expect("add reviewer note");
    fixture
        .service_v1
        .add_review_note(
            &fixture.producer,
            created.accepted.request_id,
            None,
            "producer-token",
            ReviewNoteRequest {
                audience: ReviewHistoryAudience::Requester,
                note: "requester-visible note".to_owned(),
            },
            "requester-note",
        )
        .await
        .expect("add requester note");
    let requester_history = fixture
        .service_v1
        .review_history(
            &fixture.producer,
            created.accepted.request_id,
            None,
            "producer-token",
            None,
            100,
        )
        .await
        .expect("requester history");
    let requester_history_json =
        serde_json::to_string(&requester_history.items).expect("history JSON");
    assert!(requester_history_json.contains("requester-visible note"));
    assert!(!requester_history_json.contains("reviewer-only note"));
    assert!(!requester_history_json.contains("working notes"));

    let covered = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request("record-covered", "producer-ref-covered"),
            "create-covered",
        )
        .await
        .expect("create covered review");
    let covered_task = task_id(&fixture, covered.accepted.request_id, 0).await;
    let absence_id = Uuid::new_v4();
    fixture
        .database
        .execute(
            "INSERT INTO casework_absences(
                absence_id,person_issuer,person_subject,starts_at,ends_at,
                cover_issuer,cover_subject,revision)
             VALUES($1,$2,$3,$4,$5,$6,$7,1)",
            &[
                &absence_id,
                &fixture.reviewer_b.principal.issuer,
                &fixture.reviewer_b.principal.subject,
                &(Utc::now() - TimeDelta::hours(1)),
                &(Utc::now() + TimeDelta::hours(1)),
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("record active absence");
    let assigned_cover = fixture
        .service_v1
        .assign_review_task(
            &fixture.supervisor,
            covered_task,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_b.principal.clone(),
                reason: Some("absence cover".to_owned()),
            },
            "assign-covered-review",
        )
        .await
        .expect("assign through active absence");
    assert!(matches!(
        assigned_cover.state,
        ReviewTaskState::Held { holder } if holder == fixture.reviewer_a.principal
    ));
    let assignment_kind: String = fixture
        .database
        .query_one(
            "SELECT assignment_kind FROM casework_review_tasks WHERE task_id=$1",
            &[&covered_task],
        )
        .await
        .expect("covered task assignment")
        .get(0);
    assert_eq!(assignment_kind, "absence-cover");
    fixture
        .database
        .execute(
            "DELETE FROM casework_absences WHERE absence_id=$1",
            &[&absence_id],
        )
        .await
        .expect("end active absence");
    assert_eq!(
        fixture
            .service_v1
            .reconcile_review_absences(100)
            .await
            .expect("reconcile ended absence"),
        1
    );
    let restored = fixture
        .database
        .query_one(
            "SELECT holder_subject,assignment_kind FROM casework_review_tasks WHERE task_id=$1",
            &[&covered_task],
        )
        .await
        .expect("restored assignment");
    assert_eq!(restored.get::<_, String>(0), "reviewer-b");
    assert_eq!(restored.get::<_, String>(1), "nomination");
    let stale_scan_time = Utc::now() - TimeDelta::days(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_tasks SET updated_at=$2 WHERE task_id=$1",
            &[&covered_task, &stale_scan_time],
        )
        .await
        .expect("make unchanged assignment the oldest scan candidate");
    assert_eq!(
        fixture
            .service_v1
            .reconcile_review_absences(100)
            .await
            .expect("rotate unchanged absence candidate"),
        0
    );
    let rotated_at: chrono::DateTime<Utc> = fixture
        .database
        .query_one(
            "SELECT updated_at FROM casework_review_tasks WHERE task_id=$1",
            &[&covered_task],
        )
        .await
        .expect("read rotated absence candidate")
        .get(0);
    assert!(rotated_at > stale_scan_time);
}

#[tokio::test]
async fn an_initiator_is_refused_by_name_and_is_only_recorded_from_a_trusted_issuer() {
    let fixture = fixture().await;

    // A person recorded as the initiator after they claimed is still refused
    // at decision time, with the initiator-specific error.
    let created = fixture
        .service_v1
        .create_review_request(
            &fixture.producer,
            request(
                "record-initiator-decision",
                "producer-ref-initiator-decision",
            ),
            "create-initiator-decision",
        )
        .await
        .expect("create excluded-initiator review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let claimed = fixture
        .service_v1
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            "claim-before-initiator-change",
        )
        .await
        .expect("claim before the initiator changes");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests SET initiator_issuer=$2,initiator_subject=$3
             WHERE request_id=$1",
            &[
                &created.accepted.request_id,
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
            ],
        )
        .await
        .expect("record the holder as the initiator");
    assert!(matches!(
        fixture
            .service_v1
            .decide_review_task(
                &fixture.reviewer_a,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None
                    },
                },
                None,
                "",
                claimed.revision,
                "initiator-decision",
            )
            .await,
        Err(ReviewRuntimeError::InitiatorExcluded)
    ));

    // A kind that excludes its initiator is refused without one.
    let mut anonymous = request("record-no-initiator", "producer-ref-no-initiator");
    anonymous.initiator = None;
    assert!(matches!(
        fixture
            .service_v1
            .create_review_request(&fixture.producer, anonymous, "create-no-initiator")
            .await,
        Err(ReviewRuntimeError::InitiatorRequired)
    ));

    // The issuer alone cannot establish that the producer and Casework name
    // the same person. Refuse a claim-name mismatch before storing the review.
    let mut mismatched = request("record-wrong-initiator-claim", "producer-ref-wrong-claim");
    mismatched.initiator.as_mut().unwrap().principal_claim = "registry_principal".into();
    assert!(matches!(
        fixture
            .service_v1
            .create_review_request(&fixture.producer, mismatched, "create-wrong-claim")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));

    // A retained issuer-only project can load, but an explicitly bound
    // request still needs the producer's principal-claim pin to name a person.
    let mut retained = answer_project(false);
    retained.api_version = registry_casework_core::SEALED_V052_PROJECT_API_VERSION.to_owned();
    retained.trusted_producers[0].trusted_initiator_principal_claim = None;
    let retained_service = CaseworkService::new(
        fixture.store.clone(),
        retained,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("retained issuer-only project");
    let mut named = request("record-old-initiator-pin", "producer-ref-old-initiator-pin");
    named.policy = retained_service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    assert!(matches!(
        retained_service
            .create_review_request(&fixture.producer, named, "create-old-initiator-pin")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));

    // A producer trusted with no initiator issuer submits only kinds that
    // exclude nobody. An initiator it names is not evidence of anyone, so it
    // is admitted without being recorded.
    let mut project = answer_project(false);
    project.review_policies[0].stages[0].exclude_initiator = false;
    project.trusted_producers[0].trusted_initiator_issuer = None;
    project.trusted_producers[0].trusted_initiator_principal_claim = None;
    project.check().expect("untrusted initiator test project");
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn ReviewContextProvider>>::new(),
    )
    .expect("untrusted initiator test service");
    let mut named = request("record-untrusted-initiator", "producer-ref-untrusted");
    named.policy = service
        .review_policy_description(&fixture.producer, "registry-answer")
        .unwrap()
        .binding()
        .into();
    let created = service
        .create_review_request(&fixture.producer, named, "create-untrusted-initiator")
        .await
        .expect("admit a request naming an untrusted initiator");
    let stored = fixture
        .database
        .query_one(
            "SELECT initiator_issuer IS NULL AND initiator_subject IS NULL
             FROM casework_review_requests WHERE request_id=$1",
            &[&created.accepted.request_id],
        )
        .await
        .expect("inspect the untrusted initiator");
    assert!(stored.get::<_, bool>(0));
}

#[tokio::test]
async fn staffing_diagnostic_is_disclosed_and_clears_when_responsibility_resumes() {
    let fixture = fixture().await;
    let service = &fixture.service_v2;
    let mut input = request("record-no-cover", "REF-no-cover");
    input.context = ReviewContext::CurrentSource {
        binding: SourceContextBinding {
            reference: "registry:record:record-no-cover".into(),
        },
    };
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(service, input.clone()),
            "create-no-cover",
        )
        .await
        .expect("create current-source staffing review");
    let task = task_id(&fixture, created.accepted.request_id, 0).await;
    let absence_id = Uuid::new_v4();
    // The absent assignee is eligible, but their selected cover is the excluded
    // initiator. This exercises the real no-cover assignment and recompute paths.
    fixture
        .database
        .execute(
            "INSERT INTO casework_absences(absence_id,person_issuer,person_subject,
            starts_at,ends_at,cover_issuer,cover_subject,revision)
         VALUES($1,$2,$3,$4,$5,$2,'initiator',1)",
            &[
                &absence_id,
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
                &(Utc::now() - TimeDelta::hours(1)),
                &(Utc::now() + TimeDelta::hours(1)),
            ],
        )
        .await
        .expect("seed active absence with task-ineligible cover");
    let blocked = service
        .assign_review_task(
            &fixture.supervisor,
            task,
            Some("staff"),
            "human-bearer",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: None,
            },
            "assign-no-cover",
        )
        .await
        .expect("assignment remains open without eligible cover");
    assert_eq!(blocked.state, ReviewTaskState::Open);
    assert_eq!(
        blocked.staffing_diagnostic,
        Some(StaffingDiagnostic::NoCoverAvailable)
    );
    assert_eq!(
        serde_json::to_value(&blocked).unwrap()["staffingDiagnostic"],
        "no-cover-available"
    );
    let read = service
        .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
        .await
        .expect("eligible reviewer reads staffing notice");
    assert_eq!(read.staffing_diagnostic, blocked.staffing_diagnostic);
    let list = service
        .review_tasks(
            &fixture.reviewer_b,
            Some("staff"),
            "human-bearer",
            Some("review"),
            None,
            100,
        )
        .await
        .expect("review inbox carries notice");
    assert_eq!(
        list.items
            .iter()
            .find(|item| item.task_id == task)
            .unwrap()
            .staffing_diagnostic,
        blocked.staffing_diagnostic
    );
    let supervision = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            Some(created.accepted.request_id),
            None,
            100,
        )
        .await
        .expect("current supervisor reads bounded staffing notice");
    let row = supervision
        .items
        .iter()
        .find(|item| item.task_id == task)
        .unwrap();
    assert_eq!(row.staffing_diagnostic, blocked.staffing_diagnostic);
    let wire = serde_json::to_value(row).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 6);
    for private in [
        "holder",
        "subject",
        "owner",
        "absenceIds",
        "assignedBy",
        "requesterReference",
    ] {
        assert!(wire.get(private).is_none());
    }
    assert!(matches!(
        service
            .supervisory_review_tasks(
                &fixture.reviewer_b,
                Some("staff"),
                "human-bearer",
                Some("review"),
                None,
                None,
                100
            )
            .await,
        Err(ReviewRuntimeError::Forbidden(FailedCheck::Operation))
    ));

    // A diagnostic adds no authority. Concealed work matches unknown work for
    // supervision and remains not found on an individual reviewer read.
    fixture.source_revoked.store(true, Ordering::SeqCst);
    assert!(matches!(
        service
            .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let concealed = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            Some(created.accepted.request_id),
            None,
            100,
        )
        .await
        .unwrap();
    let unknown = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            Some(Uuid::new_v4()),
            None,
            100,
        )
        .await
        .unwrap();
    assert_eq!(concealed, unknown);
    assert!(concealed.items.is_empty());
    assert!(matches!(
        service
            .claim_review_task(
                &fixture.reviewer_b,
                task,
                Some("staff"),
                "human-bearer",
                blocked.revision,
                "hidden-no-cover-claim"
            )
            .await,
        Err(ReviewRuntimeError::SourceConcealed)
    ));
    fixture.source_revoked.store(false, Ordering::SeqCst);

    let claimed = service
        .claim_review_task(
            &fixture.reviewer_b,
            task,
            Some("staff"),
            "human-bearer",
            blocked.revision,
            "claim-no-cover",
        )
        .await
        .expect("eligible reviewer claims open task");
    assert_eq!(claimed.staffing_diagnostic, None);
    assert!(serde_json::to_value(&claimed)
        .unwrap()
        .get("staffingDiagnostic")
        .is_none());
    let released = service
        .release_review_task(
            &fixture.reviewer_b,
            task,
            claimed.revision,
            "release-no-cover",
        )
        .await
        .expect("release claimed responsibility");
    assert_eq!(released.staffing_diagnostic, None);
    fixture
        .database
        .execute(
            "DELETE FROM casework_absences WHERE absence_id=$1",
            &[&absence_id],
        )
        .await
        .expect("end absence");
    let assigned = service
        .assign_review_task(
            &fixture.supervisor,
            task,
            Some("staff"),
            "human-bearer",
            released.revision,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: None,
            },
            "assign-available",
        )
        .await
        .expect("assign eligible available reviewer");
    assert_eq!(assigned.staffing_diagnostic, None);

    fixture
        .database
        .execute(
            "INSERT INTO casework_absences(absence_id,person_issuer,person_subject,
            starts_at,ends_at,cover_issuer,cover_subject,revision)
         VALUES($1,$2,$3,$4,$5,$2,'initiator',1)",
            &[
                &absence_id,
                &fixture.reviewer_a.principal.issuer,
                &fixture.reviewer_a.principal.subject,
                &(Utc::now() - TimeDelta::hours(1)),
                &(Utc::now() + TimeDelta::hours(1)),
            ],
        )
        .await
        .expect("record a later absence");
    assert_eq!(service.reconcile_review_absences(100).await.unwrap(), 1);
    let recomputed = service
        .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
        .await
        .expect("read absence recompute diagnostic");
    assert_eq!(
        recomputed.staffing_diagnostic,
        Some(StaffingDiagnostic::NoCoverAvailable)
    );
    let reassigned = service
        .assign_review_task(
            &fixture.supervisor,
            task,
            Some("staff"),
            "human-bearer",
            recomputed.revision,
            AssignmentRequest {
                assignee: fixture.reviewer_b.principal.clone(),
                reason: None,
            },
            "replace-unavailable-assignee",
        )
        .await
        .expect("successful reassignment clears diagnostic");
    assert_eq!(reassigned.staffing_diagnostic, None);
    let blocked_again = service
        .assign_review_task(
            &fixture.supervisor,
            task,
            Some("staff"),
            "human-bearer",
            reassigned.revision,
            AssignmentRequest {
                assignee: fixture.reviewer_a.principal.clone(),
                reason: None,
            },
            "assign-unavailable-again",
        )
        .await
        .expect("restore blocked assignment");
    assert_eq!(
        blocked_again.staffing_diagnostic,
        Some(StaffingDiagnostic::NoCoverAvailable)
    );
    fixture
        .database
        .execute(
            "DELETE FROM casework_absences WHERE absence_id=$1",
            &[&absence_id],
        )
        .await
        .expect("end later absence");
    assert_eq!(service.reconcile_review_absences(100).await.unwrap(), 1);
    let restored = service
        .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
        .await
        .expect("successful absence recompute restores holder");
    assert!(matches!(restored.state, ReviewTaskState::Held { .. }));
    assert_eq!(restored.staffing_diagnostic, None);
    let supervision = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            Some(created.accepted.request_id),
            None,
            100,
        )
        .await
        .unwrap();
    assert_eq!(
        supervision
            .items
            .iter()
            .find(|item| item.task_id == task)
            .unwrap()
            .staffing_diagnostic,
        None
    );
    // Losing current membership also leaves no eligible assignment. Once the
    // producer settles the review, that staffing notice is no longer current.
    set_review_membership(&fixture, &fixture.reviewer_a, "staff", false).await;
    assert_eq!(service.reconcile_review_absences(100).await.unwrap(), 1);
    let blocked = service
        .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
        .await
        .unwrap();
    assert_eq!(
        blocked.staffing_diagnostic,
        Some(StaffingDiagnostic::NoCoverAvailable)
    );
    service
        .cancel_review_request(
            &fixture.producer,
            created.accepted.request_id,
            ReviewCancelRequest {
                subject: input.subject,
                reason: "review withdrawn".into(),
            },
            "cancel-no-cover",
        )
        .await
        .expect("settle blocked review");
    let closed = service
        .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
        .await
        .expect("read retained closed task");
    assert_eq!(closed.state, ReviewTaskState::Decided);
    assert_eq!(closed.staffing_diagnostic, None);
    fixture.database.execute(
        "UPDATE casework_review_tasks SET staffing_diagnostic='no-cover-available' WHERE task_id=$1",
        &[&task]
    ).await.expect("represent a terminal notice retained by an older runtime");
    assert_eq!(
        service
            .review_task(&fixture.reviewer_b, task, Some("staff"), "human-bearer")
            .await
            .unwrap()
            .staffing_diagnostic,
        None
    );
    let supervision = service
        .supervisory_review_tasks(
            &fixture.supervisor,
            Some("staff"),
            "human-bearer",
            Some("review"),
            Some(created.accepted.request_id),
            None,
            100,
        )
        .await
        .unwrap();
    assert_eq!(
        supervision
            .items
            .iter()
            .find(|item| item.task_id == task)
            .unwrap()
            .staffing_diagnostic,
        None
    );
}

fn asks_project(stage_asks: bool, producer_reads_asks: bool) -> CaseworkProject {
    let mut project = project("asks-1");
    if stage_asks {
        project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy::default());
    }
    project.trusted_producers[0].reads_asks = producer_reads_asks;
    project.trusted_producers[0].completion = None;
    project
        .access_profiles
        .push(profile("other-producer", CaseworkActsAs::Requester));
    let mut other = project.trusted_producers[0].clone();
    other.id = "other".to_owned();
    other.profile = "other-producer".to_owned();
    other.subject = "other-service".to_owned();
    other.completion = None;
    other.reads_asks = true;
    project.trusted_producers.push(other);
    project
}

fn asks_service(fixture: &Fixture, stage_asks: bool, producer_reads_asks: bool) -> CaseworkService {
    CaseworkService::new(
        fixture.store.clone(),
        asks_project(stage_asks, producer_reads_asks),
        Vec::<Arc<dyn registry_casework_core::ReviewContextProvider>>::new(),
    )
    .expect("asks service")
}

fn timed_asks_service(fixture: &Fixture, pause_clocks: bool) -> CaseworkService {
    let mut project = asks_project(true, true);
    project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
        answer_within: Some(ElapsedDuration::Hours(1)),
        pause_clocks,
        ..Default::default()
    });
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap()
}

#[tokio::test]
async fn c2_ask_due_date_is_absolute_and_delivery_lag_does_not_make_an_answer_late() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, false);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-due").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    assert_eq!(
        asked.ask.due_at,
        Some(asked.ask.asked_at + TimeDelta::hours(1))
    );
    let context = service
        .review_task_context(&fixture.reviewer_a, task, None, "")
        .await
        .unwrap();
    assert_eq!(
        serde_json::to_value(&context.asks[0]).unwrap()["dueAt"],
        json!(asked.ask.due_at.unwrap())
    );
    assert_eq!(
        service
            .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
            .await
            .unwrap(),
        asked.ask
    );
    let due = now_micros() - TimeDelta::hours(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
        )
        .await
        .unwrap();
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 1);
    let expired = service
        .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
        .await
        .unwrap();
    assert_eq!(expired.state, ReviewAskState::Expired);
    assert!(expired.closed_at.unwrap() >= due);
    let held = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .unwrap();
    assert!(
        matches!(held.state, ReviewTaskState::Held { ref holder } if holder == &fixture.reviewer_a.principal)
    );
    assert_eq!(held.marker, Some(ReviewTaskMarker::Expired));
    let revision = held.revision;
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                asked.ask.ask_id,
                ReviewAskAnswer {
                    subject: create.subject.clone(),
                    answered_at: due + TimeDelta::microseconds(1)
                },
                "late"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOpen)
    ));
    assert_eq!(
        service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .unwrap()
            .revision,
        revision
    );
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "expired"]
    );
    let answered = service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: due,
            },
            "on-time",
        )
        .await
        .unwrap();
    assert_eq!(answered.state, ReviewAskState::Answered);
    assert_eq!(answered.closed_at, None);
    assert_eq!(
        ask_marker(&fixture, task).await.as_deref(),
        Some("answered")
    );
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "expired", "answered"]
    );
    let detail: serde_json::Value = fixture.database.query_one("SELECT detail FROM casework_review_history WHERE request_id=$1 AND kind='ask-answered'", &[&request_id]).await.unwrap().get(0);
    assert_eq!(detail["arrivedAfterDue"], true);
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
}

#[tokio::test]
async fn c2_a_late_answer_is_refused_before_the_expiry_runner_runs() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, false);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-late-open").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    let due = now_micros() - TimeDelta::minutes(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
        )
        .await
        .unwrap();
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                asked.ask.ask_id,
                ReviewAskAnswer {
                    subject: create.subject,
                    answered_at: due + TimeDelta::microseconds(1)
                },
                "late"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOpen)
    ));
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("waiting"));
    assert_eq!(ask_changes(&fixture, request_id).await, ["opened"]);
}

#[tokio::test]
async fn c2_ask_pause_shifts_the_clock_and_resumes_on_answer() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-pause").await;
    let before = service
        .review_clocks(&fixture.producer, request_id, None, "")
        .await
        .unwrap();
    assert_eq!(before.len(), 1);
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    let paused = service
        .review_clocks(&fixture.producer, request_id, None, "")
        .await
        .unwrap();
    assert_eq!(paused[0].state, ReviewClockState::Paused);
    assert_eq!(
        service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .unwrap()
            .deadline_at,
        None
    );
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
    fixture.database.execute("UPDATE casework_review_clock_occurrences SET paused_at=paused_at-interval '2 hours' WHERE request_id=$1", &[&request_id]).await.unwrap();
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asked.ask.asked_at,
            },
            "answer",
        )
        .await
        .unwrap();
    let resumed = service
        .review_clocks(&fixture.producer, request_id, None, "")
        .await
        .unwrap();
    assert_eq!(resumed[0].state, ReviewClockState::Running);
    assert!(resumed[0].due_at.unwrap() >= before[0].due_at.unwrap() + TimeDelta::hours(2));
    let history = fixture.database.query("SELECT kind,detail FROM casework_review_history WHERE request_id=$1 AND kind IN ('clock-paused','clock-resumed') ORDER BY occurred_at", &[&request_id]).await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].get::<_, String>(0), "clock-paused");
    assert_eq!(history[1].get::<_, String>(0), "clock-resumed");
    assert!(
        history[1].get::<_, serde_json::Value>(1)["pausedSeconds"]
            .as_f64()
            .unwrap()
            >= 7200.0
    );
}

#[tokio::test]
async fn c2_expiry_and_an_on_time_answer_can_race_without_losing_the_answer() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-race").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    let due = now_micros() - TimeDelta::minutes(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
        )
        .await
        .unwrap();
    let (expiry, answer) = tokio::join!(
        service.process_due_review_clocks(100),
        service.answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: due
            },
            "answer"
        )
    );
    assert!(expiry.unwrap() <= 1);
    assert_eq!(answer.unwrap().state, ReviewAskState::Answered);
    assert_eq!(ask_states(&fixture, request_id).await, ["answered"]);
    assert_eq!(
        ask_marker(&fixture, task).await.as_deref(),
        Some("answered")
    );
    assert_eq!(
        service
            .review_clocks(&fixture.producer, request_id, None, "")
            .await
            .unwrap()[0]
            .state,
        ReviewClockState::Running
    );
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
    let events = ask_changes(&fixture, request_id).await;
    assert!(events == ["opened", "answered"] || events == ["opened", "expired", "answered"]);
}

#[tokio::test]
async fn c2_pause_covers_activity_effects_and_resume_uses_wall_time_for_both_clock_kinds() {
    let fixture = fixture().await;
    let mut project = activity_clock_project();
    let ClockPolicy::Stage { at_risk, .. } = &mut project.clocks[0] else {
        panic!("activity clock fixture");
    };
    *at_risk = Some(WorkingDaysBefore {
        before: WorkingDays { working_days: 1 },
    });
    project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
        pause_clocks: true,
        answer_within: Some(ElapsedDuration::Hours(1)),
        ..Default::default()
    });
    project.trusted_producers[0].reads_asks = true;
    project.trusted_producers[0].completion = None;
    project.clocks.push(ClockPolicy::Subject {
        id: "subject-budget".into(),
        anchor: SubjectClockAnchor {
            kind: SubjectClockAnchorType::RequestAccepted,
        },
        after: ElapsedDuration::Days(5),
    });
    project.review_policies[0]
        .clocks
        .push("subject-budget".into());
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    service
        .create_holiday_revision(
            &actor("admin", CaseworkActsAs::Administrator, "administrator"),
            &HolidaySetDocument {
                holiday_set: "office-holidays".into(),
                revision: 1,
                dates: Vec::new(),
            },
            "holidays",
        )
        .await
        .unwrap();
    let (request_id, task, create) =
        claimed_for_asks(&fixture, &service, "ask-activity-pause").await;
    let before = fixture.database.query_one("SELECT due_at,next_action_at,reminders,steps,at_risk_at FROM casework_review_clock_occurrences WHERE task_id=$1", &[&task]).await.unwrap();
    let before_due: chrono::DateTime<Utc> = before.get(0);
    let before_next: chrono::DateTime<Utc> = before.get(1);
    let before_reminders: Vec<ReminderOccurrence> = serde_json::from_value(before.get(2)).unwrap();
    let before_steps: Vec<StepOccurrence> = serde_json::from_value(before.get(3)).unwrap();
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    let clocks = service
        .review_clocks(&fixture.producer, request_id, None, "")
        .await
        .unwrap();
    assert_eq!(clocks.len(), 2);
    assert!(clocks
        .iter()
        .all(|clock| clock.state == ReviewClockState::Paused));
    fixture.database.execute("UPDATE casework_review_clock_occurrences SET next_action_at=now()-interval '1 minute',paused_at=paused_at-interval '2 hours' WHERE request_id=$1", &[&request_id]).await.unwrap();
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
    let effects: i64 = fixture.database.query_one("SELECT count(*) FROM casework_review_clock_effects e JOIN casework_review_clock_occurrences c USING(clock_occurrence_id) WHERE c.request_id=$1", &[&request_id]).await.unwrap().get(0);
    assert_eq!(effects, 0);
    // Restore the pending instant after making it due only for the paused-runner check.
    fixture
        .database
        .execute(
            "UPDATE casework_review_clock_occurrences SET next_action_at=$2 WHERE task_id=$1",
            &[&task, &before_next],
        )
        .await
        .unwrap();
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asked.ask.asked_at,
            },
            "answer",
        )
        .await
        .unwrap();
    let after = fixture.database.query_one("SELECT due_at,next_action_at,reminders,steps,at_risk_at FROM casework_review_clock_occurrences WHERE task_id=$1", &[&task]).await.unwrap();
    let shift = after.get::<_, chrono::DateTime<Utc>>(0) - before_due;
    assert!(shift >= TimeDelta::hours(2));
    assert_eq!(
        after.get::<_, chrono::DateTime<Utc>>(1) - before_next,
        shift
    );
    let reminders: Vec<ReminderOccurrence> = serde_json::from_value(after.get(2)).unwrap();
    let steps: Vec<StepOccurrence> = serde_json::from_value(after.get(3)).unwrap();
    assert_eq!(reminders[0].at - before_reminders[0].at, shift);
    assert_eq!(steps[0].at - before_steps[0].at, shift);
    assert_eq!(
        after.get::<_, chrono::DateTime<Utc>>(4) - before.get::<_, chrono::DateTime<Utc>>(4),
        shift
    );
}

#[tokio::test]
async fn c2_expiry_and_close_resume_clocks_and_a_closed_expired_ask_cannot_be_answered() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, true);
    for expire in [false, true] {
        let label = if expire {
            "ask-expire-close"
        } else {
            "ask-close-pause"
        };
        let (request_id, task, create) = claimed_for_asks(&fixture, &service, label).await;
        let asked = service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Why?"),
                None,
                "",
                2,
                "ask",
            )
            .await
            .unwrap();
        let mut answered_at = asked.ask.asked_at;
        if expire {
            let due = now_micros() - TimeDelta::minutes(1);
            answered_at = due;
            fixture
                .database
                .execute(
                    "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
                    &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
                )
                .await
                .unwrap();
            assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 1);
            assert_eq!(
                service
                    .review_clocks(&fixture.producer, request_id, None, "")
                    .await
                    .unwrap()[0]
                    .state,
                ReviewClockState::Running
            );
        }
        let current = service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .unwrap();
        let expiry_time = service
            .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
            .await
            .unwrap()
            .closed_at;
        service
            .decide_review_task(
                &fixture.reviewer_a,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None,
                    },
                },
                None,
                "",
                current.revision,
                "decide",
            )
            .await
            .unwrap();
        assert_eq!(
            ask_states(&fixture, request_id).await,
            [if expire { "expired" } else { "closed" }]
        );
        if expire {
            assert_eq!(
                service
                    .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
                    .await
                    .unwrap()
                    .closed_at,
                expiry_time
            );
        }
        assert_eq!(
            service
                .review_clocks(&fixture.producer, request_id, None, "")
                .await
                .unwrap()[0]
                .state,
            ReviewClockState::Running
        );
        assert!(matches!(
            service
                .answer_review_ask(
                    &fixture.producer,
                    request_id,
                    asked.ask.ask_id,
                    ReviewAskAnswer {
                        subject: create.subject,
                        answered_at
                    },
                    "answer-closed"
                )
                .await,
            Err(ReviewRuntimeError::ReviewAskNotOpen)
        ));
    }
}

#[tokio::test]
async fn c2_resubmission_resumes_at_the_returning_stage_with_a_fresh_clock() {
    let fixture = fixture().await;
    let mut project = asks_project(true, true);
    project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    project.review_policies[0].correctable = vec!["name".into()];
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    let first = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, request("resume", "ref-resume-1")),
            "create-1",
        )
        .await
        .unwrap();
    let primary = task_id(&fixture, first.accepted.request_id, 0).await;
    service
        .claim_review_task(&fixture.reviewer_a, primary, None, "", 1, "claim-primary")
        .await
        .unwrap();
    service
        .decide_review_task(
            &fixture.reviewer_a,
            primary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "approve-primary",
        )
        .await
        .unwrap();
    let secondary = task_id(&fixture, first.accepted.request_id, 1).await;
    service
        .claim_review_task(
            &fixture.reviewer_b,
            secondary,
            None,
            "",
            1,
            "claim-secondary",
        )
        .await
        .unwrap();
    service
        .decide_review_task(
            &fixture.reviewer_b,
            secondary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::ChangesRequested {
                    outcome: "needs-correction".into(),
                    public_reason: Some("Correct the form".into()),
                    reason: Some("Check the name".into()),
                    result: Some(json!({"correction": "name"})),
                },
            },
            None,
            "",
            2,
            "return",
        )
        .await
        .unwrap();
    let old_clocks = service
        .review_clocks(&fixture.producer, first.accepted.request_id, None, "")
        .await
        .unwrap();
    let mut next = bind_request(&service, request("resume", "ref-resume-2"));
    next.subject.version = "2".into();
    c2_changed_since_latest(&fixture, &mut next, &["name"]).await;
    next.subject.digest = ContentDigest::for_bytes(b"resume-2");
    let second = service
        .create_review_request(&fixture.producer, next, "create-2")
        .await
        .unwrap();
    let rows = fixture
        .database
        .query(
            "SELECT stage_index,stage_id FROM casework_review_tasks WHERE request_id=$1",
            &[&second.accepted.request_id],
        )
        .await
        .unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].get::<_, i32>(0), 1);
    assert_eq!(rows[0].get::<_, String>(1), "secondary");
    let detail: serde_json::Value = fixture.database.query_one("SELECT detail FROM casework_review_history WHERE request_id=$1 AND kind='review-resumed-at-stage'", &[&second.accepted.request_id]).await.unwrap().get(0);
    assert_eq!(detail, json!({"stageId":"secondary"}));
    let clocks = service
        .review_clocks(&fixture.producer, second.accepted.request_id, None, "")
        .await
        .unwrap();
    assert_ne!(
        clocks[0].clock_occurrence_id,
        old_clocks[0].clock_occurrence_id
    );
    assert!(clocks[0].anchor_at > old_clocks[0].anchor_at);
    let decisions: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE request_id=$1",
            &[&second.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(decisions, 0);
    let mut foreign = bind_request(&service, request("resume", "ref-resume-other"));
    foreign.subject.version = "3".into();
    c2_changed_since_latest(&fixture, &mut foreign, &["name"]).await;
    foreign.subject.digest = ContentDigest::for_bytes(b"other-producer-round");
    let foreign = service
        .create_review_request(&other_producer(), foreign, "create-other")
        .await
        .unwrap();
    let foreign_index: i32 = fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&foreign.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        foreign_index, 0,
        "another producer cannot inherit this producer's returning stage"
    );

    let mut revised = asks_project(true, true);
    revised.review_policies[0].version = "asks-2".into();
    revised.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    revised.review_policies[0].correctable = vec!["name".into()];
    revised.review_policies[0].stages.truncate(1);
    let revised = CaseworkService::new(fixture.store.clone(), revised, Vec::new()).unwrap();
    let mut fallback = bind_request(&revised, request("resume", "ref-resume-fallback"));
    fallback.subject.version = "4".into();
    c2_changed_since_latest(&fixture, &mut fallback, &["name"]).await;
    fallback.subject.digest = ContentDigest::for_bytes(b"missing-stage-round");
    let fallback = revised
        .create_review_request(&fixture.producer, fallback, "create-fallback")
        .await
        .unwrap();
    let fallback_index: i32 = fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&fallback.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        fallback_index, 0,
        "a removed returning stage falls back to the first stage"
    );
}

async fn c2_returning_stage_round(
    fixture: &Fixture,
    service: &CaseworkService,
    label: &str,
) -> Uuid {
    let (request_id, primary, _) = claimed_for_asks(fixture, service, label).await;
    service
        .decide_review_task(
            &fixture.reviewer_a,
            primary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "approve-primary",
        )
        .await
        .unwrap();
    let secondary = task_id(fixture, request_id, 1).await;
    service
        .claim_review_task(
            &fixture.reviewer_b,
            secondary,
            None,
            "",
            1,
            "claim-secondary",
        )
        .await
        .unwrap();
    service
        .decide_review_task(
            &fixture.reviewer_b,
            secondary,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::ChangesRequested {
                    outcome: "needs-correction".into(),
                    public_reason: Some("Correct the form".into()),
                    reason: Some("Check the name".into()),
                    result: Some(json!({"correction":"name"})),
                },
            },
            None,
            "",
            2,
            "return",
        )
        .await
        .unwrap();
    request_id
}

fn c2_resumption_service(fixture: &Fixture) -> CaseworkService {
    let mut project = asks_project(true, true);
    project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    project.review_policies[0].correctable = vec!["name".into()];
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap()
}

async fn c2_next_round_stage(fixture: &Fixture, service: &CaseworkService, label: &str) -> i32 {
    let mut next = bind_request(service, request(label, &format!("ref-{label}-2")));
    next.subject.version = "2".into();
    c2_changed_since_latest(fixture, &mut next, &["name"]).await;
    next.subject.digest = ContentDigest::for_bytes(format!("{label}-2").as_bytes());
    let accepted = service
        .create_review_request(&fixture.producer, next, "create-next")
        .await
        .unwrap();
    fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&accepted.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn c2_resubmission_starts_at_first_stage_after_result_retention() {
    for erase in [false, true] {
        let fixture = fixture().await;
        let service = c2_resumption_service(&fixture);
        let prior = c2_returning_stage_round(&fixture, &service, "return-retained").await;
        expire_review_results(&fixture, &[prior]).await;
        if erase {
            service.erase_expired_reviews().await.unwrap();
        }
        let request = fixture
            .database
            .query_one(
                "SELECT result_erased_at FROM casework_review_requests WHERE request_id=$1",
                &[&prior],
            )
            .await
            .unwrap();
        assert_eq!(
            request.get::<_, Option<chrono::DateTime<Utc>>>(0).is_some(),
            erase
        );
        let history: i64 = fixture
            .database
            .query_one(
                "SELECT count(*) FROM casework_review_history WHERE request_id=$1",
                &[&prior],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(history == 0, erase);
        assert_eq!(
            c2_next_round_stage(&fixture, &service, "return-retained").await,
            0
        );
    }
}

#[tokio::test]
async fn c2_sod_resumed_round_keeps_earlier_stage_reviewers_out_of_the_returning_stage() {
    for (exclude, erase) in [(true, false), (true, true), (false, false)] {
        let fixture = fixture().await;
        let mut project = asks_project(true, true);
        project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
        project.review_policies[0].correctable = vec!["name".into()];
        project.review_policies[0].stages[1].exclude_previous_stage_reviewers = exclude;
        let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
        let earlier = c2_returning_stage_round(&fixture, &service, "sod").await;
        let mut next = bind_request(&service, request("sod", "ref-sod-2"));
        next.subject.version = "2".into();
        c2_changed_since_latest(&fixture, &mut next, &["name"]).await;
        next.subject.digest = ContentDigest::for_bytes(b"sod-2");
        let resumed = service
            .create_review_request(&fixture.producer, next, "create-sod-2")
            .await
            .unwrap()
            .accepted
            .request_id;
        if erase {
            expire_review_results(&fixture, &[earlier]).await;
            service.erase_expired_reviews().await.unwrap();
            let earlier_decisions: i64 = fixture
                .database
                .query_one(
                    "SELECT count(*) FROM casework_review_decisions WHERE request_id=$1",
                    &[&earlier],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(earlier_decisions, 0, "the earlier round is erased");
        }
        let returning = task_id(&fixture, resumed, 1).await;
        let claimed = service
            .claim_review_task(
                &fixture.reviewer_a,
                returning,
                None,
                "",
                1,
                "claim-sod-returning",
            )
            .await;
        if !exclude {
            claimed.expect("the policy lets an earlier-stage reviewer claim");
            service
                .decide_review_task(
                    &fixture.reviewer_a,
                    returning,
                    ReviewTaskDecisionRequest {
                        decision: DecisionKind::Approve {
                            outcome: "approved".into(),
                            public_reason: None,
                        },
                    },
                    None,
                    "",
                    2,
                    "approve-sod-returning",
                )
                .await
                .expect("the policy lets an earlier-stage reviewer decide");
            continue;
        }
        assert!(
            matches!(
                claimed,
                Err(ReviewRuntimeError::Forbidden(
                    FailedCheck::SeparationOfDuties
                ))
            ),
            "erase={erase}: {claimed:?}"
        );
        let assigned = service
            .assign_review_task(
                &fixture.supervisor,
                returning,
                None,
                "",
                1,
                AssignmentRequest {
                    assignee: fixture.reviewer_a.principal.clone(),
                    reason: Some("nominate the earlier primary reviewer".to_owned()),
                },
                "assign-sod-returning",
            )
            .await;
        assert!(
            matches!(
                assigned,
                Err(ReviewRuntimeError::Forbidden(
                    FailedCheck::SeparationOfDuties
                ))
            ),
            "erase={erase}: {assigned:?}"
        );
        // Another reviewer still decides the returning stage.
        service
            .claim_review_task(
                &fixture.reviewer_b,
                returning,
                None,
                "",
                1,
                "claim-sod-other",
            )
            .await
            .expect("a reviewer outside the earlier stages claims");
        service
            .decide_review_task(
                &fixture.reviewer_b,
                returning,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::ChangesRequested {
                        outcome: "needs-correction".into(),
                        public_reason: Some("Correct the form again".into()),
                        reason: Some("Check the name again".into()),
                        result: Some(json!({"correction":"name"})),
                    },
                },
                None,
                "",
                2,
                "return-again",
            )
            .await
            .unwrap();
        // A third round inherits the second round's prior-stage reviewers.
        let mut third = bind_request(&service, request("sod", "ref-sod-3"));
        third.subject.version = "3".into();
        c2_changed_since_latest(&fixture, &mut third, &["name"]).await;
        third.subject.digest = ContentDigest::for_bytes(b"sod-3");
        let third = service
            .create_review_request(&fixture.producer, third, "create-sod-3")
            .await
            .unwrap()
            .accepted
            .request_id;
        let third_task = task_id(&fixture, third, 1).await;
        assert!(
            matches!(
                service
                    .claim_review_task(
                        &fixture.reviewer_a,
                        third_task,
                        None,
                        "",
                        1,
                        "claim-sod-third",
                    )
                    .await,
                Err(ReviewRuntimeError::Forbidden(
                    FailedCheck::SeparationOfDuties
                ))
            ),
            "erase={erase}"
        );
        // The set is erased with the resumed request's own decisions, and the
        // third round keeps its copy: reviewer_a at stage 0 and reviewer_b at
        // the returning stage 1.
        expire_review_results(&fixture, &[resumed]).await;
        service.erase_expired_reviews().await.unwrap();
        for (request_id, expected) in [(resumed, 0_i64), (third, 2)] {
            let retained: i64 = fixture
                .database
                .query_one(
                    "SELECT count(*) FROM casework_review_prior_stage_reviewers
                     WHERE request_id=$1",
                    &[&request_id],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(retained, expected, "erase={erase}");
        }
    }
}

/// A resumption service whose policy adds stages after `secondary`, each
/// excluding previous-stage reviewers, with the given negative-decision mode.
fn c2_sod2_service(
    fixture: &Fixture,
    later_stages: &[(&str, ReviewNegativeDecisionMode)],
) -> CaseworkService {
    let mut project = asks_project(true, true);
    let policy = &mut project.review_policies[0];
    policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    policy.correctable = vec!["name".into()];
    for (id, negative_decisions) in later_stages {
        let mut stage = policy.stages[1].clone();
        stage.id = (*id).to_owned();
        stage.negative_decisions = *negative_decisions;
        policy.stages.push(stage);
    }
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap()
}

async fn c2_sod2_member(fixture: &Fixture, subject: &str) -> ActorContext {
    fixture
        .database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team','https://issuer.test',$1,'staff')",
            &[&subject],
        )
        .await
        .unwrap();
    actor(subject, CaseworkActsAs::Staff, "staff")
}

async fn c2_sod2_round(
    fixture: &Fixture,
    service: &CaseworkService,
    label: &str,
    version: u32,
) -> Uuid {
    c2_round_initiated_by(fixture, service, label, version, "initiator").await
}

/// A round that changes only the name, initiated by `initiator`.
async fn c2_round_initiated_by(
    fixture: &Fixture,
    service: &CaseworkService,
    label: &str,
    version: u32,
    initiator: &str,
) -> Uuid {
    let mut next = bind_request(service, request(label, &format!("ref-{label}-{version}")));
    next.initiator
        .as_mut()
        .expect("the test request names an initiator")
        .subject = initiator.to_owned();
    next.subject.version = version.to_string();
    c2_changed_since_latest(fixture, &mut next, &["name"]).await;
    next.subject.digest = ContentDigest::for_bytes(format!("{label}-{version}").as_bytes());
    service
        .create_review_request(
            &fixture.producer,
            next,
            &format!("create-{label}-{version}"),
        )
        .await
        .unwrap()
        .accepted
        .request_id
}

async fn c2_sod2_active_stage(fixture: &Fixture, request_id: Uuid) -> i32 {
    fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0)
}

async fn c2_sod2_claim_and_decide(
    service: &CaseworkService,
    reviewer: &ActorContext,
    task: Uuid,
    decision: DecisionKind,
    key: &str,
) -> ReviewTransition {
    service
        .claim_review_task(reviewer, task, None, "", 1, &format!("claim-{key}"))
        .await
        .unwrap_or_else(|error| panic!("{key}: claim: {error:?}"));
    service
        .decide_review_task(
            reviewer,
            task,
            ReviewTaskDecisionRequest { decision },
            None,
            "",
            2,
            &format!("decide-{key}"),
        )
        .await
        .unwrap_or_else(|error| panic!("{key}: decide: {error:?}"))
}

async fn c2_sod2_claim_is_refused(
    service: &CaseworkService,
    reviewer: &ActorContext,
    task: Uuid,
    key: &str,
) {
    let claimed = service
        .claim_review_task(reviewer, task, None, "", 1, &format!("claim-{key}"))
        .await;
    assert!(
        matches!(
            claimed,
            Err(ReviewRuntimeError::Forbidden(
                FailedCheck::SeparationOfDuties
            ))
        ),
        "{key}: {claimed:?}"
    );
}

fn c2_sod2_approve() -> DecisionKind {
    DecisionKind::Approve {
        outcome: "approved".into(),
        public_reason: None,
    }
}

fn c2_sod2_return() -> DecisionKind {
    DecisionKind::ChangesRequested {
        outcome: "needs-correction".into(),
        public_reason: Some("Correct the form".into()),
        reason: Some("Check the name".into()),
        result: Some(json!({"correction":"name"})),
    }
}

fn c2_sod2_reject(reason: &str) -> DecisionKind {
    DecisionKind::Reject {
        outcome: "incorrect".into(),
        reason: Some(reason.into()),
        public_reason: Some("The record is incorrect".into()),
        result: Some(json!({"correction":"record"})),
    }
}

#[tokio::test]
async fn c2_sod2_returning_stage_reviewers_stay_out_of_later_stages_across_rounds() {
    let fixture = fixture().await;
    let service = c2_sod2_service(
        &fixture,
        &[("tertiary", ReviewNegativeDecisionMode::Settle)],
    );
    let reviewer_c = c2_sod2_member(&fixture, "reviewer-c").await;
    let reviewer_d = c2_sod2_member(&fixture, "reviewer-d").await;
    // Round 1: reviewer_a approves stage 0, reviewer_b returns at stage 1.
    c2_returning_stage_round(&fixture, &service, "strict").await;

    // Round 2 resumes at stage 1. reviewer_c approves it.
    let second = c2_sod2_round(&fixture, &service, "strict", 2).await;
    assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1);
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_c,
        task_id(&fixture, second, 1).await,
        c2_sod2_approve(),
        "strict-2-secondary",
    )
    .await;
    // Stage 2 excludes reviewer_b, who decided stage 1 in round 1, exactly as
    // within one request.
    let tertiary = task_id(&fixture, second, 2).await;
    for (reviewer, key) in [
        (&fixture.reviewer_a, "strict-2-a"),
        (&fixture.reviewer_b, "strict-2-b"),
        (&reviewer_c, "strict-2-c"),
    ] {
        c2_sod2_claim_is_refused(&service, reviewer, tertiary, key).await;
    }
    let assigned = service
        .assign_review_task(
            &fixture.supervisor,
            tertiary,
            None,
            "",
            1,
            AssignmentRequest {
                assignee: fixture.reviewer_b.principal.clone(),
                reason: Some("nominate the earlier returning reviewer".to_owned()),
            },
            "assign-strict-2-b",
        )
        .await;
    assert!(
        matches!(
            assigned,
            Err(ReviewRuntimeError::Forbidden(
                FailedCheck::SeparationOfDuties
            ))
        ),
        "{assigned:?}"
    );
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_d,
        tertiary,
        c2_sod2_return(),
        "strict-2-tertiary",
    )
    .await;

    // Round 3 resumes at stage 2 and carries every stage index forward.
    let third = c2_sod2_round(&fixture, &service, "strict", 3).await;
    assert_eq!(c2_sod2_active_stage(&fixture, third).await, 2);
    let stored = fixture
        .database
        .query(
            "SELECT actor_subject,stage_index FROM casework_review_prior_stage_reviewers
             WHERE request_id=$1 ORDER BY actor_subject",
            &[&third],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get::<_, String>(0), row.get::<_, i32>(1)))
        .collect::<Vec<_>>();
    assert_eq!(
        stored,
        [
            ("reviewer-a".to_owned(), 0),
            ("reviewer-b".to_owned(), 1),
            ("reviewer-c".to_owned(), 1),
            ("reviewer-d".to_owned(), 2),
        ]
    );
    let returning = task_id(&fixture, third, 2).await;
    for (reviewer, key) in [
        (&fixture.reviewer_b, "strict-3-b"),
        (&reviewer_c, "strict-3-c"),
    ] {
        c2_sod2_claim_is_refused(&service, reviewer, returning, key).await;
    }
    // The reviewer who returned stage 2 may review it again.
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_d,
        returning,
        c2_sod2_approve(),
        "strict-3-tertiary",
    )
    .await;
}

#[tokio::test]
async fn c2_sod2_staffing_shortfall_counts_earlier_round_reviewers_out() {
    // (required approvals at the returning stage, stage flag, shortfall)
    for (required, exclude, shortfall) in [(2, true, true), (2, false, false), (1, true, false)] {
        let fixture = fixture().await;
        let mut project = asks_project(true, true);
        project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
        project.review_policies[0].correctable = vec!["name".into()];
        project.review_policies[0].stages[1].required_approvals = required;
        project.review_policies[0].stages[1].exclude_previous_stage_reviewers = exclude;
        let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
        c2_returning_stage_round(&fixture, &service, "staffing").await;
        let resumed = c2_sod2_round(&fixture, &service, "staffing", 2).await;
        assert_eq!(c2_sod2_active_stage(&fixture, resumed).await, 1);
        // reviewer_a decided stage 0 of round 1 and counts out where the stage
        // asks for it. reviewer_b returned stage 1 and still counts.
        let task = service
            .review_task(
                &fixture.reviewer_b,
                task_id(&fixture, resumed, 1).await,
                None,
                "",
            )
            .await
            .unwrap();
        assert_eq!(
            task.staffing_diagnostic,
            shortfall.then_some(StaffingDiagnostic::InsufficientDistinctApprovers),
            "required={required} exclude={exclude}"
        );
    }
}

#[tokio::test]
async fn c2_sod2_advisory_reasons_stay_hidden_from_earlier_round_reviewers() {
    let fixture = fixture().await;
    let service = c2_sod2_service(
        &fixture,
        &[
            ("advice", ReviewNegativeDecisionMode::Advise),
            ("final", ReviewNegativeDecisionMode::Settle),
        ],
    );
    let reviewer_c = c2_sod2_member(&fixture, "reviewer-c").await;
    let reviewer_d = c2_sod2_member(&fixture, "reviewer-d").await;
    let reviewer_e = c2_sod2_member(&fixture, "reviewer-e").await;
    c2_returning_stage_round(&fixture, &service, "advisory-sod").await;
    let resumed = c2_sod2_round(&fixture, &service, "advisory-sod", 2).await;
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_c,
        task_id(&fixture, resumed, 1).await,
        c2_sod2_approve(),
        "advisory-sod-secondary",
    )
    .await;
    let advisory_task = task_id(&fixture, resumed, 2).await;
    assert_eq!(
        c2_sod2_claim_and_decide(
            &service,
            &reviewer_d,
            advisory_task,
            c2_sod2_reject("sod2 advisory private reason"),
            "advisory-sod-advice",
        )
        .await,
        ReviewTransition::StageAdvanced {
            completed_stage: "advice".to_owned(),
            next_stage: "final".to_owned(),
        }
    );
    // reviewer_a and reviewer_b decided earlier stages of round 1 and are
    // excluded from the final stage, so they do not read its accountability.
    for (reviewer, readable) in [
        (&fixture.reviewer_a, false),
        (&fixture.reviewer_b, false),
        (&reviewer_e, true),
    ] {
        let history = service
            .review_history(reviewer, resumed, None, "", None, 100)
            .await
            .unwrap();
        let advisory = history
            .items
            .iter()
            .find(|entry| entry.task_id == Some(advisory_task) && entry.kind == "review-decided")
            .expect("the advisory decision is in ordinary history");
        assert_eq!(
            advisory.detail.get("privateReason").is_some(),
            readable,
            "{}",
            reviewer.principal.subject
        );
    }
}

/// Round 1 returns at stage 1 under a policy that keeps results for 90 days.
/// Round 2 is cancelled under a revision that keeps results for 30 days and
/// accountability for `accountability_days`. Forty days then pass and expired
/// rows are erased. Returns the older service, the shorter one and both rounds.
async fn c2_expired_later_round(
    fixture: &Fixture,
    label: &str,
    accountability_days: u32,
) -> (CaseworkService, CaseworkService, Uuid, Uuid) {
    let older = c2_resumption_service(fixture);
    let mut project = asks_project(true, true);
    project.project = ProjectIdentity::new("review-test".parse().unwrap(), "asks-2".to_owned());
    let policy = &mut project.review_policies[0];
    policy.version = "asks-2".to_owned();
    policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    policy.correctable = vec!["name".into()];
    policy.retention.terminal_retention_days = 30;
    policy.retention.accountability_retention_days = accountability_days;
    let shorter = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    let first = c2_returning_stage_round(fixture, &older, label).await;
    let second = c2_sod2_round(fixture, &shorter, label, 2).await;
    let mut subject = request(label, "ref").subject;
    subject.version = "2".into();
    subject.digest = ContentDigest::for_bytes(format!("{label}-2").as_bytes());
    shorter
        .cancel_review_request(
            &fixture.producer,
            second,
            ReviewCancelRequest {
                subject,
                reason: "No longer needed".into(),
            },
            &format!("cancel-{label}-2"),
        )
        .await
        .unwrap();
    for statement in [
        "UPDATE casework_review_requests SET created_at=created_at-interval '40 days',
             terminal_at=terminal_at-interval '40 days',
             result_available_until=result_available_until-interval '40 days',
             accountability_retained_until=accountability_retained_until-interval '40 days'
         WHERE request_id=ANY($1)",
        "UPDATE casework_review_results SET completed_at=completed_at-interval '40 days',
             available_until=available_until-interval '40 days'
         WHERE request_id=ANY($1)",
        "UPDATE casework_review_terminal_events SET completed_at=completed_at-interval '40 days',
             retained_until=retained_until-interval '40 days'
         WHERE request_id=ANY($1)",
    ] {
        fixture
            .database
            .execute(statement, &[&vec![first, second]])
            .await
            .unwrap();
    }
    shorter.erase_expired_reviews().await.unwrap();
    assert_eq!(
        c2_result_erased(fixture, first).await,
        Some(false),
        "round 1 is still retained"
    );
    (older, shorter, first, second)
}

/// Whether a request's result was erased, or None once its row is deleted.
async fn c2_result_erased(fixture: &Fixture, request_id: Uuid) -> Option<bool> {
    fixture
        .database
        .query_opt(
            "SELECT result_erased_at IS NOT NULL FROM casework_review_requests
             WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .map(|row| row.get(0))
}

#[tokio::test]
async fn c2_sod2_an_erased_later_round_stops_an_older_round_resuming() {
    // Round 3 returns to round 1's policy revision, so only the erased later
    // round stops it from resuming round 1.
    let fixture = fixture().await;
    let (older, _, _, second) = c2_expired_later_round(&fixture, "erased-later", 365).await;
    assert_eq!(c2_result_erased(&fixture, second).await, Some(true));
    let third = c2_sod2_round(&fixture, &older, "erased-later", 3).await;
    c2_assert_restarted(&fixture, third, "erased later round").await;
}

#[tokio::test]
async fn c2_a_deleted_later_round_does_not_let_an_older_round_resume() {
    // The producer names what changed since round 2. Round 2's row is gone,
    // so round 1 looks like the latest round, and what changed between rounds
    // 1 and 2 is named nowhere. Round 1 must not carry its approvals.
    let fixture = fixture().await;
    let (_, shorter, _, second) = c2_expired_later_round(&fixture, "deleted-later", 30).await;
    assert_eq!(c2_result_erased(&fixture, second).await, None);
    let third = c2_sod2_round(&fixture, &shorter, "deleted-later", 3).await;
    c2_assert_restarted(&fixture, third, "deleted later round").await;
}

/// A three-stage resuming policy under revision `version`, after `revise`.
fn c2_revision(
    fixture: &Fixture,
    version: &str,
    revise: impl FnOnce(&mut ReviewPolicy),
) -> CaseworkService {
    let mut project = asks_project(true, true);
    project.project = ProjectIdentity::new("review-test".parse().unwrap(), version.to_owned());
    let policy = &mut project.review_policies[0];
    policy.version = version.to_owned();
    policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    policy.correctable = vec!["name".into()];
    let mut tertiary = policy.stages[1].clone();
    tertiary.id = "tertiary".into();
    policy.stages.push(tertiary);
    revise(policy);
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap()
}

#[tokio::test]
async fn c2_any_revised_policy_restarts_a_returned_round() {
    // reviewer_a approves stage 0 and reviewer_b returns at stage 1. Those
    // decisions met the first revision's rules, which a later revision may
    // have tightened, so a correctable change resumes only under the first.
    type Revise = fn(&mut ReviewPolicy);
    let cases: [(&str, &str, Revise, bool); 5] = [
        ("same-revision", "revision-1", |_| {}, true),
        ("version-only", "revision-2", |_| {}, false),
        (
            "raised-approvals",
            "revision-2",
            |policy| policy.stages[0].required_approvals = 2,
            false,
        ),
        (
            "reordered-stages",
            "revision-2",
            |policy| policy.stages.rotate_right(1),
            false,
        ),
        (
            "added-stage",
            "revision-2",
            |policy| {
                let mut extra = policy.stages[1].clone();
                extra.id = "extra".into();
                policy.stages.push(extra);
            },
            false,
        ),
    ];
    for (label, version, revise, resumes) in cases {
        let fixture = fixture().await;
        let earlier = c2_revision(&fixture, "revision-1", |_| {});
        c2_returning_stage_round(&fixture, &earlier, label).await;
        let next = c2_revision(&fixture, version, revise);
        let second = c2_sod2_round(&fixture, &next, label, 2).await;
        if resumes {
            assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1, "{label}");
        } else {
            let raised = label == "raised-approvals";
            assert_eq!(c2_sod2_active_stage(&fixture, second).await, 0, "{label}");
            assert!(
                c2_carried_approvals(&fixture, second).await.is_empty(),
                "{label}"
            );
            let tasks: i64 = fixture
                .database
                .query_one(
                    "SELECT count(*) FROM casework_review_tasks WHERE request_id=$1",
                    &[&second],
                )
                .await
                .unwrap()
                .get(0);
            assert_eq!(tasks, if raised { 2 } else { 1 }, "{label}");
        }
    }
}

/// The protocol carries answer times at microsecond precision.
fn now_micros() -> chrono::DateTime<Utc> {
    let now = Utc::now();
    now - TimeDelta::nanoseconds(i64::from(now.timestamp_subsec_nanos() % 1_000))
}

fn other_producer() -> ActorContext {
    actor("other-service", CaseworkActsAs::Requester, "other-producer")
}

#[tokio::test]
async fn c2_fix_old_answer_preserves_a_new_asks_waiting_marker() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "marker-round").await;
    let old = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("First?"),
            None,
            "",
            2,
            "old",
        )
        .await
        .unwrap();
    let due = now_micros() - TimeDelta::minutes(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[&old.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
        )
        .await
        .unwrap();
    service.process_due_review_clocks(100).await.unwrap();
    let current = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .unwrap();
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Second?"),
            None,
            "",
            current.revision,
            "new",
        )
        .await
        .unwrap();
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            old.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: due,
            },
            "old-answer",
        )
        .await
        .unwrap();
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("waiting"));
    assert_eq!(
        service
            .review_clocks(&fixture.producer, request_id, None, "")
            .await
            .unwrap()[0]
            .state,
        ReviewClockState::Paused
    );
}

#[tokio::test]
async fn c2_fix_recompute_preserves_the_pause() {
    let fixture = fixture().await;
    let mut project = activity_clock_project();
    project.trusted_producers[0].reads_asks = true;
    project.trusted_producers[0].completion = None;
    project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
        answer_within: Some(ElapsedDuration::Hours(1)),
        pause_clocks: true,
        ..Default::default()
    });
    project
        .access_profiles
        .push(profile("clock-admin", CaseworkActsAs::Administrator));
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    service
        .create_holiday_revision(
            &actor("admin", CaseworkActsAs::Administrator, "administrator"),
            &HolidaySetDocument {
                holiday_set: "office-holidays".into(),
                revision: 1,
                dates: Vec::new(),
            },
            "holidays",
        )
        .await
        .unwrap();
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "recompute-pause").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .unwrap();
    fixture.database.execute("UPDATE casework_review_clock_occurrences SET paused_at=paused_at-interval '2 hours' WHERE request_id=$1", &[&request_id]).await.unwrap();
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asked.ask.asked_at,
            },
            "answer",
        )
        .await
        .unwrap();
    let due = service
        .review_clocks(&fixture.producer, request_id, None, "")
        .await
        .unwrap()[0]
        .due_at;
    let admin = actor("clock-admin", CaseworkActsAs::Administrator, "clock-admin");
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
    assert_eq!(preview.tasks[0].deadline_at, due);
    service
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
    assert_eq!(
        service
            .review_clocks(&fixture.producer, request_id, None, "")
            .await
            .unwrap()[0]
            .due_at,
        due
    );
}

#[tokio::test]
async fn c2_fix_old_answer_preserves_the_newest_expired_asks_marker() {
    let fixture = fixture().await;
    let service = timed_asks_service(&fixture, true);
    let (request_id, task, create) =
        claimed_for_asks(&fixture, &service, "expired-marker-round").await;
    let mut asks = Vec::new();
    for (index, text) in ["First?", "Second?"].into_iter().enumerate() {
        let current = service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .unwrap();
        let asked = service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request(text),
                None,
                "",
                current.revision,
                &format!("ask-{index}"),
            )
            .await
            .unwrap();
        let due = now_micros() - TimeDelta::minutes(2 - index as i64);
        fixture
            .database
            .execute(
                "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
                &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
            )
            .await
            .unwrap();
        assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 1);
        asks.push((asked.ask.ask_id, due));
    }
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asks[0].0,
            ReviewAskAnswer {
                subject: create.subject.clone(),
                answered_at: asks[0].1,
            },
            "answer-old",
        )
        .await
        .unwrap();
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("expired"));
    assert_eq!(
        service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .unwrap()
            .marker,
        Some(ReviewTaskMarker::Expired)
    );
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asks[1].0,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asks[1].1,
            },
            "answer-newest",
        )
        .await
        .unwrap();
    assert_eq!(
        ask_marker(&fixture, task).await.as_deref(),
        Some("answered")
    );
}

async fn c2_later_round_fallback(lifecycle: &str) {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    c2_returning_stage_round(&fixture, &service, "latest-round").await;
    let mut next = bind_request(&service, request("latest-round", "ref-latest-round-2"));
    next.subject.version = "2".into();
    c2_changed_since_latest(&fixture, &mut next, &["name"]).await;
    next.subject.digest = ContentDigest::for_bytes(b"latest-round-2");
    let second = service
        .create_review_request(&fixture.producer, next.clone(), "create-second")
        .await
        .unwrap();
    if lifecycle == "cancelled" {
        service
            .cancel_review_request(
                &fixture.producer,
                second.accepted.request_id,
                ReviewCancelRequest {
                    subject: next.subject,
                    reason: "No longer needed".into(),
                },
                "cancel",
            )
            .await
            .unwrap();
    } else if lifecycle != "open" {
        let task = task_id(&fixture, second.accepted.request_id, 1).await;
        service
            .claim_review_task(&fixture.reviewer_b, task, None, "", 1, "claim")
            .await
            .unwrap();
        let decision = if lifecycle == "approved" {
            DecisionKind::Approve {
                outcome: "approved".into(),
                public_reason: None,
            }
        } else {
            DecisionKind::Reject {
                outcome: "incorrect".into(),
                public_reason: Some("Refused".into()),
                reason: Some("Refused".into()),
                result: Some(json!({"correction":"name"})),
            }
        };
        service
            .decide_review_task(
                &fixture.reviewer_b,
                task,
                ReviewTaskDecisionRequest { decision },
                None,
                "",
                2,
                "decide",
            )
            .await
            .unwrap();
    }
    let mut third = bind_request(&service, request("latest-round", "ref-latest-round-3"));
    third.subject.version = "3".into();
    c2_changed_since_latest(&fixture, &mut third, &["name"]).await;
    third.subject.digest = ContentDigest::for_bytes(b"latest-round-3");
    let third = service
        .create_review_request(&fixture.producer, third, "create-third")
        .await
        .unwrap();
    let stage: i32 = fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&third.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        stage, 0,
        "latest {lifecycle} round must prevent reuse of an older return"
    );
}

#[tokio::test]
async fn c2_fix_latest_approved_round_starts_at_first_stage() {
    c2_later_round_fallback("approved").await;
}
#[tokio::test]
async fn c2_fix_latest_cancelled_round_starts_at_first_stage() {
    c2_later_round_fallback("cancelled").await;
}
#[tokio::test]
async fn c2_fix_latest_rejected_round_starts_at_first_stage() {
    c2_later_round_fallback("rejected").await;
}
#[tokio::test]
async fn c2_fix_latest_open_round_starts_at_first_stage() {
    c2_later_round_fallback("open").await;
}

#[tokio::test]
async fn c2_fix_resumption_isolates_subject_and_policy() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    c2_returning_stage_round(&fixture, &service, "isolated-return").await;
    assert_eq!(
        c2_next_round_stage(&fixture, &service, "other-subject").await,
        0
    );
    let mut project = asks_project(true, true);
    project.review_policies[0].id = "other-policy".into();
    for producer in &mut project.trusted_producers {
        producer.review_policies = vec!["other-policy".into()];
    }
    project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    project.review_policies[0].correctable = vec!["name".into()];
    let other = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    // A correctable change, so only the policy isolation restarts it.
    let mut next = request("isolated-return", "ref-other-policy");
    next.policy.id = "other-policy".into();
    c2_changed_since_latest(&fixture, &mut next, &["name"]).await;
    let next = bind_request(&other, next);
    let next = other
        .create_review_request(&fixture.producer, next, "other-policy")
        .await
        .unwrap();
    let stage: i32 = fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&next.accepted.request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stage, 0);
}

/// Two rounds under a resuming policy that names `correctable`: round 1
/// returns at stage 1 after reviewer_a approved stage 0, and round 2 reports
/// `changed` inputs. Returns the service, round 1 and round 2.
async fn c2_carry_rounds(
    fixture: &Fixture,
    label: &str,
    correctable: &[&str],
    changed: Option<&[&str]>,
) -> (CaseworkService, Uuid, Uuid) {
    let mut project = asks_project(true, true);
    project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    project.review_policies[0].correctable =
        correctable.iter().map(|name| (*name).to_owned()).collect();
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    let earlier = c2_returning_stage_round(fixture, &service, label).await;
    let mut next = bind_request(&service, request(label, &format!("ref-{label}-2")));
    next.subject.version = "2".into();
    next.subject.digest = ContentDigest::for_bytes(format!("{label}-2").as_bytes());
    if let Some(names) = changed {
        c2_changed_since_latest(fixture, &mut next, names).await;
    }
    let resumed = service
        .create_review_request(&fixture.producer, next, &format!("create-{label}-2"))
        .await
        .unwrap()
        .accepted
        .request_id;
    (service, earlier, resumed)
}

/// Each carried approval of a request: stage, person, the request it was
/// given on, the digest approved and the digest carried to.
async fn c2_carried_approvals(
    fixture: &Fixture,
    request_id: Uuid,
) -> Vec<(i32, String, Uuid, String, String)> {
    fixture
        .database
        .query(
            "SELECT stage_index,actor_subject,from_request_id,approved_digest,carried_digest
             FROM casework_review_carried_approvals WHERE request_id=$1
             ORDER BY stage_index,actor_subject",
            &[&request_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| (row.get(0), row.get(1), row.get(2), row.get(3), row.get(4)))
        .collect()
}

async fn c2_subject_digest(fixture: &Fixture, request_id: Uuid) -> String {
    fixture
        .database
        .query_one(
            "SELECT subject_digest FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0)
}

/// The request started at the first stage as a fresh review: one stage-0
/// task, nothing carried, no resumption and no earlier reviewers excluded.
async fn c2_assert_restarted(fixture: &Fixture, request_id: Uuid, case: &str) {
    assert_eq!(c2_sod2_active_stage(fixture, request_id).await, 0, "{case}");
    let stages = fixture
        .database
        .query(
            "SELECT stage_index FROM casework_review_tasks WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.get::<_, i32>(0))
        .collect::<Vec<_>>();
    assert_eq!(stages, [0], "{case}");
    assert!(
        c2_carried_approvals(fixture, request_id).await.is_empty(),
        "{case}"
    );
    let resumed: i64 = fixture
        .database
        .query_one(
            "SELECT (SELECT count(*) FROM casework_review_history
                     WHERE request_id=$1 AND kind='review-resumed-at-stage')
                  + (SELECT count(*) FROM casework_review_prior_stage_reviewers
                     WHERE request_id=$1)",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(resumed, 0, "{case}");
}

#[tokio::test]
async fn c2_correctable_change_resumes_with_earlier_approvals_carried_and_recorded() {
    let fixture = fixture().await;
    let (_, earlier, resumed) =
        c2_carry_rounds(&fixture, "carry", &["name", "address"], Some(&["name"])).await;
    assert_eq!(c2_sod2_active_stage(&fixture, resumed).await, 1);
    let approved = c2_subject_digest(&fixture, earlier).await;
    let carried = c2_subject_digest(&fixture, resumed).await;
    assert_ne!(approved, carried);
    assert_eq!(
        c2_carried_approvals(&fixture, resumed).await,
        [(0, "reviewer-a".to_owned(), earlier, approved, carried)],
        "reviewer_a's stage-0 approval is carried; the returning stage's own decisions are not"
    );
    let decisions: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE request_id=$1",
            &[&resumed],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(decisions, 0, "a carried approval is not a new decision");

    // An empty list says no input changed, so the approvals carry too.
    let same = self::fixture().await;
    let (_, _, unchanged) = c2_carry_rounds(&same, "carry-same", &["name"], Some(&[])).await;
    assert_eq!(c2_sod2_active_stage(&same, unchanged).await, 1);
    assert_eq!(c2_carried_approvals(&same, unchanged).await.len(), 1);

    // The carried approvals are erased with the resumed request's decisions.
    // A later round supersedes the resumed request; once its result expires,
    // its carried approvals are erased with its decisions.
    let erased = self::fixture().await;
    let (service, _, resumed) =
        c2_carry_rounds(&erased, "carry-erased", &["name"], Some(&["name"])).await;
    let mut third = bind_request(&service, request("carry-erased", "ref-carry-erased-3"));
    third.subject.version = "3".into();
    third.subject.digest = ContentDigest::for_bytes(b"carry-erased-3");
    service
        .create_review_request(&erased.producer, third, "create-carry-erased-3")
        .await
        .unwrap();
    assert_eq!(c2_carried_approvals(&erased, resumed).await.len(), 1);
    expire_review_results(&erased, &[resumed]).await;
    service.erase_expired_reviews().await.unwrap();
    assert!(c2_carried_approvals(&erased, resumed).await.is_empty());
}

#[tokio::test]
async fn c2_carried_approvals_keep_the_request_and_digest_they_were_given_on() {
    let fixture = fixture().await;
    let service = c2_sod2_service(
        &fixture,
        &[("tertiary", ReviewNegativeDecisionMode::Settle)],
    );
    let reviewer_c = c2_sod2_member(&fixture, "reviewer-c").await;
    let reviewer_d = c2_sod2_member(&fixture, "reviewer-d").await;
    let first = c2_returning_stage_round(&fixture, &service, "chain").await;
    let second = c2_sod2_round(&fixture, &service, "chain", 2).await;
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_c,
        task_id(&fixture, second, 1).await,
        c2_sod2_approve(),
        "chain-2-secondary",
    )
    .await;
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_d,
        task_id(&fixture, second, 2).await,
        c2_sod2_return(),
        "chain-2-tertiary",
    )
    .await;
    let third = c2_sod2_round(&fixture, &service, "chain", 3).await;
    assert_eq!(c2_sod2_active_stage(&fixture, third).await, 2);
    let first_digest = c2_subject_digest(&fixture, first).await;
    let second_digest = c2_subject_digest(&fixture, second).await;
    let third_digest = c2_subject_digest(&fixture, third).await;
    assert_eq!(
        c2_carried_approvals(&fixture, third).await,
        [
            (
                0,
                "reviewer-a".to_owned(),
                first,
                first_digest,
                third_digest.clone()
            ),
            (
                1,
                "reviewer-c".to_owned(),
                second,
                second_digest,
                third_digest
            ),
        ]
    );
}

/// A resuming revision of the three-stage policy with its own `correctable`
/// list, so each list has its own policy digest.
fn c2_correctable_revision(
    fixture: &Fixture,
    version: &str,
    correctable: &[&str],
) -> CaseworkService {
    let mut project = asks_project(true, true);
    project.project = ProjectIdentity::new("review-test".parse().unwrap(), version.to_owned());
    let policy = &mut project.review_policies[0];
    policy.version = version.to_owned();
    policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    policy.correctable = correctable.iter().map(|name| (*name).to_owned()).collect();
    let mut tertiary = policy.stages[1].clone();
    tertiary.id = "tertiary".into();
    tertiary.negative_decisions = ReviewNegativeDecisionMode::Settle;
    policy.stages.push(tertiary);
    CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap()
}

/// Round 1 under v1 (name and address correctable): reviewer_a approves
/// stage 0 and reviewer_b returns at stage 1. Round 2 changes only the
/// address, resumes at stage 1 and carries reviewer_a's approval.
/// reviewer_c approves stage 1 and reviewer_d returns at stage 2.
#[tokio::test]
async fn c2_a_revised_policy_restarts_a_round_that_carried_approvals_under_the_old_one() {
    let fixture = fixture().await;
    let wide = c2_correctable_revision(&fixture, "narrow-1", &["name", "address"]);
    let reviewer_c = c2_sod2_member(&fixture, "reviewer-c").await;
    let reviewer_d = c2_sod2_member(&fixture, "reviewer-d").await;
    let first = c2_returning_stage_round(&fixture, &wide, "narrow").await;
    let mut next = bind_request(&wide, request("narrow", "ref-narrow-2"));
    next.subject.version = "2".into();
    next.subject.digest = ContentDigest::for_bytes(b"narrow-2");
    c2_changed_since_latest(&fixture, &mut next, &["address"]).await;
    let second = wide
        .create_review_request(&fixture.producer, next, "create-narrow-2")
        .await
        .unwrap()
        .accepted
        .request_id;
    assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1);
    assert_eq!(
        c2_carried_approvals(&fixture, second)
            .await
            .into_iter()
            .map(|row| (row.1, row.2))
            .collect::<Vec<_>>(),
        [("reviewer-a".to_owned(), first)]
    );
    c2_sod2_claim_and_decide(
        &wide,
        &reviewer_c,
        task_id(&fixture, second, 1).await,
        c2_sod2_approve(),
        "narrow-2-secondary",
    )
    .await;
    c2_sod2_claim_and_decide(
        &wide,
        &reviewer_d,
        task_id(&fixture, second, 2).await,
        c2_sod2_return(),
        "narrow-2-tertiary",
    )
    .await;

    // v2 no longer lists the address. Round 3 changes only the name, which
    // v2 still lists, but reviewer_a approved round 1 before the address
    // change that v2 says needs review. Round 3 therefore starts at the
    // first stage.
    let narrow = c2_correctable_revision(&fixture, "narrow-2", &["name"]);
    let third = c2_sod2_round(&fixture, &narrow, "narrow", 3).await;
    c2_assert_restarted(&fixture, third, "narrowed correctable").await;
}

#[tokio::test]
async fn c2_an_approval_by_the_new_initiator_on_an_initiator_excluding_stage_is_not_carried() {
    // reviewer_a approves stage 0, which excludes the initiator, and
    // reviewer_b returns at stage 1. A correctable resubmission that names
    // reviewer_a as its initiator would carry reviewer_a's approval of
    // content reviewer_a now initiates, so it starts at the first stage.
    // Another initiator resumes, and so does reviewer_a where stage 0 does
    // not exclude the initiator.
    for (initiator, stage_0_excludes, resumes) in [
        ("reviewer-a", true, false),
        ("initiator-2", true, true),
        ("reviewer-a", false, true),
    ] {
        let case = format!("{initiator}, stage 0 excludes the initiator: {stage_0_excludes}");
        let fixture = fixture().await;
        let mut project = asks_project(true, true);
        let policy = &mut project.review_policies[0];
        policy.resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
        policy.correctable = vec!["name".into()];
        policy.stages[0].exclude_initiator = stage_0_excludes;
        let service = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
        c2_returning_stage_round(&fixture, &service, "self-carry").await;
        let next = c2_round_initiated_by(&fixture, &service, "self-carry", 2, initiator).await;
        if resumes {
            assert_eq!(c2_sod2_active_stage(&fixture, next).await, 1, "{case}");
            assert_eq!(
                c2_carried_approvals(&fixture, next)
                    .await
                    .into_iter()
                    .map(|row| (row.0, row.1))
                    .collect::<Vec<_>>(),
                [(0, "reviewer-a".to_owned())],
                "{case}"
            );
        } else {
            c2_assert_restarted(&fixture, next, &case).await;
        }
    }
}

#[tokio::test]
async fn c2_an_approval_carried_twice_is_checked_against_the_new_initiator() {
    // reviewer_a approves stage 0 of round 1. Round 2 carries that approval
    // and returns at stage 2. Round 3 names reviewer_a as its initiator, so
    // the twice-carried stage-0 approval would stand for reviewer_a's own
    // content and round 3 starts at the first stage.
    let fixture = fixture().await;
    let service = c2_sod2_service(
        &fixture,
        &[("tertiary", ReviewNegativeDecisionMode::Settle)],
    );
    let reviewer_c = c2_sod2_member(&fixture, "reviewer-c").await;
    let reviewer_d = c2_sod2_member(&fixture, "reviewer-d").await;
    c2_returning_stage_round(&fixture, &service, "self-chain").await;
    let second = c2_sod2_round(&fixture, &service, "self-chain", 2).await;
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_c,
        task_id(&fixture, second, 1).await,
        c2_sod2_approve(),
        "self-chain-2-secondary",
    )
    .await;
    c2_sod2_claim_and_decide(
        &service,
        &reviewer_d,
        task_id(&fixture, second, 2).await,
        c2_sod2_return(),
        "self-chain-2-tertiary",
    )
    .await;
    let third = c2_round_initiated_by(&fixture, &service, "self-chain", 3, "reviewer-a").await;
    c2_assert_restarted(&fixture, third, "twice-carried approval by the initiator").await;
}

#[tokio::test]
async fn c2_a_change_to_an_input_that_is_not_correctable_restarts_at_the_first_stage() {
    let fixture = fixture().await;
    let (_, _, request_id) =
        c2_carry_rounds(&fixture, "not-correctable", &["name"], Some(&["address"])).await;
    c2_assert_restarted(&fixture, request_id, "not correctable").await;
}

#[tokio::test]
async fn c2_a_mixed_change_restarts_at_the_first_stage() {
    let fixture = fixture().await;
    let (_, _, request_id) =
        c2_carry_rounds(&fixture, "mixed", &["name"], Some(&["name", "address"])).await;
    c2_assert_restarted(&fixture, request_id, "mixed").await;
}

#[tokio::test]
async fn c2_a_resuming_policy_without_correctable_inputs_restarts_on_any_change() {
    for (label, changed) in [
        ("no-correctable", Some(&["name"][..])),
        ("no-correctable-unchanged", Some(&[][..])),
    ] {
        let fixture = fixture().await;
        let (_, _, request_id) = c2_carry_rounds(&fixture, label, &[], changed).await;
        c2_assert_restarted(&fixture, request_id, label).await;
    }
}

#[tokio::test]
async fn c2_a_resubmission_without_changed_inputs_from_an_older_sender_restarts() {
    let fixture = fixture().await;
    let (_, _, request_id) = c2_carry_rounds(&fixture, "older-sender", &["name"], None).await;
    c2_assert_restarted(&fixture, request_id, "older sender").await;
}

/// Report `names` as the inputs changed since the submission `compared`.
fn c2_changed_since(next: &mut ReviewCreateRequest, names: &[&str], compared: &ContentDigest) {
    next.changed_inputs = Some(names.iter().map(|name| (*name).to_owned()).collect());
    next.compared_submission_digest = Some(compared.clone());
}

/// Report `names` as the inputs changed since the latest round of the same
/// subject that Casework still holds, or the latest round of any subject, so
/// the compared submission is never what restarts the review.
async fn c2_changed_since_latest(
    fixture: &Fixture,
    next: &mut ReviewCreateRequest,
    names: &[&str],
) {
    let latest: Uuid = fixture
        .database
        .query_one(
            "SELECT request_id FROM casework_review_requests
             ORDER BY subject_id=$1 DESC,created_at DESC LIMIT 1",
            &[&next.subject.id],
        )
        .await
        .unwrap()
        .get(0);
    c2_changed_since(next, names, &c2_submission_digest(fixture, latest).await);
}

/// Version `version` of the subject `label`, reporting `names` as the inputs
/// changed since the submission `compared`.
async fn c2_submit_changed_since(
    service: &CaseworkService,
    producer: &ActorContext,
    label: &str,
    version: u32,
    names: &[&str],
    compared: &ContentDigest,
) -> ReviewCreateOutcome {
    let mut next = request(label, &format!("ref-{label}-{version}"));
    next.policy.version = None;
    next.policy.digest = None;
    next.subject.version = version.to_string();
    next.subject.digest = ContentDigest::for_bytes(format!("{label}-{version}").as_bytes());
    c2_changed_since(&mut next, names, compared);
    service
        .create_review_request(producer, next, &format!("create-{label}-{version}"))
        .await
        .unwrap()
}

/// The submission digest Casework stored for a request.
async fn c2_submission_digest(fixture: &Fixture, request_id: Uuid) -> ContentDigest {
    let digest: String = fixture
        .database
        .query_one(
            "SELECT submission_digest FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .unwrap()
        .get(0);
    ContentDigest::parse(&digest).unwrap()
}

#[tokio::test]
async fn c2_a_later_round_lost_to_a_database_restore_does_not_let_an_older_round_resume() {
    // Round 2 changes the address, which is not correctable. Casework is then
    // restored to a backup from before round 2. The producer still holds
    // round 2, so round 3 names only the name, and nothing tells Casework
    // that the address changed since round 1.
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "restored").await;
    let first_digest = c2_submission_digest(&fixture, first).await;
    let backup = schema_backup::SchemaBackup::take(&fixture.database).await;
    let second = c2_submit_changed_since(
        &service,
        &fixture.producer,
        "restored",
        2,
        &["address"],
        &first_digest,
    )
    .await
    .accepted;
    backup.restore(&fixture.database).await;
    assert_eq!(
        c2_result_erased(&fixture, second.request_id).await,
        None,
        "the restore lost round 2"
    );
    assert_eq!(c2_result_erased(&fixture, first).await, Some(false));
    let third = c2_submit_changed_since(
        &service,
        &fixture.producer,
        "restored",
        3,
        &["name"],
        &second.submission_digest,
    )
    .await
    .accepted
    .request_id;
    c2_assert_restarted(&fixture, third, "round 2 lost to a restore").await;
}

#[tokio::test]
async fn c2_a_restored_policy_revision_does_not_resume_past_another_producer_identity() {
    // The producer's service identity changes between rounds 1 and 2, then the
    // exact package of round 1 is restored. Round 2 is retained, but under
    // the other identity, so round 1 looks like the latest round again.
    let fixture = fixture().await;
    let restored = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &restored, "identity").await;
    let mut project = asks_project(true, true);
    project.review_policies[0].resubmission = ReviewResubmissionPolicy::ResumeAtReturningStage;
    project.review_policies[0].correctable = vec!["name".into()];
    project.trusted_producers[0].subject = "renamed-service".into();
    let renamed = CaseworkService::new(fixture.store.clone(), project, Vec::new()).unwrap();
    let second = c2_submit_changed_since(
        &renamed,
        &actor("renamed-service", CaseworkActsAs::Requester, "producer"),
        "identity",
        2,
        &["address"],
        &c2_submission_digest(&fixture, first).await,
    )
    .await
    .accepted;
    let third = c2_submit_changed_since(
        &restored,
        &fixture.producer,
        "identity",
        3,
        &["name"],
        &second.submission_digest,
    )
    .await
    .accepted
    .request_id;
    assert_eq!(
        c2_result_erased(&fixture, second.request_id).await,
        Some(false),
        "round 2 is still retained"
    );
    c2_assert_restarted(&fixture, third, "round 2 under another identity").await;
}

/// Hold round 2 of `label` before it reads round 1, then let round 1's result
/// expire. Round 2 read its clock before the expiry, so it may still resume
/// round 1, while erasure may already take it. Returns the connection whose
/// advisory lock holds round 2.
async fn c2_hold_round_2_and_expire<F>(
    fixture: &Fixture,
    label: &str,
    first: Uuid,
    create: std::pin::Pin<&mut F>,
) -> tokio_postgres::Client
where
    F: std::future::Future<Output = ReviewCreateOutcome>,
{
    let gate = connect_review_test_database(&review_test_database_url()).await;
    let holder: i32 = gate
        .query_one(
            "SELECT pg_backend_pid() FROM pg_advisory_lock(hashtextextended($1,0))",
            &[&format!(
                "registry\u{1f}registry\u{1f}record\u{1f}{label}\u{1f}registry-correction"
            )],
        )
        .await
        .unwrap()
        .get(0);
    tokio::select! {
        result = create => panic!("round 2 must wait on its subject lock: {result:?}"),
        _ = c2_wait_for_blocked_session(fixture, holder, "round 2 on its subject") => {}
    }
    let expired = now_micros();
    for statement in [
        "UPDATE casework_review_results
         SET completed_at=completed_at-interval '1 day',available_until=$2 WHERE request_id=$1",
        "UPDATE casework_review_terminal_events
         SET completed_at=completed_at-interval '1 day',retained_until=$2 WHERE request_id=$1",
        "UPDATE casework_review_requests
         SET terminal_at=terminal_at-interval '1 day',result_available_until=$2
         WHERE request_id=$1",
    ] {
        let updated = fixture
            .database
            .execute(statement, &[&first, &expired])
            .await
            .unwrap();
        assert_eq!(updated, 1);
    }
    gate
}

async fn c2_backend_pid(fixture: &Fixture) -> i32 {
    fixture
        .database
        .query_one("SELECT pg_backend_pid()", &[])
        .await
        .unwrap()
        .get(0)
}

#[tokio::test]
async fn c2_erasure_waits_for_a_resumption_that_already_selected_the_round() {
    // Round 2 has selected round 1 and stops before it copies the approvals.
    // Erasure must leave round 1 alone until round 2 commits; otherwise
    // round 2 resumes with no approval and no excluded reviewer.
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "race").await;
    let compared = c2_submission_digest(&fixture, first).await;
    let create =
        c2_submit_changed_since(&service, &fixture.producer, "race", 2, &["name"], &compared);
    tokio::pin!(create);
    let gate = c2_hold_round_2_and_expire(&fixture, "race", first, create.as_mut()).await;
    // An uncommitted reservation for the same version stops round 2 between
    // selecting round 1 and copying from it.
    let holder = c2_backend_pid(&fixture).await;
    fixture.database.batch_execute("BEGIN").await.unwrap();
    let reserved = fixture
        .database
        .execute(
            "INSERT INTO casework_review_submission_reservations(
                binding_digest,producer_id,source_namespace,subject_source,subject_type,
                subject_id,subject_version,policy_id,submission_digest,request_id,
                recovery_deadline,retained_until,created_at)
             SELECT $2,producer_id,source_namespace,subject_source,subject_type,
                    subject_id,'2',policy_id,submission_digest,NULL,
                    recovery_deadline,retained_until,created_at
             FROM casework_review_submission_reservations WHERE request_id=$1",
            &[
                &first,
                &ContentDigest::for_bytes(
                    b"registry\x1fregistry\x1frecord\x1frace\x1f2\x1fregistry-correction",
                )
                .as_str(),
            ],
        )
        .await
        .unwrap();
    assert_eq!(reserved, 1);
    drop(gate);
    tokio::select! {
        result = &mut create => panic!("round 2 must wait on its reservation: {result:?}"),
        _ = c2_wait_for_blocked_session(&fixture, holder, "round 2 on its reservation") => {}
    }
    service.erase_expired_reviews().await.unwrap();
    assert_eq!(
        c2_result_erased(&fixture, first).await,
        Some(false),
        "erasure skips the round while round 2 holds it"
    );
    release_lock(&fixture).await;
    let second = create.await.accepted.request_id;
    assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1);
    assert_eq!(
        c2_carried_approvals(&fixture, second)
            .await
            .into_iter()
            .map(|row| (row.0, row.1))
            .collect::<Vec<_>>(),
        [(0, "reviewer-a".to_owned())],
        "a resumed round carries the approval it resumed on"
    );
    let excluded: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_prior_stage_reviewers WHERE request_id=$1",
            &[&second],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(excluded, 2);
    service.erase_expired_reviews().await.unwrap();
    assert_eq!(c2_result_erased(&fixture, first).await, Some(true));
}

#[tokio::test]
async fn c2_a_resubmission_restarts_when_erasure_takes_the_round_first() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "race").await;
    let compared = c2_submission_digest(&fixture, first).await;
    let create =
        c2_submit_changed_since(&service, &fixture.producer, "race", 2, &["name"], &compared);
    tokio::pin!(create);
    let gate = c2_hold_round_2_and_expire(&fixture, "race", first, create.as_mut()).await;
    // Erasure holds round 1 and stops on the drafts table before it commits.
    let holder = c2_backend_pid(&fixture).await;
    hold_lock(&fixture, "casework_review_task_drafts").await;
    let erase = service.erase_expired_reviews();
    tokio::pin!(erase);
    let eraser = tokio::select! {
        result = &mut erase => panic!("erasure must wait on the drafts: {result:?}"),
        pid = c2_wait_for_blocked_session(&fixture, holder, "erasure on the drafts") => pid,
    };
    drop(gate);
    tokio::select! {
        result = &mut create => panic!("round 2 must wait behind erasure: {result:?}"),
        _ = c2_wait_for_blocked_session(&fixture, eraser, "round 2 behind erasure") => {}
    }
    release_lock(&fixture).await;
    let (erased, second) = tokio::join!(erase, create);
    erased.unwrap();
    assert_eq!(c2_result_erased(&fixture, first).await, Some(true));
    c2_assert_restarted(&fixture, second.accepted.request_id, "round 1 erased first").await;
}

#[tokio::test]
async fn c2_changed_inputs_resume_only_beside_the_compared_submission() {
    // Each request names one correctable change. Only the one that also names
    // round 1's submission digest resumes it.
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    for (label, resumes) in [
        ("no-digest", false),
        ("wrong-digest", false),
        ("same", true),
    ] {
        let first = c2_returning_stage_round(&fixture, &service, label).await;
        let mut next = bind_request(&service, request(label, &format!("ref-{label}-2")));
        next.subject.version = "2".into();
        next.subject.digest = ContentDigest::for_bytes(format!("{label}-2").as_bytes());
        c2_changed_since(
            &mut next,
            &["name"],
            &c2_submission_digest(&fixture, first).await,
        );
        match label {
            "no-digest" => next.compared_submission_digest = None,
            // The subject digest of the same round names content, not the
            // submission Casework reviewed.
            "wrong-digest" => {
                next.compared_submission_digest =
                    Some(ContentDigest::parse(&c2_subject_digest(&fixture, first).await).unwrap());
            }
            _ => {}
        }
        let second = service
            .create_review_request(&fixture.producer, next, &format!("create-{label}-2"))
            .await
            .unwrap()
            .accepted
            .request_id;
        if resumes {
            assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1, "{label}");
            assert_eq!(c2_carried_approvals(&fixture, second).await.len(), 1);
        } else {
            c2_assert_restarted(&fixture, second, label).await;
        }
    }
}

#[tokio::test]
async fn c2_a_resubmission_compared_with_an_older_round_restarts() {
    // The producer's database is restored to a backup from before round 2, so
    // it compares round 3 with round 1. Casework still holds round 2, which
    // was returned at the same stage, and must not resume it.
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "older-round").await;
    let compared = c2_submission_digest(&fixture, first).await;
    let second = c2_submit_changed_since(
        &service,
        &fixture.producer,
        "older-round",
        2,
        &["name"],
        &compared,
    )
    .await
    .accepted
    .request_id;
    assert_eq!(c2_sod2_active_stage(&fixture, second).await, 1);
    c2_sod2_claim_and_decide(
        &service,
        &fixture.reviewer_b,
        task_id(&fixture, second, 1).await,
        c2_sod2_return(),
        "older-round-2",
    )
    .await;
    let third = c2_submit_changed_since(
        &service,
        &fixture.producer,
        "older-round",
        3,
        &["name"],
        &compared,
    )
    .await
    .accepted
    .request_id;
    c2_assert_restarted(&fixture, third, "compared with round 1, not round 2").await;
}

#[tokio::test]
async fn c2_a_compared_submission_without_changed_inputs_is_refused() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "digest-only").await;
    let mut next = bind_request(&service, request("digest-only", "ref-digest-only-2"));
    next.subject.version = "2".into();
    next.compared_submission_digest = Some(c2_submission_digest(&fixture, first).await);
    assert!(matches!(
        service
            .create_review_request(&fixture.producer, next, "create-digest-only-2")
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
}

#[tokio::test]
async fn c2_a_replayed_resubmission_keeps_its_result_and_binds_the_compared_submission() {
    let fixture = fixture().await;
    let service = c2_resumption_service(&fixture);
    let first = c2_returning_stage_round(&fixture, &service, "replay").await;
    let mut next = bind_request(&service, request("replay", "ref-replay-2"));
    next.subject.version = "2".into();
    next.subject.digest = ContentDigest::for_bytes(b"replay-2");
    let compared = c2_submission_digest(&fixture, first).await;
    c2_changed_since(&mut next, &["name"], &compared);
    let created = service
        .create_review_request(&fixture.producer, next.clone(), "create-replay-2")
        .await
        .unwrap();
    assert_eq!(
        c2_sod2_active_stage(&fixture, created.accepted.request_id).await,
        1
    );
    // Round 1 is erased, so the same submission would restart if it were
    // decided again. A replay answers from the first acceptance instead,
    // under the same key and under another one.
    expire_review_results(&fixture, &[first]).await;
    service.erase_expired_reviews().await.unwrap();
    for key in ["create-replay-2", "create-replay-2-again"] {
        let replayed = service
            .create_review_request(&fixture.producer, next.clone(), key)
            .await
            .unwrap();
        assert!(replayed.recovered, "{key}");
        assert_eq!(replayed.accepted, created.accepted, "{key}");
    }
    assert_eq!(
        c2_carried_approvals(&fixture, created.accepted.request_id)
            .await
            .len(),
        1
    );
    // The digest is part of the submission: another one, or none, is a
    // different submission of the same version.
    for digest in [None, Some(ContentDigest::for_bytes(b"another round"))] {
        let mut altered = next.clone();
        altered.compared_submission_digest = digest;
        for (key, reused) in [("create-replay-2", true), ("create-replay-2-other", false)] {
            let refused = service
                .create_review_request(&fixture.producer, altered.clone(), key)
                .await;
            assert!(
                if reused {
                    matches!(refused, Err(ReviewRuntimeError::IdempotencyConflict))
                } else {
                    matches!(refused, Err(ReviewRuntimeError::SubmissionConflict))
                },
                "{key}: {refused:?}"
            );
        }
    }
}

#[tokio::test]
async fn c2_fix_pause_expiry_and_resume_are_audited_in_both_orders() {
    for expiry_first in [true, false] {
        let fixture = fixture().await;
        let mut project = asks_project(true, true);
        project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
            answer_within: Some(ElapsedDuration::Hours(1)),
            pause_clocks: true,
            ..Default::default()
        });
        let (service, audit) = service_with_audit(&fixture, project);
        let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ordered-race").await;
        let asked = service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Why?"),
                None,
                "",
                2,
                "ask",
            )
            .await
            .unwrap();
        assert_eq!(audit.responses("review-clock-paused").len(), 1);
        let due = now_micros() - TimeDelta::minutes(1);
        fixture
            .database
            .execute(
                "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
                &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
            )
            .await
            .unwrap();
        fixture.database.batch_execute("BEGIN").await.unwrap();
        let lock_holder: i32 = if expiry_first {
            fixture
                .database
                .query_one(
                    "SELECT pg_backend_pid() FROM casework_review_clock_occurrences
                     WHERE request_id=$1 FOR UPDATE",
                    &[&request_id],
                )
                .await
                .expect("lock the paused clock")
                .get(0)
        } else {
            fixture
                .database
                .query_one(
                    "SELECT pg_backend_pid() FROM casework_review_asks WHERE ask_id=$1 FOR UPDATE",
                    &[&asked.ask.ask_id],
                )
                .await
                .expect("lock the open ask")
                .get(0)
        };
        let answer = service.answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: due,
            },
            "answer",
        );
        let expiry = service.process_due_review_clocks(100);
        tokio::pin!(answer, expiry);
        if expiry_first {
            let expiry_pid = tokio::select! {
                result = &mut expiry => panic!("expiry must wait on the clock lock: {result:?}"),
                pid = c2_wait_for_blocked_session(&fixture, lock_holder, "expiry on the clock") => pid,
            };
            tokio::select! {
                result = &mut answer => panic!("answer must wait behind expiry: {result:?}"),
                _ = c2_wait_for_blocked_session(&fixture, expiry_pid, "answer behind expiry") => {}
            }
            release_lock(&fixture).await;
            let (expiry, answer) = tokio::join!(&mut expiry, &mut answer);
            assert_eq!(expiry.unwrap(), 1);
            assert_eq!(answer.unwrap().state, ReviewAskState::Answered);
        } else {
            tokio::select! {
                result = &mut answer => panic!("answer must wait on the ask lock: {result:?}"),
                _ = c2_wait_for_blocked_session(&fixture, lock_holder, "answer on the ask") => {}
            }
            assert_eq!(
                expiry.await.unwrap(),
                0,
                "expiry skips the request locked by the answer"
            );
            release_lock(&fixture).await;
            assert_eq!(answer.await.unwrap().state, ReviewAskState::Answered);
        }
        assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
        assert_eq!(
            audit.responses("review-ask-expired").len(),
            usize::from(expiry_first)
        );
        assert_eq!(audit.responses("review-clock-resumed").len(), 1);
        assert_eq!(
            ask_changes(&fixture, request_id).await,
            if expiry_first {
                vec!["opened", "expired", "answered"]
            } else {
                vec!["opened", "answered"]
            }
        );
    }
}

async fn c2_wait_for_blocked_session(fixture: &Fixture, blocker_pid: i32, phase: &str) -> i32 {
    // The producer feed advisory lock can also block operations across schemas.
    // Require the intended blocker before advancing the other operation.
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            fixture
                .database
                .batch_execute("SELECT pg_stat_clear_snapshot()")
                .await
                .expect("refresh the activity snapshot in the lock-holding transaction");
            if let Some(row) = fixture
                .database
                .query_opt(
                    "SELECT pid FROM pg_stat_activity
                     WHERE datname=current_database() AND application_name=$1
                       AND $2=ANY(pg_blocking_pids(pid))",
                    &[&fixture.application_name, &blocker_pid],
                )
                .await
                .expect("inspect the database lock dependency")
            {
                return row.get(0);
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {phase} (blocker PID {blocker_pid})"))
}

#[tokio::test]
async fn c2_fix_cancellation_and_supersession_resume_paused_clocks() {
    for supersede in [false, true] {
        let fixture = fixture().await;
        let mut project = asks_project(true, true);
        project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
            answer_within: Some(ElapsedDuration::Hours(1)),
            pause_clocks: true,
            ..Default::default()
        });
        let (service, audit) = service_with_audit(&fixture, project);
        let (request_id, task, create) = claimed_for_asks(&fixture, &service, "close-paused").await;
        service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Why?"),
                None,
                "",
                2,
                "ask",
            )
            .await
            .unwrap();
        if supersede {
            let mut next = create;
            next.requester_reference = "superseding-ref".into();
            next.subject.version = "2".into();
            next.subject.digest = ContentDigest::for_bytes(b"superseding");
            service
                .create_review_request(&fixture.producer, next, "supersede")
                .await
                .unwrap();
        } else {
            service
                .cancel_review_request(
                    &fixture.producer,
                    request_id,
                    ReviewCancelRequest {
                        subject: create.subject,
                        reason: "Withdrawn".into(),
                    },
                    "cancel",
                )
                .await
                .unwrap();
        }
        assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
        let paused:i64 = fixture.database.query_one("SELECT count(*) FROM casework_review_clock_occurrences WHERE request_id=$1 AND (state='paused' OR paused_at IS NOT NULL OR paused_ask_id IS NOT NULL)", &[&request_id]).await.unwrap().get(0);
        assert_eq!(paused, 0);
        assert_eq!(
            audit
                .responses(if supersede {
                    "clock-resumed"
                } else {
                    "review-clock-resumed"
                })
                .len(),
            1
        );
    }
}

fn ask_request(text: &str) -> ReviewTaskAskRequest {
    ReviewTaskAskRequest {
        text: text.to_owned(),
        wants: vec![
            registry_casework_core::ReviewAskWant::Answer {},
            registry_casework_core::ReviewAskWant::Document {},
        ],
    }
}

/// A review at its first stage, claimed by reviewer A. The task is at revision 2.
async fn claimed_for_asks(
    fixture: &Fixture,
    service: &CaseworkService,
    label: &str,
) -> (Uuid, Uuid, ReviewCreateRequest) {
    let create = bind_request(service, request(label, &format!("ref-{label}")));
    let created = service
        .create_review_request(
            &fixture.producer,
            create.clone(),
            &format!("create-{label}"),
        )
        .await
        .expect("create review");
    let request_id = created.accepted.request_id;
    let task = task_id(fixture, request_id, 0).await;
    service
        .claim_review_task(
            &fixture.reviewer_a,
            task,
            None,
            "",
            1,
            &format!("claim-{label}"),
        )
        .await
        .expect("claim review task");
    (request_id, task, create)
}

async fn ask_states(fixture: &Fixture, request_id: Uuid) -> Vec<String> {
    fixture
        .database
        .query(
            "SELECT state FROM casework_review_asks WHERE request_id=$1 ORDER BY asked_at",
            &[&request_id],
        )
        .await
        .expect("ask states")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

async fn ask_marker(fixture: &Fixture, task: Uuid) -> Option<String> {
    fixture
        .database
        .query_one(
            "SELECT ask_marker FROM casework_review_tasks WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("ask marker")
        .get(0)
}

async fn ask_changes(fixture: &Fixture, request_id: Uuid) -> Vec<String> {
    fixture
        .database
        .query(
            "SELECT change FROM casework_review_ask_events WHERE request_id=$1 ORDER BY feed_position",
            &[&request_id],
        )
        .await
        .expect("ask events")
        .iter()
        .map(|row| row.get(0))
        .collect()
}

#[tokio::test]
async fn the_holder_asks_the_applicant_and_the_producer_reads_the_ask() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-open").await;

    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Send the signed form."),
            None,
            "",
            2,
            "ask-1",
        )
        .await
        .expect("holder asks");
    assert_eq!(asked.task.revision, 3);
    assert_eq!(
        asked.task.marker,
        Some(registry_casework_core::ReviewTaskMarker::Waiting)
    );
    assert!(
        matches!(asked.task.state, ReviewTaskState::Held { ref holder }
        if holder == &fixture.reviewer_a.principal)
    );
    assert_eq!(
        asked.ask.state,
        registry_casework_core::ReviewAskState::Open
    );
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);
    assert_eq!(ask_changes(&fixture, request_id).await, ["opened"]);
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("waiting"));

    // The history row names the ask and holds no text.
    let history = fixture
        .database
        .query_one(
            "SELECT detail::text FROM casework_review_history
             WHERE request_id=$1 AND kind='ask-opened'",
            &[&request_id],
        )
        .await
        .expect("ask-opened history")
        .get::<_, String>(0);
    assert!(history.contains(&asked.ask.ask_id.to_string()));
    assert!(!history.contains("signed form"));

    // The producer sees it in its feed and reads it; another producer does not.
    let feed = service
        .review_ask_feed(&fixture.producer, None, 10)
        .await
        .expect("feed");
    assert_eq!(feed.items.len(), 1);
    assert_eq!(feed.items[0].ask_id, asked.ask.ask_id);
    assert!(service
        .review_ask_feed(&other_producer(), None, 10)
        .await
        .expect("other feed")
        .items
        .is_empty());
    let read = service
        .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
        .await
        .expect("read ask");
    assert_eq!(read, asked.ask);
    assert!(matches!(
        service
            .review_ask(&other_producer(), request_id, asked.ask.ask_id)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert!(matches!(
        service
            .review_ask(&fixture.producer, request_id, Uuid::new_v4())
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));

    // The context lists the ask for the reviewer, and the task carries its marker.
    let context = service
        .review_task_context(&fixture.reviewer_a, task, None, "")
        .await
        .expect("context");
    assert_eq!(context.asks.len(), 1);
    assert_eq!(context.asks[0].task_id, task);
    assert_eq!(context.asks[0].text, "Send the signed form.");
    let read_task = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("task");
    assert_eq!(
        read_task.marker,
        Some(registry_casework_core::ReviewTaskMarker::Waiting)
    );

    // An exact replay under the same key returns the stored response.
    let replay = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Send the signed form."),
            None,
            "",
            2,
            "ask-1",
        )
        .await
        .expect("replay");
    assert_eq!(replay, asked);
    assert_eq!(ask_states(&fixture, request_id).await.len(), 1);
}

#[tokio::test]
async fn an_answer_required_stage_refuses_approval_until_the_ask_is_answered() {
    let fixture = fixture().await;
    let project = asks_project(true, true);
    let mut authored = serde_json::to_value(project).expect("encode asks project");
    authored["reviewPolicies"]["registry-correction"]["stages"][0]["asks"]
        ["requireAnswerBeforeApproval"] = json!(true);
    let project = serde_json::from_value(authored).expect("answer-required asks policy");
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new())
        .expect("answer-required asks service");
    let (request_id, task, create) =
        claimed_for_asks(&fixture, &service, "ask-answer-required").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Complete the requested form."),
            None,
            "",
            2,
            "ask-answer-required",
        )
        .await
        .expect("open required ask");

    let refused = service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            asked.task.revision,
            "approve-before-answer",
        )
        .await
        .expect_err("approval must wait for the required answer");
    assert!(matches!(
        refused,
        ReviewRuntimeError::ReviewAskAnswerRequired
    ));
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("waiting"));
    let decisions: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("decision count")
        .get(0);
    assert_eq!(decisions, 0, "the refused approval must write no decision");

    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asked.ask.asked_at,
            },
            "answer-required-ask",
        )
        .await
        .expect("answer required ask");
    let answered = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("answered task");
    assert_eq!(answered.marker, Some(ReviewTaskMarker::Answered));
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            answered.revision,
            "approve-after-answer",
        )
        .await
        .expect("approval after the answer");
}

async fn task_with_expired_required_ask(
    fixture: &Fixture,
) -> (
    CaseworkService,
    ReviewCreateRequest,
    registry_casework_core::ReviewTask,
) {
    let project = asks_project(true, true);
    let mut authored = serde_json::to_value(project).expect("encode asks project");
    authored["reviewPolicies"]["registry-correction"]["stages"][0]["asks"]
        ["requireAnswerBeforeApproval"] = json!(true);
    authored["reviewPolicies"]["registry-correction"]["stages"][0]["asks"]["answerWithin"] =
        json!({"hours": 1});
    let project = serde_json::from_value(authored).expect("timed answer-required asks policy");
    let service = CaseworkService::new(fixture.store.clone(), project, Vec::new())
        .expect("timed answer-required asks service");

    let (request_id, task, create) =
        claimed_for_asks(fixture, &service, "ask-answer-required-expired").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Complete the requested form."),
            None,
            "",
            2,
            "ask-answer-required-expired",
        )
        .await
        .expect("open timed required ask");
    let due = now_micros() - TimeDelta::minutes(1);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[&asked.ask.ask_id, &(due - TimeDelta::hours(1)), &due],
        )
        .await
        .expect("make required ask due");
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 1);
    let expired = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("expired task");
    assert_eq!(expired.marker, Some(ReviewTaskMarker::Expired));
    assert_eq!(ask_states(fixture, request_id).await, ["expired"]);
    (service, create, expired)
}

#[tokio::test]
async fn an_answered_newer_ask_supersedes_an_older_expired_ask_for_approval() {
    let fixture = fixture().await;
    let (service, create, expired) = task_with_expired_required_ask(&fixture).await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            expired.task_id,
            ask_request("Send the updated form."),
            None,
            "",
            expired.revision,
            "ask-after-expiry",
        )
        .await
        .expect("open a newer ask on the same task");
    service
        .answer_review_ask(
            &fixture.producer,
            expired.request_id,
            asked.ask.ask_id,
            ReviewAskAnswer {
                subject: create.subject,
                answered_at: asked.ask.asked_at,
            },
            "answer-newer-ask",
        )
        .await
        .expect("answer the newer ask");
    assert_eq!(
        ask_states(&fixture, expired.request_id).await,
        ["expired", "answered"]
    );
    let answered = service
        .review_task(&fixture.reviewer_a, expired.task_id, None, "")
        .await
        .expect("answered task");
    assert_eq!(answered.marker, Some(ReviewTaskMarker::Answered));
    service
        .decide_review_task(
            &fixture.reviewer_a,
            expired.task_id,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            answered.revision,
            "approve-after-newer-answer",
        )
        .await
        .expect("the older expired ask does not block approval");
}

#[tokio::test]
async fn an_answer_required_stage_refuses_expired_approval_but_allows_negative_decisions() {
    let fixture = fixture().await;
    let (service, _, expired) = task_with_expired_required_ask(&fixture).await;
    let task = expired.task_id;
    let request_id = expired.request_id;
    assert!(matches!(
        service
            .decide_review_task(
                &fixture.reviewer_a,
                task,
                ReviewTaskDecisionRequest {
                    decision: DecisionKind::Approve {
                        outcome: "approved".into(),
                        public_reason: None,
                    },
                },
                None,
                "",
                expired.revision,
                "approve-after-expiry",
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskAnswerRequired)
    ));
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::ChangesRequested {
                    outcome: "needs-correction".into(),
                    public_reason: Some("Complete the requested form.".into()),
                    reason: Some("Required reply missing.".into()),
                    result: Some(json!({"correction": "follow-up"})),
                },
            },
            None,
            "",
            expired.revision,
            "return-after-expiry",
        )
        .await
        .expect("returning the request remains available");
    assert_eq!(ask_states(&fixture, request_id).await, ["expired"]);

    let (request_id, task, _) =
        claimed_for_asks(&fixture, &service, "ask-answer-required-reject").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Complete the requested form."),
            None,
            "",
            2,
            "ask-answer-required-reject",
        )
        .await
        .expect("open required ask before rejection");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".into(),
                    public_reason: Some("The filing cannot be accepted.".into()),
                    reason: Some("The filing is invalid.".into()),
                    result: Some(json!({"correction": "invalid-filing"})),
                },
            },
            None,
            "",
            3,
            "reject-with-required-ask",
        )
        .await
        .expect("rejection remains available");
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
}

#[tokio::test]
async fn an_ask_is_refused_unless_every_condition_holds() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);

    // Unclaimed task.
    let created = service
        .create_review_request(
            &fixture.producer,
            bind_request(&service, request("ask-unclaimed", "ref-unclaimed")),
            "create-unclaimed",
        )
        .await
        .expect("create");
    let unclaimed = task_id(&fixture, created.accepted.request_id, 0).await;
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_a,
                unclaimed,
                ask_request("Why?"),
                None,
                "",
                1,
                "k"
            )
            .await,
        Err(ReviewRuntimeError::TaskNotHeld)
    ));

    // Not the holder, stale revision, then a second open ask.
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-refusals").await;
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_b,
                task,
                ask_request("Why?"),
                None,
                "",
                2,
                "k-b"
            )
            .await,
        Err(ReviewRuntimeError::TaskNotHeld)
    ));
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Why?"),
                None,
                "",
                1,
                "k-stale"
            )
            .await,
        Err(ReviewRuntimeError::RevisionConflict)
    ));
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "k-first",
        )
        .await
        .expect("first ask");
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Again?"),
                None,
                "",
                3,
                "k-second"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskAlreadyOpen)
    ));
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);

    // Invalid text and wants.
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("  "),
                None,
                "",
                3,
                "k-empty"
            )
            .await,
        Err(ReviewRuntimeError::Invalid)
    ));
}

#[tokio::test]
async fn an_ask_needs_a_stage_that_offers_it_and_a_producer_that_reads_it() {
    let fixture = fixture().await;
    // A policy without asks behaves as before: the stage offers none.
    let plain = asks_service(&fixture, false, true);
    let (_, task, _) = claimed_for_asks(&fixture, &plain, "ask-plain").await;
    assert!(matches!(
        plain
            .ask_applicant(
                &fixture.reviewer_a,
                task,
                ask_request("Why?"),
                None,
                "",
                2,
                "k"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOffered)
    ));
    assert_eq!(ask_marker(&fixture, task).await, None);

    // The stage offers asks and the producer does not read them.
    // A project that checks refuses this combination, so the runtime check
    // answers for a request accepted under an earlier project.
    let reading = asks_service(&fixture, true, true);
    let (_, task, _) = claimed_for_asks(&fixture, &reading, "ask-deaf").await;
    let deaf = asks_service(&fixture, true, false);
    assert!(matches!(
        deaf.ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "k"
        )
        .await,
        Err(ReviewRuntimeError::ReviewAskProducerUnsupported)
    ));
}

#[tokio::test]
async fn an_ask_from_a_task_that_left_the_active_stage_is_refused_and_a_later_stage_offers_none() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, first, _) = claimed_for_asks(&fixture, &service, "ask-stage").await;
    service
        .decide_review_task(
            &fixture.reviewer_a,
            first,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            2,
            "decide-first",
        )
        .await
        .expect("advance the stage");
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_a,
                first,
                ask_request("Why?"),
                None,
                "",
                3,
                "k-old"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskTaskInactive)
    ));
    // The second stage declares no asks.
    let second = task_id(&fixture, request_id, 1).await;
    service
        .claim_review_task(&fixture.reviewer_b, second, None, "", 1, "claim-second")
        .await
        .expect("claim second stage");
    assert!(matches!(
        service
            .ask_applicant(
                &fixture.reviewer_b,
                second,
                ask_request("Why?"),
                None,
                "",
                2,
                "k-new"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOffered)
    ));
}

#[tokio::test]
async fn the_producer_answer_marks_the_task_answered_and_obeys_its_rules() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-answer").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Send the form."),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    let ask_id = asked.ask.ask_id;
    let answer = |at: chrono::DateTime<Utc>| registry_casework_core::ReviewAskAnswer {
        subject: create.subject.clone(),
        answered_at: at,
    };

    // Another producer cannot answer it: concealed.
    assert!(matches!(
        service
            .answer_review_ask(
                &other_producer(),
                request_id,
                ask_id,
                answer(now_micros()),
                "o-1"
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    // The subject must equal the request's binding.
    let mut moved = answer(now_micros());
    moved.subject.id = "another-subject".to_owned();
    assert!(matches!(
        service
            .answer_review_ask(&fixture.producer, request_id, ask_id, moved, "m-1")
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    // The ask must belong to the request.
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                Uuid::new_v4(),
                answer(now_micros()),
                "u-1"
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    // The answer time lies between the ask and a small skew ahead of now.
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                ask_id,
                answer(asked.ask.asked_at - TimeDelta::seconds(1)),
                "t-1"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskAnswerTimeInvalid)
    ));
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                ask_id,
                answer(now_micros() + TimeDelta::minutes(30)),
                "t-2"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskAnswerTimeInvalid)
    ));
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);
    assert_eq!(ask_marker(&fixture, task).await.as_deref(), Some("waiting"));

    let answered_at = now_micros();
    let answered = service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            ask_id,
            answer(answered_at),
            "a-1",
        )
        .await
        .expect("answer");
    assert_eq!(
        answered.state,
        registry_casework_core::ReviewAskState::Answered
    );
    // The response serves the stored microsecond time, as the read does.
    let stored = service
        .review_ask(&fixture.producer, request_id, ask_id)
        .await
        .expect("read answered ask");
    assert_eq!(stored, answered);
    assert_eq!(answered.answered_at, Some(answered_at));
    assert_eq!(
        ask_marker(&fixture, task).await.as_deref(),
        Some("answered")
    );
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "answered"]
    );
    // The task returns to its holder at the next revision.
    let task_now = service
        .review_task(&fixture.reviewer_a, task, None, "")
        .await
        .expect("task");
    assert_eq!(task_now.revision, 4);
    assert_eq!(
        task_now.marker,
        Some(registry_casework_core::ReviewTaskMarker::Answered)
    );
    assert!(matches!(task_now.state, ReviewTaskState::Held { .. }));
    let history: i64 = fixture
        .database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE request_id=$1 AND kind='ask-answered'",
            &[&request_id],
        )
        .await
        .expect("history")
        .get(0);
    assert_eq!(history, 1);

    // An exact replay returns the stored response and changes nothing.
    let replay = service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            ask_id,
            answer(answered_at),
            "a-1",
        )
        .await
        .expect("replay");
    assert_eq!(replay, answered);
    // A second answer under another key cannot reopen or redo it.
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                ask_id,
                answer(now_micros()),
                "a-2"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOpen)
    ));
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "answered"]
    );
    assert_eq!(
        service
            .review_task(&fixture.reviewer_a, task, None, "")
            .await
            .expect("task")
            .revision,
        4
    );
}

#[tokio::test]
async fn deciding_the_task_closes_its_ask_and_clears_the_marker() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-decide").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            3,
            "decide",
        )
        .await
        .expect("decide");
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
    assert_eq!(ask_marker(&fixture, task).await, None);
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "closed"]
    );
    // A closed ask cannot be answered.
    let read = service
        .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
        .await
        .expect("read closed ask");
    assert_eq!(read.state, registry_casework_core::ReviewAskState::Closed);
    assert!(read.closed_at.is_some());
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_id,
                asked.ask.ask_id,
                registry_casework_core::ReviewAskAnswer {
                    subject: read.subject.clone(),
                    answered_at: now_micros(),
                },
                "late"
            )
            .await,
        Err(ReviewRuntimeError::ReviewAskNotOpen)
    ));
}

#[tokio::test]
async fn settling_or_cancelling_the_request_closes_its_open_ask() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-cancel").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    service
        .cancel_review_request(
            &fixture.producer,
            request_id,
            ReviewCancelRequest {
                subject: create.subject.clone(),
                reason: "withdrawn".to_owned(),
            },
            "cancel",
        )
        .await
        .expect("cancel");
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
    assert_eq!(ask_marker(&fixture, task).await, None);
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "closed"]
    );

    // A rejection settles the request and closes the ask the same way.
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-reject").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask-2",
        )
        .await
        .expect("ask");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Reject {
                    outcome: "incorrect".to_owned(),
                    public_reason: Some("The record could not be matched.".to_owned()),
                    reason: Some("private reason".to_owned()),
                    result: Some(json!({"correction": "bounded correction"})),
                },
            },
            None,
            "",
            3,
            "reject",
        )
        .await
        .expect("reject settles");
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
    assert_eq!(ask_marker(&fixture, task).await, None);
}

#[tokio::test]
async fn a_released_task_keeps_its_ask_and_marker_for_the_next_holder() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-release").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    let released = service
        .release_review_task(&fixture.reviewer_a, task, 3, "release")
        .await
        .expect("release");
    assert_eq!(
        released.marker,
        Some(registry_casework_core::ReviewTaskMarker::Waiting)
    );
    assert_eq!(ask_states(&fixture, request_id).await, ["open"]);
    let claimed = service
        .claim_review_task(&fixture.reviewer_b, task, None, "", 4, "claim-b")
        .await
        .expect("next holder claims");
    assert_eq!(
        claimed.marker,
        Some(registry_casework_core::ReviewTaskMarker::Waiting)
    );
    let context = service
        .review_task_context(&fixture.reviewer_b, task, None, "")
        .await
        .expect("context");
    assert_eq!(context.asks.len(), 1);
}

#[tokio::test]
async fn staff_list_tasks_that_wait_for_an_applicant_or_were_answered() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-list").await;
    let (_, plain_task, _) = claimed_for_asks(&fixture, &service, "ask-list-plain").await;
    let list = |marker: Option<registry_casework_core::ReviewTaskMarker>| {
        let service = &service;
        let reviewer = &fixture.reviewer_a;
        async move {
            service
                .review_staffing_tasks(
                    reviewer,
                    None,
                    "",
                    ReviewStaffingQuery {
                        marker,
                        ..Default::default()
                    },
                )
                .await
                .expect("list tasks")
                .items
        }
    };
    use registry_casework_core::ReviewTaskMarker::{Answered, Waiting};
    assert!(list(Some(Waiting)).await.is_empty());
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    let waiting = list(Some(Waiting)).await;
    assert_eq!(waiting.len(), 1);
    assert_eq!(waiting[0].task_id, task);
    assert_eq!(waiting[0].marker, Some(Waiting));
    assert!(list(Some(Answered)).await.is_empty());
    assert_eq!(list(None).await.len(), 2);
    let ask_id = fixture
        .database
        .query_one(
            "SELECT ask_id FROM casework_review_asks WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("ask")
        .get::<_, Uuid>(0);
    service
        .answer_review_ask(
            &fixture.producer,
            request_id,
            ask_id,
            registry_casework_core::ReviewAskAnswer {
                subject: create.subject.clone(),
                answered_at: now_micros(),
            },
            "answer",
        )
        .await
        .expect("answer");
    assert!(list(Some(Waiting)).await.is_empty());
    let answered = list(Some(Answered)).await;
    assert_eq!(answered.len(), 1);
    assert_eq!(answered[0].task_id, task);
    assert_ne!(answered[0].task_id, plain_task);
    assert_eq!(
        list(None)
            .await
            .iter()
            .filter(|item| item.marker.is_none())
            .count(),
        1
    );
}

#[tokio::test]
async fn ask_rows_and_events_leave_with_the_expired_review() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-erase").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    service
        .cancel_review_request(
            &fixture.producer,
            request_id,
            ReviewCancelRequest {
                subject: create.subject,
                reason: "withdrawn".to_owned(),
            },
            "cancel",
        )
        .await
        .expect("cancel");
    fixture
        .database
        .execute(
            "UPDATE casework_review_requests
             SET terminal_at=now()-interval '2 days',
                 result_available_until=now()-interval '1 day' WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("expire the result");
    assert!(
        service
            .review_ask_feed(&fixture.producer, None, 10)
            .await
            .expect("feed")
            .items
            .is_empty(),
        "an expired review leaves the feed before erasure runs"
    );
    service.erase_expired_reviews().await.expect("erase");
    for table in ["casework_review_asks", "casework_review_ask_events"] {
        assert_eq!(count_for_request(&fixture, table, request_id).await, 0);
    }
}

#[tokio::test]
async fn an_ask_event_waits_for_the_producers_feed_lock() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-lock").await;
    let producer_id = asks_project(true, true).trusted_producers[0].id.clone();
    // The result feed's per-producer lock, held by another session, as a
    // settling review holds it until it commits.
    fixture
        .database
        .query_one(
            "SELECT pg_advisory_lock(hashtextextended($1,0))",
            &[&producer_id],
        )
        .await
        .expect("take the feed lock");
    let asking = {
        let service = service.clone();
        let reviewer = fixture.reviewer_a.clone();
        tokio::spawn(async move {
            service
                .ask_applicant(&reviewer, task, ask_request("Why?"), None, "", 2, "ask")
                .await
        })
    };
    tokio::pin!(asking);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(700), &mut asking)
            .await
            .is_err(),
        "an ask event must not take a feed position while another transaction holds the lock"
    );
    assert_eq!(ask_changes(&fixture, request_id).await.len(), 0);
    fixture
        .database
        .query_one(
            "SELECT pg_advisory_unlock(hashtextextended($1,0))",
            &[&producer_id],
        )
        .await
        .expect("release the feed lock");
    asking
        .await
        .expect("ask task")
        .expect("the ask completes once the lock is free");
    assert_eq!(ask_changes(&fixture, request_id).await, ["opened"]);
}

#[tokio::test]
async fn the_marker_filter_applies_on_the_reference_and_subject_paths() {
    use registry_casework_core::ReviewTaskMarker::{Answered, Waiting};
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (_, task, create) = claimed_for_asks(&fixture, &service, "ask-reference").await;
    let (_, plain_task, _) = claimed_for_asks(&fixture, &service, "ask-reference-plain").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    let list = |query: ReviewStaffingQuery| {
        let service = &service;
        let reviewer = &fixture.reviewer_a;
        async move {
            service
                .review_staffing_tasks(reviewer, None, "", query)
                .await
                .expect("list tasks")
                .items
                .into_iter()
                .map(|item| item.task_id)
                .collect::<Vec<_>>()
        }
    };
    let by_reference = |marker| ReviewStaffingQuery {
        marker,
        sort: ReviewTaskSort::Reference,
        ..Default::default()
    };
    assert_eq!(list(by_reference(Some(Waiting))).await, [task]);
    assert!(list(by_reference(Some(Answered))).await.is_empty());
    assert_eq!(list(by_reference(None)).await.len(), 2);
    assert!(list(by_reference(None)).await.contains(&plain_task));
    let by_subject = |marker| ReviewStaffingQuery {
        marker,
        subject_source: Some(create.subject.source.clone()),
        subject_type: Some(create.subject.subject_type.clone()),
        subject_id: Some(create.subject.id.clone()),
        subject_version: Some(create.subject.version.clone()),
        subject_digest: Some(create.subject.digest.clone()),
        ..Default::default()
    };
    assert_eq!(list(by_subject(Some(Waiting))).await, [task]);
    assert!(list(by_subject(Some(Answered))).await.is_empty());
}

#[tokio::test]
async fn an_ask_is_read_and_answered_only_through_its_own_request() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_a, task_a, create_a) = claimed_for_asks(&fixture, &service, "ask-bind-a").await;
    let (request_b, _, create_b) = claimed_for_asks(&fixture, &service, "ask-bind-b").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task_a,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask on request A");
    let ask_id = asked.ask.ask_id;
    // Request B belongs to the same producer, and its own subject is the one
    // the producer would bind.
    assert!(matches!(
        service
            .review_ask(&fixture.producer, request_b, ask_id)
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let answer = |subject: &SubjectBinding| registry_casework_core::ReviewAskAnswer {
        subject: subject.clone(),
        answered_at: now_micros(),
    };
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_b,
                ask_id,
                answer(&create_b.subject),
                "answer-through-b"
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    assert_eq!(ask_states(&fixture, request_a).await, ["open"]);
    assert_eq!(
        ask_marker(&fixture, task_a).await.as_deref(),
        Some("waiting")
    );

    // A replay under the key that answered it does not outlive the binding.
    service
        .answer_review_ask(
            &fixture.producer,
            request_a,
            ask_id,
            answer(&create_a.subject),
            "answer-key",
        )
        .await
        .expect("answer through its own request");
    assert!(matches!(
        service
            .answer_review_ask(
                &fixture.producer,
                request_b,
                ask_id,
                answer(&create_b.subject),
                "answer-key"
            )
            .await,
        Err(ReviewRuntimeError::NotFound)
    ));
    let replay = service
        .answer_review_ask(
            &fixture.producer,
            request_a,
            ask_id,
            answer(&create_a.subject),
            "answer-key",
        )
        .await;
    // The same key and a fresh time is a different body: refused, not replayed.
    assert!(matches!(
        replay,
        Err(ReviewRuntimeError::IdempotencyConflict)
    ));
}

#[tokio::test]
async fn the_answer_time_window_ends_five_minutes_after_the_clock() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-window").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    let answer = |answered_at| registry_casework_core::ReviewAskAnswer {
        subject: create.subject.clone(),
        answered_at,
    };
    let try_answer = |answered_at, key: &'static str| {
        let service = &service;
        let producer = &fixture.producer;
        let ask_id = asked.ask.ask_id;
        let answer = answer(answered_at);
        async move {
            service
                .answer_review_ask(producer, request_id, ask_id, answer, key)
                .await
        }
    };
    assert!(matches!(
        try_answer(asked.ask.asked_at - TimeDelta::microseconds(1), "before").await,
        Err(ReviewRuntimeError::ReviewAskAnswerTimeInvalid)
    ));
    assert!(matches!(
        try_answer(
            now_micros() + TimeDelta::minutes(5) + TimeDelta::seconds(1),
            "late"
        )
        .await,
        Err(ReviewRuntimeError::ReviewAskAnswerTimeInvalid)
    ));
    try_answer(now_micros() + TimeDelta::minutes(5), "edge")
        .await
        .expect("five minutes ahead of the clock is still accepted");
}

#[tokio::test]
async fn a_decision_that_only_records_closes_the_deciding_tasks_ask() {
    let fixture = fixture().await;
    let mut project = asks_project(true, true);
    project.review_policies[0].stages[0].required_approvals = 2;
    let service = CaseworkService::new(
        fixture.store.clone(),
        project,
        Vec::<Arc<dyn registry_casework_core::ReviewContextProvider>>::new(),
    )
    .expect("two-approval asks service");
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-records").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            3,
            "approve",
        )
        .await
        .expect("the first approval is recorded");
    let lifecycle: String = fixture
        .database
        .query_one(
            "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("lifecycle")
        .get(0);
    let stage: i32 = fixture
        .database
        .query_one(
            "SELECT active_stage_index FROM casework_review_requests WHERE request_id=$1",
            &[&request_id],
        )
        .await
        .expect("stage")
        .get(0);
    assert_eq!((lifecycle.as_str(), stage), ("reviewing", 0));
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
    assert_eq!(ask_marker(&fixture, task).await, None);
}

#[tokio::test]
async fn superseding_a_request_closes_its_open_ask() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, create) = claimed_for_asks(&fixture, &service, "ask-supersede").await;
    service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    // The same subject and policy at a newer version supersedes the review.
    let _ = create;
    let mut newer = request("ask-supersede", "ref-ask-supersede");
    newer.subject.version = "2".to_owned();
    newer.subject.digest = ContentDigest::for_bytes(b"ask-supersede-v2");
    let newer = bind_request(&service, newer);
    service
        .create_review_request(&fixture.producer, newer, "create-newer")
        .await
        .expect("the newer submission supersedes the first");
    assert_eq!(ask_states(&fixture, request_id).await, ["closed"]);
    assert_eq!(ask_marker(&fixture, task).await, None);
    assert_eq!(
        ask_changes(&fixture, request_id).await,
        ["opened", "closed"]
    );
}

#[tokio::test]
async fn closing_an_open_ask_clamps_closed_at_when_clock_lags_asked_at() {
    let fixture = fixture().await;
    let service = asks_service(&fixture, true, true);
    let (request_id, task, _) = claimed_for_asks(&fixture, &service, "ask-clock-lag").await;
    let asked = service
        .ask_applicant(
            &fixture.reviewer_a,
            task,
            ask_request("Why?"),
            None,
            "",
            2,
            "ask",
        )
        .await
        .expect("ask");
    // Simulate a replica whose clock was 5 seconds ahead when opening the ask.
    let future_asked_at = asked.ask.asked_at + chrono::Duration::seconds(5);
    fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2 WHERE ask_id=$1",
            &[&asked.ask.ask_id, &future_asked_at],
        )
        .await
        .expect("advance asked_at");
    service
        .decide_review_task(
            &fixture.reviewer_a,
            task,
            ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
            None,
            "",
            3,
            "decide-close-ask",
        )
        .await
        .expect("decide closes open ask");
    let closed = service
        .review_ask(&fixture.producer, request_id, asked.ask.ask_id)
        .await
        .expect("closed ask remains valid and readable");
    assert_eq!(closed.state, registry_casework_core::ReviewAskState::Closed);
    assert!(
        closed.closed_at.expect("closed_at") >= closed.asked_at,
        "closed_at must never precede asked_at"
    );
    let violated = fixture
        .database
        .execute(
            "UPDATE casework_review_asks SET closed_at=asked_at - interval '1 second' WHERE ask_id=$1",
            &[&asked.ask.ask_id],
        )
        .await;
    assert!(
        violated.is_err(),
        "database constraint must forbid closed_at < asked_at"
    );
}
