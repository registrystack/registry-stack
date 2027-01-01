#![cfg(feature = "postgres-test")]

#[path = "support/ask_form_http.rs"]
mod ask_form_http;
#[path = "support/ask_limit_http.rs"]
mod ask_limit_http;
#[path = "support/certificate_http.rs"]
mod certificate_http;
#[path = "support/laboratory_results_http.rs"]
mod laboratory_results_http;
#[path = "support/municipal_http.rs"]
mod municipal_http;
#[path = "support/office_work_http.rs"]
mod office_work_http;
#[path = "support/review_expiry_http.rs"]
mod review_expiry_http;
#[path = "support/split_database.rs"]
mod split_database;

use registry_platform_config::{DeclaredPosture, Posture, PostureReport, PostureSource};
use std::{
    collections::BTreeMap,
    env,
    sync::{
        atomic::{AtomicBool, AtomicU8, Ordering},
        Arc, Mutex,
    },
};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{header::CONTENT_TYPE, Request, StatusCode},
};
use registry_casework::{
    operational_log_level, router, CaseworkAudit, CaseworkAuthenticator, CaseworkIssuerVerifier,
    CaseworkService, DelegatedStaffReaderConfig, HttpState, PostgresStore, RepresentedHumanConfig,
    ReviewTaskDecisionRequest,
};
use registry_casework_client::{
    BearerToken, CaseworkAuth, CaseworkClient, CaseworkClientConfig, CaseworkClientError,
    DelegatedStaffReadAuth, ReviewStaffingQuery, ReviewTaskOwnership, SupervisoryReviewTaskQuery,
};
use registry_casework_core::*;

use registry_platform_config::{SecretProvider, SecretResolver};
use registry_platform_httputil::{
    probe::{HEALTH_PATH, READY_PATH},
    FetchUrlPolicy,
};
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, CapturedDiagnosticLogs, MockIdp};
use serde_json::{json, Value};
use split_database::SplitDatabase;
use tower::ServiceExt;
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

#[derive(Default)]
struct DelegatedSourceBarrier {
    answers: Mutex<BTreeMap<Uuid, ReviewContextAnswer>>,
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

const AUDIENCE: &str = "urn:test:casework-review";
const TEST_SOURCE_AUDIENCE: &str = "urn:test:breg-review-source";
const REVIEW_PRINCIPAL_CLAIM: &str = "registry_principal";

#[derive(Clone, Default)]
struct InboxLogs(CapturedDiagnosticLogs);
impl InboxLogs {
    fn entries(&self) -> Vec<Value> {
        self.0
            .text()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    /// A subscriber at the runtime's own "info" level.
    fn subscriber(&self) -> tracing::Dispatch {
        let level = operational_log_level(Some("info")).expect("runtime info log level");
        self.0
            .subscriber_with_max_level(level.into_level().expect("an enabled level"))
    }
}

/// Thread summary and reader authority by subject ID. Each test uses its own
/// subject IDs, so parallel tests do not share entries.
static SOURCE_THREADS: Mutex<BTreeMap<String, (u32, bool)>> = Mutex::new(BTreeMap::new());

#[derive(Clone)]
struct ReviewSource {
    revoked: Arc<AtomicBool>,
    changed: Arc<AtomicBool>,
    failure: Arc<AtomicU8>,
    source_state: Arc<Mutex<SourceReviewability>>,
    delegated_barrier: Option<Arc<DelegatedSourceBarrier>>,
}

#[derive(Clone, Copy)]
enum SourceReviewability {
    Open,
    Cancelled,
    Completed,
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
        ]
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        match self.failure.load(Ordering::SeqCst) {
            1 => return Err(ReviewContextError::Unavailable),
            2 => return Err(ReviewContextError::Invalid),
            3 => panic!("producer cancellation must not read source content"),
            _ => {}
        }
        if self.revoked.load(Ordering::SeqCst)
            || request.identity.subject.id.starts_with("concealed-")
            || request.source_profile_id != "reviewer-source"
        {
            return Err(ReviewContextError::Concealed);
        }
        let mut identity = request.identity.clone();
        if self.changed.load(Ordering::SeqCst) {
            identity.subject.version = "2".into();
        }
        let thread = SOURCE_THREADS
            .lock()
            .unwrap()
            .get(&request.identity.subject.id)
            .copied();
        Ok(HumanDisplayObservation {
            additional_forms: if request.identity.subject.id == "form-ask" {
                BTreeMap::from([("household-details".into(), "Household details".into())])
            } else {
                BTreeMap::new()
            },
            messages: thread.map(|(unread, _)| {
                json!({"count": 4, "unread": unread, "lastSentAt": "2026-12-01T09:00:00Z"})
            }),
            office_unread_messages: thread
                .filter(|(_, office)| *office)
                .and_then(|(unread, _)| std::num::NonZeroU32::new(unread)),
            answers: self
                .delegated_barrier
                .as_ref()
                .map(|barrier| barrier.answers.lock().unwrap().clone())
                .unwrap_or_default(),
            identity,
            reviewable: matches!(
                *self.source_state.lock().unwrap(),
                SourceReviewability::Open
            ),
            display_reference: None,
            fields: BTreeMap::from([("summary".to_owned(), json!("Authorized source view"))]),
        })
    }
    async fn delegated_display(
        &self,
        request: DelegatedDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        let barrier = self
            .delegated_barrier
            .as_ref()
            .ok_or(ReviewContextError::Denied)?;
        barrier.entered.notify_one();
        barrier.release.notified().await;
        self.human_display(HumanDisplayRequest {
            include_answers: true,
            identity: request.identity,
            source_profile_id: request.source_profile_id,
            credential: request.credential,
        })
        .await
    }
    async fn delegated_display_batch(
        &self,
        identities: &[ReviewContextIdentity],
        source_profile_id: &str,
        credential: EphemeralCredential<'_>,
        _credential_context: &DelegatedCredentialContext,
    ) -> Vec<Result<HumanDisplayObservation, ReviewContextError>> {
        if identities.len() > 100 {
            return vec![Err(ReviewContextError::Invalid); identities.len()];
        }
        let Some(barrier) = self.delegated_barrier.as_ref() else {
            return vec![Err(ReviewContextError::Denied); identities.len()];
        };
        barrier.entered.notify_one();
        barrier.release.notified().await;
        let credential = credential.expose();
        let mut observations = Vec::with_capacity(identities.len());
        for identity in identities {
            observations.push(
                self.human_display(HumanDisplayRequest {
                    include_answers: true,
                    identity,
                    source_profile_id,
                    credential: EphemeralCredential::new(credential),
                })
                .await,
            );
        }
        observations
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        assert_ne!(
            self.failure.load(Ordering::SeqCst),
            3,
            "producer cancellation must not read source status"
        );
        Ok(ServiceStatusObservation {
            identity: identity.clone(),
            reviewable: matches!(
                *self.source_state.lock().unwrap(),
                SourceReviewability::Open
            ),
        })
    }
}

fn display_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["summary"],"properties":{"summary":{"type":"string","maxLength":160}}})
}
fn context_contract() -> ReviewContextContract {
    ReviewContextContract {
        id: "registry-context".into(),
        revision: ContentDigest::for_bytes(b"registry-context-v1"),
        schema_digest: ContentDigest::for_bytes(
            &registry_platform_canonical_json::canonicalize_json(&display_schema()).unwrap(),
        ),
    }
}

fn with_profile(path: impl AsRef<str>, profile: &str) -> String {
    let path = path.as_ref();
    let sep = if path.contains('?') { '&' } else { '?' };
    format!("{path}{sep}{ACCESS_PROFILE_QUERY_PARAM}={profile}")
}

fn profile(id: &str, role: CaseworkActsAs) -> AccessProfile {
    AccessProfile {
        id: id.to_owned(),
        label: None,
        description: None,
        principal_claim: REVIEW_PRINCIPAL_CLAIM.to_owned(),
        required_scopes: vec![format!("casework:{id}")],
        acts_as: role,
        default: false,
    }
}

fn project(issuer: &str) -> CaseworkProject {
    CaseworkProject {
        api_version: registry_casework_core::CASEWORK_API_VERSION.to_owned(),
        kind: registry_casework_core::CASEWORK_KIND.to_owned(),
        project: ProjectIdentity::new("review-http-test".parse().unwrap(), "1".to_owned()),
        access_profiles: vec![
            profile("staff", CaseworkActsAs::Staff),
            profile("supervisor", CaseworkActsAs::Supervisor),
            profile("administrator", CaseworkActsAs::Administrator),
            profile("producer", CaseworkActsAs::Requester),
            profile("producer-alternate", CaseworkActsAs::Requester),
            profile("initiator", CaseworkActsAs::Requester),
        ],
        queues: vec![QueuePolicy {
            id: "review".to_owned(),
            label: "Review".to_owned(),
        }],
        context_providers: vec![ReviewContextProviderPolicy { id:"registry".into(),description:None,capabilities:vec![ReviewContextCapability::HumanDisplay,ReviewContextCapability::ServiceStatus],source_namespace:"registry".into(),deployment_ref:"registry".into(),service_profiles:BTreeMap::from([(ReviewContextCapability::ServiceStatus,"status-reader".into())]) }],
        teams: vec![serde_json::from_value(json!({"id":"review-team","label":"Review team","serves":["review"],"memberProfiles":["staff"],"supervisorProfiles":["supervisor"]})).unwrap()],
        review_policies: vec![
            ReviewPolicy {
                resubmission: ReviewResubmissionPolicy::default(),
                correctable: Vec::new(),
                required_answers: Default::default(),
                answer_roles: Default::default(),
                id: "registry-correction".to_owned(),
                label: None,
                version: "1".to_owned(),
                purpose: ReviewPurpose::Approval,
                context: ReviewContextPolicy::CurrentSource {provider:"registry".into(),contract:context_contract()},
                routing:Vec::new(),
                stages: vec![ReviewStagePolicy {
                    id: "review".to_owned(),
                    label: None,
                    public_progress_code: Some(
                        ReviewProgressCode::parse("initial-review").unwrap(),
                    ),
                    queue: "review".to_owned(),
                    deciding_profiles: vec!["staff".to_owned()],
                    required_approvals: 1,
                    outcomes: None,
                    negative_decisions: ReviewNegativeDecisionMode::Settle,
                    asks: None,
                    exclude_initiator: true,
                    exclude_previous_stage_reviewers: true,
                }],
                clocks: Vec::new(),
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
                result_schema: None,
                outcomes: vec![ReviewOutcomePolicy {
                        id: "approved".to_owned(),
                        label: "Approved".to_owned(),
                        settlement: ReviewOutcomeSettlement::Approved,
                        reason_required: false,
                        public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
                        maximum_public_reason_length: None,
                        result_required: false,
                    }],
            },
            ReviewPolicy {
                resubmission: ReviewResubmissionPolicy::default(),
                correctable: Vec::new(),
                required_answers: Default::default(),
                answer_roles: Default::default(),
                id: "registry-answer".to_owned(),
                label: None,
                version: "1".to_owned(),
                purpose: ReviewPurpose::Answer,
                context: ReviewContextPolicy::Submitted,
                routing:Vec::new(),
                stages: vec![ReviewStagePolicy {
                    id: "answer".to_owned(),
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
                }],
                clocks: Vec::new(),
                retention: ReviewRetentionPolicy {
                    terminal_retention_days: 90,
                    accountability_retention_days: 365,
                },
                display_schema: json!({
                    "type": "object",
                    "additionalProperties": false,
                    "properties": {}
                }),
                result_schema: Some(json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["answer"],
                    "properties": {
                        "answer": {"type": "string", "maxLength": 160},
                        "answeredOn": {"type": "string", "format": "date"}
                    }
                })),
                outcomes: vec![ReviewOutcomePolicy {
                    id: "found".to_owned(),
                    label: "Found".to_owned(),
                    settlement: ReviewOutcomeSettlement::Answered,
                    reason_required: false,
                    public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
                    maximum_public_reason_length: None,
                    result_required: true,
                }],
            },
        ],
        trusted_producers: vec![
            ReviewProducerPolicy {
                id: "registry".to_owned(),
                profile: "producer".to_owned(),
                issuer: issuer.to_owned(),
                subject: "registry-service".to_owned(),
                trusted_initiator_issuer: Some(issuer.to_owned()),
                trusted_initiator_principal_claim: Some(REVIEW_PRINCIPAL_CLAIM.to_owned()),
                initiator_profile: Some("initiator".to_owned()),
                reads_asks: false,
                source_namespaces: vec!["registry".to_owned()],
                review_policies: vec![
                    "registry-correction".to_owned(),
                    "registry-answer".to_owned(),
                ],
                retention: registry_casework_core::ProducerRetention {
                    receipt_retention_days: 30,
                },
                completion: None,
            },
            ReviewProducerPolicy {
                id: "registry-alternate".to_owned(),
                profile: "producer-alternate".to_owned(),
                issuer: issuer.to_owned(),
                subject: "registry-service".to_owned(),
                trusted_initiator_issuer: Some(issuer.to_owned()),
                trusted_initiator_principal_claim: Some(REVIEW_PRINCIPAL_CLAIM.to_owned()),
                initiator_profile: None,
                reads_asks: false,
                source_namespaces: vec!["registry".to_owned()],
                review_policies: vec![
                    "registry-correction".to_owned(),
                    "registry-answer".to_owned(),
                ],
                retention: registry_casework_core::ProducerRetention {
                    receipt_retention_days: 30,
                },
                completion: None,
            },
        ],
        calendars: Vec::new(),
        clocks: Vec::new(),
        inbox: InboxPolicy::default(),
        task_templates: Vec::new(),
        hooks: Vec::new(),
    }
}

fn review_request_for_subject(
    subject_id: &str,
    reference: &str,
    issuer: &str,
) -> ReviewCreateRequest {
    ReviewCreateRequest {
        policy: project(issuer)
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
        requester_reference: reference.to_owned(),
        title: None,
        initiator: Some(HumanIdentity {
            issuer: issuer.to_owned(),
            principal_claim: REVIEW_PRINCIPAL_CLAIM.to_owned(),
            subject: "initiator".to_owned(),
        }),
        changed_inputs: None,
        compared_submission_digest: None,
        work: None,
        context: ReviewContext::CurrentSource {
            binding: SourceContextBinding {
                reference: format!("registry:record:{subject_id}"),
            },
        },
        result_constraints: None,
        first_submitted_at: None,
    }
}

fn review_request(reference: &str, issuer: &str) -> ReviewCreateRequest {
    review_request_for_subject("record-1", reference, issuer)
}

async fn app_with_database(
    idp: &MockIdp,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    app_with_project(idp, project(&idp.issuer())).await
}

async fn app_with_project(
    idp: &MockIdp,
    project: CaseworkProject,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    app_with_project_options(idp, project, None, false, None, None).await
}

async fn app_with_project_and_delegated_barrier(
    idp: &MockIdp,
    project: CaseworkProject,
    delegated_barrier: Option<Arc<DelegatedSourceBarrier>>,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    app_with_project_options(idp, project, delegated_barrier, true, None, None).await
}

/// A router that also admits tokens from `other`, a second issuer whose
/// subjects share the names of the first issuer's subjects.
async fn app_with_two_issuers(
    idp: &MockIdp,
    other: &MockIdp,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    app_with_project_options(idp, project(&idp.issuer()), None, false, None, Some(other)).await
}

fn issuer_verifier(
    id: &str,
    idp: &MockIdp,
    strict_delegation_client: bool,
) -> CaseworkIssuerVerifier {
    let verifier =
        oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()]).with_assertion_issuers(
            BTreeMap::from([("registry-mcp".to_owned(), vec![idp.issuer().to_owned()])]),
        );
    let verifier = if strict_delegation_client {
        verifier.with_allowed_clients(vec!["registry-mcp".to_owned()])
    } else {
        verifier
    };
    CaseworkIssuerVerifier {
        id: id.to_owned(),
        verifier,
        keys: Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        )),
        declared: DeclaredKinds::None,
        access_profiles: None,
    }
}

async fn app_with_project_options(
    idp: &MockIdp,
    project: CaseworkProject,
    delegated_barrier: Option<Arc<DelegatedSourceBarrier>>,
    strict_delegation_client: bool,
    runtime_audit: Option<CaseworkAudit>,
    other_issuer: Option<&MockIdp>,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    app_with_posture(
        idp,
        project,
        delegated_barrier,
        strict_delegation_client,
        runtime_audit,
        PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        other_issuer,
    )
    .await
}

async fn review_http_database(idp: &MockIdp) -> (SplitDatabase, tokio_postgres::Client) {
    let base = env::var("CASEWORK_REVIEW_TEST_DATABASE_URL")
        .expect("CASEWORK_REVIEW_TEST_DATABASE_URL is required for review HTTP tests");
    let split = SplitDatabase::create(&base, "review_http").await;
    let database = split.connect_admin().await;
    database
        .batch_execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('review-team',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('review','review-team',1);
             INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team','https://placeholder.invalid','reviewer','staff'),
                   ('review-team','https://placeholder.invalid','colleague','staff'),
                   ('review-team','https://placeholder.invalid','supervisor','supervisor');",
        )
        .await
        .expect("seed review HTTP directory");
    database
        .execute(
            "UPDATE casework_memberships SET issuer=$1
             WHERE issuer='https://placeholder.invalid'",
            &[&idp.issuer()],
        )
        .await
        .expect("bind reviewer membership to test issuer");
    (split, database)
}

async fn app_with_posture(
    idp: &MockIdp,
    project: CaseworkProject,
    delegated_barrier: Option<Arc<DelegatedSourceBarrier>>,
    strict_delegation_client: bool,
    runtime_audit: Option<CaseworkAudit>,
    posture: PostureReport,
    other_issuer: Option<&MockIdp>,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
    tokio_postgres::Client,
) {
    let (split, database) = review_http_database(idp).await;
    let store = split
        .runtime_store()
        .with_audit(runtime_audit.unwrap_or_else(|| CaseworkAudit::capture().0));
    project.check().expect("review HTTP project");
    let mut verifiers = vec![issuer_verifier("main", idp, strict_delegation_client)];
    verifiers.extend(other_issuer.map(|other| issuer_verifier("other", other, false)));
    let delegated_reader = DelegatedStaffReaderConfig {
        profile: "staff".to_owned(),
        client: "registry-mcp".to_owned(),
        actor_subject: "registry-mcp".to_owned(),
        represented_human: RepresentedHumanConfig {
            claim: "registry_subject_actor_kind".to_owned(),
            value: "human".to_owned(),
        },
        assertion_issuer: idp.issuer().to_owned(),
        required_scope: "casework:staff:delegated-read".to_owned(),
        maximum_token_lifetime_seconds: 300,
        source_profiles: vec!["reviewer-source".to_owned()],
    };
    let authenticator = CaseworkAuthenticator::new(&project, verifiers)
        .expect("the review HTTP issuer set")
        .with_human_source_audiences(BTreeMap::from([(
            "registry".to_owned(),
            TEST_SOURCE_AUDIENCE.to_owned(),
        )]))
        .with_delegated_staff_readers(BTreeMap::from([
            ("assistant-reader".to_owned(), delegated_reader.clone()),
            ("assistant-reader-rotation".to_owned(), delegated_reader),
        ]));
    let revoked = Arc::new(AtomicBool::new(false));
    let changed = Arc::new(AtomicBool::new(false));
    let failure = Arc::new(AtomicU8::new(0));
    let source_state = Arc::new(Mutex::new(SourceReviewability::Open));
    let service = CaseworkService::new(
        store,
        project.clone(),
        [Arc::new(ReviewSource {
            revoked: Arc::clone(&revoked),
            changed: Arc::clone(&changed),
            failure: Arc::clone(&failure),
            source_state: Arc::clone(&source_state),
            delegated_barrier,
        }) as Arc<dyn ReviewContextProvider>],
    )
    .expect("review HTTP service");
    (
        router(HttpState {
            posture,
            service: service.clone(),
            authenticator: Arc::new(authenticator),
            project: Arc::new(project),
        }),
        service,
        revoked,
        changed,
        failure,
        source_state,
        database,
    )
}

async fn app(
    idp: &MockIdp,
) -> (
    axum::Router,
    CaseworkService,
    Arc<AtomicBool>,
    Arc<AtomicBool>,
    Arc<AtomicU8>,
    Arc<Mutex<SourceReviewability>>,
) {
    let (app, service, revoked, changed, failure, source_state, _) = app_with_database(idp).await;
    (app, service, revoked, changed, failure, source_state)
}

fn token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "azp": "registry-mcp",
        "registry_principal": "registry-service",
        "scope": "casework:producer",
        "registry_actor_kind": "service",
        "registry_assertion_issuer": idp.issuer()
    }))
}

fn alternate_producer_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_principal": "registry-service",
        "scope": "casework:producer-alternate",
        "registry_actor_kind": "service"
    }))
}

fn reviewer_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "reviewer",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    }))
}

fn colleague_token(idp: &MockIdp) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "colleague",
        "registry_principal": "colleague",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    }))
}

fn human_token(idp: &MockIdp, principal: &str, profile: &str) -> BearerToken {
    BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": principal,
        "azp": "registry-mcp",
        "registry_principal": principal,
        "scope": format!("casework:{profile}"),
        "registry_actor_kind": "human",
        "registry_assertion_issuer": idp.issuer()
    })))
    .expect("synthetic human bearer")
}

fn source_token_for_value(idp: &MockIdp, subject: &str) -> String {
    idp.mint_token(json!({
        "aud": TEST_SOURCE_AUDIENCE,
        "sub": subject,
        "client_id": "source-client",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }))
}

fn source_token_for(idp: &MockIdp, subject: &str) -> BearerToken {
    BearerToken::new(source_token_for_value(idp, subject)).expect("synthetic source bearer")
}

fn source_token_value(idp: &MockIdp) -> String {
    source_token_for_value(idp, "reviewer")
}

fn source_token(idp: &MockIdp) -> BearerToken {
    source_token_for(idp, "reviewer")
}

fn delegated_staff_read_token(idp: &MockIdp, principal: &str) -> BearerToken {
    BearerToken::new(delegated_staff_read_token_value(idp, principal))
        .expect("synthetic delegated staff read bearer")
}

fn delegated_staff_read_token_value(idp: &MockIdp, principal: &str) -> String {
    delegated_staff_read_token_value_with_scopes(
        idp,
        principal,
        "casework:staff casework:staff:delegated-read",
    )
}

fn delegated_staff_read_token_value_with_scopes(
    idp: &MockIdp,
    principal: &str,
    scopes: &str,
) -> String {
    let issued_at = chrono::Utc::now().timestamp();
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "azp": "registry-mcp",
        "sub": principal,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + 300,
        "registry_principal": principal,
        "scope": scopes,
        "registry_actor_kind": "human",
        "registry_subject_actor_kind": "human",
        "registry_assertion_issuer": idp.issuer(),
        "act": {"iss": idp.issuer(), "sub": "registry-mcp"}
    }))
}

async fn native_review_client(app: axum::Router) -> (CaseworkClient, tokio::task::JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind owned Casework test listener");
    let address = listener.local_addr().expect("test listener address");
    let server = tokio::spawn(async move {
        axum::serve(listener, app)
            .await
            .expect("serve candidate Casework router");
    });
    let client = CaseworkClient::new(
        CaseworkClientConfig::new_without_peer_policy(
            format!("http://{address}/")
                .parse()
                .expect("test service URL"),
        )
        .with_maximum_mutation_retries(0),
    )
    .expect("candidate native client");
    (client, server)
}

async fn create_answer_task(
    app: &axum::Router,
    database: &tokio_postgres::Client,
    idp: &MockIdp,
    reference: &str,
) -> (ReviewRequestAccepted, Uuid) {
    let mut body = review_request_for_subject(reference, reference, &idp.issuer());
    body.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    body.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };
    create_task(app, database, idp, &body).await
}

async fn create_task(
    app: &axum::Router,
    database: &tokio_postgres::Client,
    idp: &MockIdp,
    body: &ReviewCreateRequest,
) -> (ReviewRequestAccepted, Uuid) {
    let mut body = body.clone();
    let policies = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-policies", "producer"))
                .header("authorization", format!("Bearer {}", token(idp)))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(policies.status(), StatusCode::OK);
    let policies: Vec<ReviewPolicyClosure> =
        serde_json::from_slice(&to_bytes(policies.into_body(), 1024 * 1024).await.unwrap())
            .unwrap();
    body.policy = policies
        .iter()
        .find(|policy| policy.identity.id == body.policy.id)
        .unwrap()
        .binding()
        .into();
    let mut request = create_http_request(&body, Some(&token(idp)));
    request.headers_mut().insert(
        "idempotency-key",
        format!("create-{}", body.requester_reference)
            .parse()
            .expect("test key"),
    );
    let response = app.clone().oneshot(request).await.expect("create review");
    assert_eq!(response.status(), StatusCode::CREATED);
    let accepted: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded create response"),
    )
    .expect("accepted review");
    let task_id = database
        .query_one(
            "SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY slot LIMIT 1",
            &[&accepted.request_id],
        )
        .await
        .expect("created task")
        .get(0);
    (accepted, task_id)
}

async fn claim_task_over_http(
    app: &axum::Router,
    task_id: Uuid,
    token: &str,
    idempotency_key: &str,
) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/claim"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {token}"))
                .header("if-match", "\"1\"")
                .header("idempotency-key", idempotency_key)
                .body(Body::empty())
                .expect("claim review task"),
        )
        .await
        .expect("claim review task response");
    assert_eq!(response.status(), StatusCode::OK);
}

async fn decide_task_over_http(
    app: &axum::Router,
    task_id: Uuid,
    token: &str,
    idempotency_key: &str,
    decision: &Value,
) -> axum::response::Response {
    app.clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", idempotency_key)
                .body(Body::from(
                    serde_json::to_vec(decision).expect("serialize review decision"),
                ))
                .expect("decide review task"),
        )
        .await
        .expect("decide review task response")
}

async fn review_result_over_http(
    app: &axum::Router,
    idp: &MockIdp,
    request_id: Uuid,
) -> ReviewResult {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{request_id}/result"),
                    "producer",
                ))
                .header("authorization", format!("Bearer {}", token(idp)))
                .body(Body::empty())
                .expect("read review result"),
        )
        .await
        .expect("review result response");
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(
        &to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded review result"),
    )
    .expect("review result JSON")
}

fn assert_client_status(error: CaseworkClientError, expected: u16) {
    assert!(
        matches!(error, CaseworkClientError::Problem { status, .. } if status == expected),
        "expected a typed HTTP {expected} refusal, got {error:?}"
    );
}

fn answer_decision() -> registry_casework_client::ReviewTaskDecisionRequest {
    registry_casework_client::ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: Some("private-reason-canary".to_owned()),
            result: Some(json!({"answer": "producer-result-canary"})),
        },
    }
}

fn initiator_token(idp: &MockIdp, principal: &str) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_principal": principal,
        "scope": "casework:initiator",
        "registry_actor_kind": "human"
    }))
}

fn create_http_request(body: &ReviewCreateRequest, token: Option<&str>) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(with_profile("/v1/review-requests", "producer"))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", "create-record-1");
    if let Some(token) = token {
        request = request.header("authorization", format!("Bearer {token}"));
    }
    request
        .body(Body::from(
            serde_json::to_vec(body).expect("serialize review request"),
        ))
        .expect("review HTTP request")
}

#[tokio::test]
async fn health_and_ready_answer_the_shared_probe_bodies_without_a_token() {
    let idp = MockIdp::start().await;
    let (app, _service, _revoked, _changed, _failure, _source_state) = app(&idp).await;
    for (path, expected) in [
        (HEALTH_PATH, json!({"status":"ok"})),
        (
            READY_PATH,
            json!({"status":"ready","posture":"production","developmentSettings":[]}),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK, "{path}");
        assert_eq!(
            response.headers().get(CONTENT_TYPE).unwrap(),
            "application/json",
            "{path}"
        );
        assert!(!response.headers().contains_key("Registry-Posture"));
        let body = to_bytes(response.into_body(), 1024).await.unwrap();
        assert_eq!(
            serde_json::from_slice::<Value>(&body).unwrap(),
            expected,
            "{path}"
        );
    }
    idp.stop().await;
}

#[tokio::test]
async fn development_ready_lists_the_settings_and_marks_each_http_response() {
    let idp = MockIdp::start().await;
    let temp = tempfile::tempdir().unwrap();
    let runtime = temp.path().join("runtime.yaml");
    let source = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/casework/examples/canonical-review/runtime.example.yaml"
    ))
    .unwrap();
    let listed = "        allowedClients: [casework-client]\n";
    assert!(source.contains(listed), "{source}");
    std::fs::write(
        &runtime,
        source.replace(listed, "        allowedClients: unrestricted\n"),
    )
    .unwrap();
    let loaded = registry_casework::RuntimeConfig::load_file(
        &runtime,
        DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        },
    )
    .unwrap();
    let (app, ..) = app_with_posture(
        &idp,
        project(&idp.issuer()),
        None,
        false,
        None,
        loaded.posture,
        None,
    )
    .await;
    for path in [READY_PATH, HEALTH_PATH, "/absent"] {
        let response = app
            .clone()
            .oneshot(Request::builder().uri(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(
            response.headers()["Registry-Posture"],
            "development",
            "{path}"
        );
        if path == READY_PATH {
            assert_eq!(response.status(), StatusCode::OK);
            let body = to_bytes(response.into_body(), 1024).await.unwrap();
            assert_eq!(
                serde_json::from_slice::<Value>(&body).unwrap(),
                json!({
                    "status": "ready",
                    "posture": "development",
                    "developmentSettings": [{
                        "code": "casework.posture.unrestricted-clients",
                        "pointer": "/authentication/oidc/issuers/main/allowedClients",
                    }],
                })
            );
        }
    }
    idp.stop().await;
}

#[tokio::test]
async fn delegated_reader_credential_cannot_enter_producer_create_or_cancel_routes() {
    let idp = MockIdp::start().await;
    let mut overlap = project(&idp.issuer());
    overlap
        .access_profiles
        .iter_mut()
        .find(|profile| profile.id == "staff")
        .expect("staff profile")
        .required_scopes = vec![
        "casework:staff".to_owned(),
        "casework:staff:institution".to_owned(),
    ];
    overlap
        .access_profiles
        .iter_mut()
        .find(|profile| profile.id == "producer")
        .expect("producer profile")
        .required_scopes = vec!["casework:staff".to_owned()];
    let (app, _, _, _, _, _, database) =
        app_with_project_and_delegated_barrier(&idp, overlap, None).await;
    let delegated = delegated_staff_read_token_value_with_scopes(
        &idp,
        "registry-service",
        "casework:staff casework:staff:institution casework:staff:delegated-read",
    );
    let request = review_request("delegated-producer-bypass", &idp.issuer());
    let created = app
        .clone()
        .oneshot(create_http_request(&request, Some(&delegated)))
        .await
        .expect("delegated create response");
    assert_eq!(created.status(), StatusCode::UNAUTHORIZED);

    let cancelled = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-requests/{}/cancel", Uuid::new_v4()),
                    "producer",
                ))
                .header(CONTENT_TYPE, "application/json")
                .header("authorization", format!("Bearer {delegated}"))
                .header("idempotency-key", "delegated-cancel-bypass")
                .body(Body::from(
                    serde_json::to_vec(&ReviewCancelRequest {
                        subject: request.subject,
                        reason: "withdrawn".to_owned(),
                    })
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .expect("delegated cancel response");
    assert_eq!(cancelled.status(), StatusCode::UNAUTHORIZED);
    let count: i64 = database
        .query_one("SELECT count(*) FROM casework_review_requests", &[])
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0, "delegated producer attempts created no work");
    idp.stop().await;
}

fn delegated_read_request(idp: &MockIdp, path: &str) -> Request<Body> {
    Request::builder()
        .uri(path)
        .header(
            "authorization",
            format!(
                "Bearer {}",
                delegated_staff_read_token_value(idp, "canary-delegated-audit-person")
            ),
        )
        .header("registry-casework-delegated-reader", "assistant-reader")
        .header(SOURCE_PROFILE_HEADER, "reviewer-source")
        .body(Body::empty())
        .expect("delegated audit request")
}

async fn assert_delegated_route_audit_failures(path: impl Fn() -> String, event: &str) {
    let idp = MockIdp::start().await;
    for accepted_lines in [0, 1] {
        let (audit, capture) = CaseworkAudit::capture();
        capture.refuse_after(accepted_lines);
        let (app, ..) =
            app_with_project_options(&idp, project(&idp.issuer()), None, true, Some(audit), None)
                .await;
        let response = app
            .oneshot(delegated_read_request(&idp, &path()))
            .await
            .expect("delegated audit refusal response");
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = String::from_utf8(
            to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("bounded delegated audit refusal body")
                .to_vec(),
        )
        .expect("UTF-8 delegated audit refusal body");
        assert!(!body.contains("canary"));
        let entries = capture.entries();
        assert_eq!(entries.len(), accepted_lines);
        if accepted_lines == 1 {
            assert_eq!(entries[0]["phase"], "request");
            assert_eq!(entries[0]["record"]["event"], event);
            assert_eq!(entries[0]["record"]["roleMode"], "delegated-staff-read");
            assert!(!entries[0].to_string().contains("canary"));
        }
    }
    idp.stop().await;
}

#[tokio::test]
async fn delegated_review_task_list_withholds_results_when_audit_begin_or_terminal_fails() {
    assert_delegated_route_audit_failures(
        || "/v1/delegated-staff/review-tasks?limit=25".to_owned(),
        "casework.delegated-review-tasks-read",
    )
    .await;
}

#[tokio::test]
async fn delegated_review_task_context_withholds_results_when_audit_begin_or_terminal_fails() {
    let task_id = Uuid::new_v4();
    assert_delegated_route_audit_failures(
        || format!("/v1/delegated-staff/review-tasks/{task_id}/context"),
        "casework.delegated-review-task-context-read",
    )
    .await;
}

#[tokio::test]
async fn delegated_submitted_context_ignores_admitted_source_profile_and_audits_one_success() {
    let idp = MockIdp::start().await;
    let (audit, capture) = CaseworkAudit::capture();
    let (app, _, _, _, _, _, database) =
        app_with_project_options(&idp, project(&idp.issuer()), None, true, Some(audit), None).await;
    let (client, server) = native_review_client(app.clone()).await;
    let (_, task_id) = create_answer_task(&app, &database, &idp, "delegated-submitted").await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    client
        .claim_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            task_id,
            1,
            "claim-delegated-submitted",
        )
        .await
        .expect("claim submitted-context task as represented staff");
    let before = capture.entries().len();

    let delegated = delegated_staff_read_token(&idp, "reviewer");
    let context = client
        .delegated_review_task_context(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader")
                .with_source_profile("reviewer-source"),
            task_id,
        )
        .await
        .expect("read submitted context with an admitted but irrelevant source profile")
        .value;
    assert!(matches!(
        context.context,
        ReviewTaskContextData::Submitted { snapshot } if snapshot == json!({})
    ));

    let entries = capture.entries();
    let read_entries = &entries[before..];
    assert_eq!(read_entries.len(), 2, "{read_entries:?}");
    assert_eq!(read_entries[0]["phase"], "request");
    assert_eq!(
        read_entries[0]["record"]["event"],
        "casework.delegated-review-task-context-read"
    );
    assert_eq!(read_entries[1]["phase"], "response");
    assert_eq!(read_entries[1]["record"]["outcome"], "succeeded");
    assert!(read_entries
        .iter()
        .all(|entry| entry["record"]["outcome"] != "failed"));

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn delegated_cursor_is_partitioned_by_reader_policy_during_client_rotation() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) =
        app_with_project_options(&idp, project(&idp.issuer()), None, true, None, None).await;
    let (client, server) = native_review_client(app.clone()).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    for reference in ["rotation-page-one", "rotation-page-two"] {
        let (_, task_id) = create_answer_task(&app, &database, &idp, reference).await;
        let idempotency_key = format!("claim-{reference}");
        client
            .claim_review_task(
                CaseworkAuth::new(&reviewer, "staff"),
                task_id,
                1,
                &idempotency_key,
            )
            .await
            .expect("claim submitted-context task as represented staff");
    }
    let delegated = delegated_staff_read_token(&idp, "reviewer");
    let first = client
        .delegated_review_tasks(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader"),
            None,
            1,
        )
        .await
        .expect("read the first page under the original reader policy")
        .value;
    assert_eq!(
        serde_json::to_value(&first.items[0]).unwrap()["heldByCaller"],
        true
    );
    let cursor = first.next_cursor.expect("a second page remains");

    let crossed = client
        .delegated_review_tasks(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader-rotation"),
            Some(cursor),
            1,
        )
        .await
        .expect_err("a cursor from another reader policy must expire");
    assert_client_status(crossed, 410);
    client
        .delegated_review_tasks(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader"),
            Some(cursor),
            1,
        )
        .await
        .expect("the cursor remains valid under its issuing reader policy");

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn delegated_reads_withhold_rows_and_context_when_assignment_changes_during_source_io() {
    let idp = MockIdp::start().await;
    let barrier = Arc::new(DelegatedSourceBarrier::default());
    let (app, _, _, _, _, _, database) = app_with_project_and_delegated_barrier(
        &idp,
        project(&idp.issuer()),
        Some(Arc::clone(&barrier)),
    )
    .await;
    let (client, server) = native_review_client(app.clone()).await;
    let client = Arc::new(client);
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let list_delegated = delegated_staff_read_token(&idp, "reviewer");
    let context_delegated = delegated_staff_read_token(&idp, "reviewer");

    let (_, stable_task) = create_task(
        &app,
        &database,
        &idp,
        &review_request_for_subject(
            "delegated-list-stable",
            "delegated-list-stable-source-canary",
            &idp.issuer(),
        ),
    )
    .await;
    let supervisor_source = source_token_for(&idp, "supervisor");
    let supervisor_auth = || {
        CaseworkAuth::new(&supervisor, "supervisor").with_source_credential(
            registry_casework_client::HumanSourceCredential::new(
                &supervisor_source,
                "reviewer-source",
            ),
        )
    };
    client
        .assign_review_task(
            supervisor_auth(),
            stable_task,
            1,
            "assign-delegated-list-stable",
            &AssignmentRequest {
                assignee: IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "reviewer".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("assign stable list task to represented staff");

    let (_, list_task) = create_task(
        &app,
        &database,
        &idp,
        &review_request_for_subject(
            "delegated-list-race",
            "delegated-list-source-canary",
            &idp.issuer(),
        ),
    )
    .await;
    let assigned = client
        .assign_review_task(
            supervisor_auth(),
            list_task,
            1,
            "assign-delegated-list-race",
            &AssignmentRequest {
                assignee: IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "reviewer".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("assign list-race task to represented staff")
        .value;
    let list_client = Arc::clone(&client);
    let list_read = tokio::spawn(async move {
        list_client
            .delegated_review_tasks(
                DelegatedStaffReadAuth::new(&list_delegated, "assistant-reader")
                    .with_source_profile("reviewer-source"),
                None,
                25,
            )
            .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        barrier.entered.notified(),
    )
    .await
    .expect("delegated list reached source disclosure");
    client
        .assign_review_task(
            supervisor_auth(),
            list_task,
            assigned.revision,
            "reassign-delegated-list-race",
            &AssignmentRequest {
                assignee: IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "colleague".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("reassign list-race task while source disclosure is blocked");
    barrier.release.notify_one();
    let list_result = tokio::time::timeout(std::time::Duration::from_secs(30), list_read)
        .await
        .expect("delegated list completed after source release")
        .expect("delegated list task joined");
    let page = list_result.expect("one changed task must not conceal stable assigned work");
    assert_eq!(page.value.items.len(), 1, "only stable work is released");
    assert_eq!(page.value.items[0].task_id, stable_task);
    assert!(page.value.next_cursor.is_none());
    let list_rendered = format!("{page:?}");
    assert!(!list_rendered.contains(&list_task.to_string()));
    assert!(!list_rendered.contains("Authorized source view"));
    assert!(!list_rendered.contains("delegated-list-source-canary"));

    let (_, context_task) = create_task(
        &app,
        &database,
        &idp,
        &review_request_for_subject(
            "delegated-context-race",
            "delegated-context-source-canary",
            &idp.issuer(),
        ),
    )
    .await;
    let assigned = client
        .assign_review_task(
            supervisor_auth(),
            context_task,
            1,
            "assign-delegated-context-race",
            &AssignmentRequest {
                assignee: IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "reviewer".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("assign context-race task to represented staff")
        .value;
    let context_client = Arc::clone(&client);
    let context_read = tokio::spawn(async move {
        context_client
            .delegated_review_task_context(
                DelegatedStaffReadAuth::new(&context_delegated, "assistant-reader")
                    .with_source_profile("reviewer-source"),
                context_task,
            )
            .await
    });
    tokio::time::timeout(
        std::time::Duration::from_secs(30),
        barrier.entered.notified(),
    )
    .await
    .expect("delegated context reached source disclosure");
    client
        .assign_review_task(
            supervisor_auth(),
            context_task,
            assigned.revision,
            "reassign-delegated-context-race",
            &AssignmentRequest {
                assignee: IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "colleague".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("reassign context-race task while source disclosure is blocked");
    barrier.release.notify_one();
    let context_error = tokio::time::timeout(std::time::Duration::from_secs(30), context_read)
        .await
        .expect("delegated context completed after source release")
        .expect("delegated context task joined")
        .expect_err("stale delegated context must be withheld");
    let context_rendered = format!("{context_error:?}");
    assert_client_status(context_error, 404);
    assert!(!context_rendered.contains("Authorized source view"));
    assert!(!context_rendered.contains("delegated-context-source-canary"));

    server.abort();
    idp.stop().await;
}

fn review_note_http_request(
    request_id: Uuid,
    token: &str,
    idempotency_key: &str,
    note: &str,
    source_profile: Option<&str>,
    source_auth: Option<&str>,
) -> Request<Body> {
    let mut request = Request::builder()
        .method("POST")
        .uri(with_profile(
            format!("/v1/review-requests/{request_id}/notes"),
            "staff",
        ))
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("idempotency-key", idempotency_key);
    if let Some(source_profile) = source_profile {
        request = request.header(SOURCE_PROFILE_HEADER, source_profile);
    }
    if let Some(source_auth) = source_auth {
        request = request.header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"));
    }
    request
        .body(Body::from(
            serde_json::to_vec(&json!({
                "audience": "reviewers",
                "note": note,
            }))
            .expect("serialize review note"),
        ))
        .expect("review note HTTP request")
}

#[tokio::test]
async fn producer_http_create_recover_conflict_and_pending_result_are_closed() {
    let idp = MockIdp::start().await;
    let (app, _, source_revoked, source_changed, source_failure, source_state) = app(&idp).await;
    let mut request = review_request("producer-ref-1", &idp.issuer());
    request.title = Some("Review current record".to_owned());
    request.policy = registry_casework_core::PolicySelection::current("registry-correction");

    let obsolete_hosted_route = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/hosted-items")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from("{}"))
                .expect("obsolete hosted route request"),
        )
        .await
        .expect("obsolete hosted route response");
    assert_eq!(obsolete_hosted_route.status(), StatusCode::NOT_FOUND);

    let unauthenticated = app
        .clone()
        .oneshot(create_http_request(&request, None))
        .await
        .expect("unauthenticated response");
    assert_eq!(unauthenticated.status(), StatusCode::UNAUTHORIZED);

    let token = token(&idp);
    let kinds = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-policies", "producer"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("review policy request"),
        )
        .await
        .expect("review policy response");
    assert_eq!(kinds.status(), StatusCode::OK);
    let kinds: Vec<registry_casework_core::ReviewPolicyClosure> = serde_json::from_slice(
        &to_bytes(kinds.into_body(), 128 * 1024)
            .await
            .expect("bounded review policy response"),
    )
    .expect("review policy JSON");
    assert_eq!(kinds.len(), 2);
    assert!(kinds
        .iter()
        .any(|kind| kind.identity.id == "registry-correction"));

    let serialized = serde_json::to_string(&request).expect("serialize duplicate-key request");
    let duplicate_key_body = serialized.replacen('{', r#"{"policy":{},"#, 1);
    let duplicate_key = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile("/v1/review-requests", "producer"))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "duplicate-policy-member")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(duplicate_key_body))
                .expect("duplicate-key request"),
        )
        .await
        .expect("duplicate-key response");
    assert_eq!(duplicate_key.status(), StatusCode::UNPROCESSABLE_ENTITY);

    let lost_create_response = app
        .clone()
        .oneshot(create_http_request(&request, Some(&token)))
        .await
        .expect("created response");
    assert_eq!(lost_create_response.status(), StatusCode::CREATED);
    drop(lost_create_response);

    let reviewer_token = reviewer_token(&idp);
    let tasks_without_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("task list without source profile"),
        )
        .await
        .expect("task list response without source profile");
    // Under CASEWORK-RES-10, a mixed-project inbox that would be empty only
    // because an eligible reviewer's current-source candidates were skipped
    // without source credentials refuses with 401 source-authorization.required.
    assert_eq!(
        tasks_without_source_profile.status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        tasks_without_source_profile
            .headers()
            .get("www-authenticate")
            .and_then(|v| v.to_str().ok()),
        Some("Bearer")
    );
    let challenge: Value = serde_json::from_slice(
        &to_bytes(tasks_without_source_profile.into_body(), 32768)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(challenge["code"], "source-authorization.required");
    // A non-member has no visible candidates to skip, so their mixed-project
    // inbox still returns an empty 200 OK page (disclosing zero bits).
    let outsider_token = human_token(&idp, "outsider", "staff");
    let outsider_tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", outsider_token.authorization_header_value())
                .body(Body::empty())
                .expect("outsider task list without source headers"),
        )
        .await
        .expect("outsider task list response");
    assert_eq!(outsider_tasks.status(), StatusCode::OK);
    let outsider_page: ReviewTaskPage =
        serde_json::from_slice(&to_bytes(outsider_tasks.into_body(), 32768).await.unwrap())
            .unwrap();
    assert!(outsider_page.items.is_empty());

    let source_auth = source_token_value(&idp);
    let visible_tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("source-authorized task list"),
        )
        .await
        .expect("source-authorized task list response");
    assert_eq!(visible_tasks.status(), StatusCode::OK);
    let visible_tasks: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(visible_tasks.into_body(), 32 * 1024)
            .await
            .expect("bounded visible task list"),
    )
    .expect("visible task list JSON");
    assert_eq!(visible_tasks.items.len(), 1);
    let task_id = visible_tasks.items[0].task_id;

    source_failure.store(1, Ordering::SeqCst);
    let unavailable_tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("source-unavailable task list"),
        )
        .await
        .expect("source-unavailable task list response");
    assert_eq!(unavailable_tasks.status(), StatusCode::SERVICE_UNAVAILABLE);
    let unavailable = to_bytes(unavailable_tasks.into_body(), 32 * 1024)
        .await
        .unwrap();
    assert!(!String::from_utf8_lossy(&unavailable).contains("Review current record"));
    source_failure.store(2, Ordering::SeqCst);
    let invalid_source_tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("invalid-source task list"),
        )
        .await
        .expect("invalid-source task list response");
    assert_eq!(invalid_source_tasks.status(), StatusCode::BAD_GATEWAY);
    source_failure.store(0, Ordering::SeqCst);

    let missing_context_source_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("task context without source authorization"),
        )
        .await
        .expect("task context response without source authorization");
    assert_eq!(
        missing_context_source_auth.status(),
        StatusCode::UNAUTHORIZED
    );
    let missing_context_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("task context without source profile"),
        )
        .await
        .expect("task context response without source profile");
    assert_eq!(
        missing_context_source_profile.status(),
        StatusCode::BAD_REQUEST
    );
    let current_context = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("source-authorized task context"),
        )
        .await
        .expect("source-authorized task context response");
    assert_eq!(current_context.status(), StatusCode::OK);
    let current_context: serde_json::Value = serde_json::from_slice(
        &to_bytes(current_context.into_body(), 64 * 1024)
            .await
            .expect("bounded current task context"),
    )
    .expect("current task context JSON");
    assert_eq!(current_context["context"]["bindingStatus"], "current");
    assert_eq!(
        current_context["context"]["projection"]["display"]["summary"],
        "Authorized source view"
    );
    assert!(current_context.get("initiator").is_none());

    source_changed.store(true, Ordering::SeqCst);
    let changed_context = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("changed-binding task context"),
        )
        .await
        .expect("changed-binding task context response");
    assert_eq!(changed_context.status(), StatusCode::NOT_FOUND);
    let changed_context: Value =
        serde_json::from_slice(&to_bytes(changed_context.into_body(), 32768).await.unwrap())
            .unwrap();
    assert_eq!(changed_context["code"], "request.not-found");
    assert!(!changed_context
        .to_string()
        .contains("Authorized source view"));
    source_changed.store(false, Ordering::SeqCst);

    *source_state.lock().expect("source state lock") = SourceReviewability::Cancelled;
    let terminal_task_read = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks/{task_id}"), "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("terminal-source task read"),
        )
        .await
        .expect("terminal-source task read response");
    assert_eq!(terminal_task_read.status(), StatusCode::NOT_FOUND);
    let terminal_claim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/claim"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .header("if-match", "\"1\"")
                .header("idempotency-key", "claim-terminal-source")
                .body(Body::empty())
                .expect("terminal-source claim"),
        )
        .await
        .expect("terminal-source claim response");
    assert_eq!(terminal_claim.status(), StatusCode::NOT_FOUND);
    // A provider that marks the frozen subject unreviewable conceals the task.
    *source_state.lock().expect("source state lock") = SourceReviewability::Completed;
    let completed_task_read = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks/{task_id}"), "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("completed-source task read"),
        )
        .await
        .expect("completed-source task read response");
    assert_eq!(completed_task_read.status(), StatusCode::NOT_FOUND);
    *source_state.lock().expect("source state lock") = SourceReviewability::Open;
    let active_context = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("active-source task context"),
        )
        .await
        .expect("active-source task context response");
    assert_eq!(active_context.status(), StatusCode::OK);

    source_revoked.store(true, Ordering::SeqCst);
    let concealed_context = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("concealed task context"),
        )
        .await
        .expect("concealed task context response");
    assert_eq!(concealed_context.status(), StatusCode::NOT_FOUND);
    let revoked_tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("revoked task list"),
        )
        .await
        .expect("revoked task list response");
    assert_eq!(revoked_tasks.status(), StatusCode::OK);
    let revoked_tasks: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(revoked_tasks.into_body(), 32 * 1024)
            .await
            .expect("bounded revoked task list"),
    )
    .expect("revoked task list JSON");
    assert!(revoked_tasks.items.is_empty());
    let revoked_task_read = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks/{task_id}"), "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("revoked task read"),
        )
        .await
        .expect("revoked task read response");
    assert_eq!(revoked_task_read.status(), StatusCode::NOT_FOUND);

    let recovered = app
        .clone()
        .oneshot(create_http_request(&request, Some(&token)))
        .await
        .expect("recovered response");
    assert_eq!(recovered.status(), StatusCode::OK);
    let created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(recovered.into_body(), 32 * 1024)
            .await
            .expect("bounded recovered create response"),
    )
    .expect("recovered create response JSON");

    let changed = app
        .clone()
        .oneshot(create_http_request(
            &review_request("changed-body", &idp.issuer()),
            Some(&token),
        ))
        .await
        .expect("conflict response");
    assert_eq!(changed.status(), StatusCode::CONFLICT);
    let changed: serde_json::Value = serde_json::from_slice(
        &to_bytes(changed.into_body(), 16 * 1024)
            .await
            .expect("bounded conflict response"),
    )
    .expect("conflict problem JSON");
    assert_eq!(changed["code"], "idempotency.key-reused");

    let pending = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/result", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("pending result request"),
        )
        .await
        .expect("pending result response");
    assert_eq!(pending.status(), StatusCode::ACCEPTED);

    let plain_request = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("plain request view"),
        )
        .await
        .expect("plain request response");
    assert_eq!(plain_request.status(), StatusCode::OK);
    let plain_request: Value = serde_json::from_slice(
        &to_bytes(plain_request.into_body(), 32 * 1024)
            .await
            .expect("bounded plain request response"),
    )
    .expect("plain request JSON");
    assert!(plain_request.get("progressCode").is_none());

    let progress_request = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!(
                        "/v1/review-requests/{}?include=progress",
                        created.request_id
                    ),
                    "producer",
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("progress request view"),
        )
        .await
        .expect("progress request response");
    assert_eq!(progress_request.status(), StatusCode::OK);
    let progress_request: Value = serde_json::from_slice(
        &to_bytes(progress_request.into_body(), 32 * 1024)
            .await
            .expect("bounded progress request response"),
    )
    .expect("progress request JSON");
    assert_eq!(progress_request["progressCode"], "initial-review");

    let invalid_projection = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}?include=stage", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("invalid progress option"),
        )
        .await
        .expect("invalid progress response");
    assert_eq!(invalid_projection.status(), StatusCode::BAD_REQUEST);

    let source_scoped = app
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {token}"))
                .header(SOURCE_PROFILE_HEADER, "source-reader")
                .body(Body::empty())
                .expect("source-scoped request"),
        )
        .await
        .expect("source-scoped response");
    assert_eq!(source_scoped.status(), StatusCode::BAD_REQUEST);

    idp.stop().await;
}

#[tokio::test]
async fn producer_progress_omits_an_unmapped_active_stage() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (accepted, _) = create_answer_task(&app, &database, &idp, "unmapped-progress").await;
    let producer_token = token(&idp);

    let response = app
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!(
                        "/v1/review-requests/{}?include=progress",
                        accepted.request_id
                    ),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::empty())
                .expect("unmapped progress request"),
        )
        .await
        .expect("unmapped progress response");

    assert_eq!(response.status(), StatusCode::OK);
    let response: Value = serde_json::from_slice(
        &to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded unmapped progress response"),
    )
    .expect("unmapped progress JSON");
    assert_eq!(response["lifecycle"], "reviewing");
    assert_eq!(response["activeStage"], "answer");
    assert!(response.get("progressCode").is_none());

    idp.stop().await;
}

#[tokio::test]
async fn requester_history_and_notes_require_the_admitted_producer_id_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let producer_token = token(&idp);
    let created = app
        .clone()
        .oneshot(create_http_request(
            &review_request("producer-isolation", &idp.issuer()),
            Some(&producer_token),
        ))
        .await
        .expect("create producer-isolation review");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(created.into_body(), 32 * 1024)
            .await
            .expect("bounded producer-isolation create response"),
    )
    .expect("producer-isolation create JSON");

    let alternate_token = alternate_producer_token(&idp);
    let cross_producer_history = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "producer-alternate",
                ))
                .header("authorization", format!("Bearer {alternate_token}"))
                .body(Body::empty())
                .expect("cross-producer history request"),
        )
        .await
        .expect("cross-producer history response");
    assert_eq!(cross_producer_history.status(), StatusCode::NOT_FOUND);

    let cross_producer_note = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-requests/{}/notes", created.request_id),
                    "producer-alternate",
                ))
                .header("authorization", format!("Bearer {alternate_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "cross-producer-note")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "audience": "requester",
                        "note": "cross-producer note must not be stored"
                    }))
                    .expect("serialize cross-producer note"),
                ))
                .expect("cross-producer note request"),
        )
        .await
        .expect("cross-producer note response");
    assert_eq!(cross_producer_note.status(), StatusCode::NOT_FOUND);

    let owner_history = app
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::empty())
                .expect("owning producer history request"),
        )
        .await
        .expect("owning producer history response");
    assert_eq!(owner_history.status(), StatusCode::OK);
    let owner_history = String::from_utf8(
        to_bytes(owner_history.into_body(), 64 * 1024)
            .await
            .expect("bounded owning producer history")
            .to_vec(),
    )
    .expect("owning producer history UTF-8");
    assert!(!owner_history.contains("cross-producer note must not be stored"));

    idp.stop().await;
}

#[tokio::test]
async fn source_context_review_history_notes_and_clocks_require_current_pinned_source_visibility_over_http(
) {
    let idp = MockIdp::start().await;
    let (app, _, source_revoked, _, _, _) = app(&idp).await;
    let producer_token = token(&idp);
    let created = app
        .clone()
        .oneshot(create_http_request(
            &review_request("source-history", &idp.issuer()),
            Some(&producer_token),
        ))
        .await
        .expect("create source-context review");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(created.into_body(), 32 * 1024)
            .await
            .expect("bounded source-context create response"),
    )
    .expect("source-context create JSON");

    let requester_clocks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::empty())
                .expect("requester source-context clocks"),
        )
        .await
        .expect("requester source-context clocks response");
    assert_eq!(requester_clocks.status(), StatusCode::OK);
    let requester_clocks_with_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .body(Body::empty())
                .expect("requester clocks with source profile"),
        )
        .await
        .expect("requester source-profile clocks response");
    assert_eq!(
        requester_clocks_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let reviewer_token = reviewer_token(&idp);
    let source_auth = source_token_value(&idp);
    let missing_clock_source_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("source clocks without source authorization"),
        )
        .await
        .expect("source clocks response without source authorization");
    assert_eq!(missing_clock_source_auth.status(), StatusCode::UNAUTHORIZED);
    let missing_clock_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("source clocks without source profile"),
        )
        .await
        .expect("source clocks response without source profile");
    assert_eq!(
        missing_clock_source_profile.status(),
        StatusCode::BAD_REQUEST
    );
    let authorized_clocks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("authorized source clocks"),
        )
        .await
        .expect("authorized source clocks response");
    assert_eq!(authorized_clocks.status(), StatusCode::OK);
    let note_canary = "SOURCE_HISTORY_NOTE_CANARY";
    let missing_note_source_auth = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "source-history-note-missing-auth",
            "must not be stored",
            None,
            None,
        ))
        .await
        .expect("source note response without source authorization");
    assert_eq!(missing_note_source_auth.status(), StatusCode::UNAUTHORIZED);
    let missing_note_source_profile = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "source-history-note-missing-profile",
            "must not be stored",
            None,
            Some(&source_auth),
        ))
        .await
        .expect("source note response without source profile");
    assert_eq!(
        missing_note_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let note = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "source-history-note",
            note_canary,
            Some("reviewer-source"),
            Some(&source_auth),
        ))
        .await
        .expect("source history note response");
    assert_eq!(note.status(), StatusCode::OK);

    let missing_source_auth = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("source history without source authorization"),
        )
        .await
        .expect("source history response without source authorization");
    assert_eq!(missing_source_auth.status(), StatusCode::UNAUTHORIZED);
    let missing_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("source history without source profile"),
        )
        .await
        .expect("source history response without source profile");
    assert_eq!(missing_source_profile.status(), StatusCode::BAD_REQUEST);

    let authorized = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("authorized source history"),
        )
        .await
        .expect("authorized source history response");
    assert_eq!(authorized.status(), StatusCode::OK);
    let authorized = String::from_utf8(
        to_bytes(authorized.into_body(), 64 * 1024)
            .await
            .expect("bounded authorized source history")
            .to_vec(),
    )
    .expect("authorized source history UTF-8");
    assert!(authorized.contains(note_canary));

    source_revoked.store(true, Ordering::SeqCst);
    let revoked_clocks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("revoked source clocks"),
        )
        .await
        .expect("revoked source clocks response");
    assert_eq!(revoked_clocks.status(), StatusCode::NOT_FOUND);
    let revoked_note_canary = "REVOKED_SOURCE_NOTE_CANARY";
    let revoked_note = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "source-history-note-after-revocation",
            revoked_note_canary,
            Some("reviewer-source"),
            Some(&source_auth),
        ))
        .await
        .expect("revoked source note response");
    assert_eq!(revoked_note.status(), StatusCode::NOT_FOUND);

    let revoked = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("revoked source history"),
        )
        .await
        .expect("revoked source history response");
    assert_eq!(revoked.status(), StatusCode::NOT_FOUND);
    let revoked = String::from_utf8(
        to_bytes(revoked.into_body(), 16 * 1024)
            .await
            .expect("bounded revoked source history problem")
            .to_vec(),
    )
    .expect("revoked source history problem UTF-8");
    assert!(!revoked.contains(note_canary));

    source_revoked.store(false, Ordering::SeqCst);
    let restored = app
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("restored source history"),
        )
        .await
        .expect("restored source history response");
    assert_eq!(restored.status(), StatusCode::OK);
    let restored = String::from_utf8(
        to_bytes(restored.into_body(), 64 * 1024)
            .await
            .expect("bounded restored source history")
            .to_vec(),
    )
    .expect("restored source history UTF-8");
    assert!(restored.contains(note_canary));
    assert!(!restored.contains(revoked_note_canary));

    idp.stop().await;
}

#[tokio::test]
async fn review_task_cursor_refusals_are_concealed_result_expired_problems_over_http() {
    let idp = MockIdp::start().await;
    let (app, service, revoked, _, _, _, database) = app_with_database(&idp).await;
    let source_request = review_request_for_subject(
        "cursor-source-canary",
        "cursor-source-canary",
        &idp.issuer(),
    );
    let (accepted, _anchor) = create_task(&app, &database, &idp, &source_request).await;
    let (_, following) = create_task(
        &app,
        &database,
        &idp,
        &review_request_for_subject("cursor-following", "cursor-following", &idp.issuer()),
    )
    .await;
    let problem = |response: axum::response::Response| async move {
        assert_eq!(response.status(), StatusCode::GONE);
        assert_eq!(response.headers()[CONTENT_TYPE], "application/problem+json");
        let body: Value = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("bounded cursor problem"),
        )
        .expect("cursor problem JSON");
        assert_eq!(body["code"], "review.result-expired");
        assert_eq!(body["status"], 410);
        assert_eq!(
            body["type"],
            registry_casework::problem::ProblemCode::ReviewResultExpired.type_uri()
        );
        assert_eq!(body.as_object().expect("problem object").len(), 6);
        assert!(!body.to_string().contains("cursor-source-canary"));
        body
    };
    let work_list_page = |response: axum::response::Response| async move {
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("bounded work list page"),
        )
        .expect("work list page JSON");
        assert!(!body.to_string().contains("cursor-source-canary"));
        body
    };
    let mut issued_cursors = BTreeMap::new();
    for (path, principal, profile) in [
        ("/v1/review-tasks", "reviewer", "staff"),
        ("/v1/review-tasks/supervision", "supervisor", "supervisor"),
    ] {
        let bearer = idp.mint_token(json!({
            "aud": AUDIENCE,
            "sub": principal,
            "registry_principal": principal,
            "scope": format!("casework:{profile}"),
            "registry_actor_kind": "human"
        }));
        let source_auth = source_token_for_value(&idp, principal);
        let list = |cursor: Uuid, source_profile: Option<&str>, queue: &str| {
            let mut request = Request::builder()
                .uri(with_profile(
                    format!("{path}?queue={queue}&cursor={cursor}&limit=1"),
                    profile,
                ))
                .header("authorization", format!("Bearer {bearer}"));
            if let Some(source_profile) = source_profile {
                request = request
                    .header(SOURCE_PROFILE_HEADER, source_profile)
                    .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"));
            }
            app.clone().oneshot(
                request
                    .body(Body::empty())
                    .expect("cursor task page request"),
            )
        };
        let initial = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(with_profile(
                        format!("{path}?queue=review&limit=1"),
                        profile,
                    ))
                    .header("authorization", format!("Bearer {bearer}"))
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(initial.status(), StatusCode::OK);
        let initial: Value =
            serde_json::from_slice(&to_bytes(initial.into_body(), 32768).await.unwrap()).unwrap();
        let cursor: Uuid = initial["nextCursor"].as_str().unwrap().parse().unwrap();
        issued_cursors.insert(path, cursor);
        let authorized = list(cursor, Some("reviewer-source"), "review")
            .await
            .expect("authorized source cursor response");
        assert_eq!(authorized.status(), StatusCode::OK);
        let authorized: Value = serde_json::from_slice(
            &to_bytes(authorized.into_body(), 32 * 1024)
                .await
                .expect("bounded authorized cursor page"),
        )
        .expect("authorized cursor page JSON");
        assert_eq!(authorized["items"].as_array().unwrap().len(), 1);
        assert_eq!(authorized["items"][0]["taskId"], following.to_string());

        for (cursor, source_profile, queue) in [
            (Uuid::new_v4(), Some("reviewer-source"), "review"),
            (cursor, None, "review"),
            (cursor, Some("other-source-profile"), "review"),
            (cursor, Some("reviewer-source"), "elsewhere"),
        ] {
            problem(list(cursor, source_profile, queue).await.unwrap()).await;
        }
        revoked.store(true, Ordering::SeqCst);
        let response = list(cursor, Some("reviewer-source"), "review")
            .await
            .unwrap();
        if path == "/v1/review-tasks" {
            // The work list goes on from its place and shows what the source
            // still confirms, which is nothing.
            assert_eq!(
                work_list_page(response).await,
                json!({"items": [], "status": "complete"})
            );
        } else {
            problem(response).await;
        }
        revoked.store(false, Ordering::SeqCst);
    }
    service
        .cancel_review_request(
            &ActorContext {
                principal: registry_casework_core::IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "registry-service".to_owned(),
                },
                profile_id: "producer".to_owned(),
                role: CaseworkActsAs::Requester,
            },
            accepted.request_id,
            registry_casework_core::ReviewCancelRequest {
                subject: source_request.subject,
                reason: "End the cursor fixture".to_owned(),
            },
            "cancel-cursor-anchor",
        )
        .await
        .expect("settle cursor anchor before expiry");
    database
        .execute(
            "UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',
             result_available_until=now()-interval '1 day' WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .expect("expire the retained cursor anchor");
    for (path, principal, profile) in [
        ("/v1/review-tasks", "reviewer", "staff"),
        ("/v1/review-tasks/supervision", "supervisor", "supervisor"),
    ] {
        let bearer = idp.mint_token(json!({
            "aud": AUDIENCE,
            "sub": principal,
            "registry_principal": principal,
            "scope": format!("casework:{profile}"),
            "registry_actor_kind": "human"
        }));
        let source_auth = source_token_for_value(&idp, principal);
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(with_profile(
                        format!(
                            "{path}?queue=review&limit=1&cursor={}",
                            issued_cursors[path]
                        ),
                        profile,
                    ))
                    .header("authorization", format!("Bearer {bearer}"))
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                    .body(Body::empty())
                    .expect("expired cursor request"),
            )
            .await
            .expect("expired cursor response");
        if path == "/v1/review-tasks" {
            let page = work_list_page(response).await;
            assert_eq!(page["items"].as_array().unwrap().len(), 1);
            assert_eq!(page["items"][0]["taskId"], following.to_string());
        } else {
            problem(response).await;
        }
    }
    idp.stop().await;
}

#[tokio::test]
async fn review_task_inbox_passes_concealed_cases_and_refuses_only_a_broad_reference_query() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _) = app(&idp).await;
    let producer = ActorContext {
        principal: registry_casework_core::IssuerPrincipal {
            issuer: idp.issuer(),
            subject: "registry-service".to_owned(),
        },
        profile_id: "producer".to_owned(),
        role: CaseworkActsAs::Requester,
    };
    for index in 0..25 {
        service
            .create_review_request(
                &producer,
                review_request_for_subject(
                    &format!("concealed-{index:04}"),
                    &format!("concealed-reference-{index:04}"),
                    &idp.issuer(),
                ),
                &format!("concealed-create-{index:04}"),
            )
            .await
            .expect("create concealed review task");
    }
    let visible = service
        .create_review_request(
            &producer,
            review_request_for_subject(
                "visible-after-budget",
                "visible-after-budget-reference",
                &idp.issuer(),
            ),
            "visible-after-budget-create",
        )
        .await
        .expect("create visible review task");

    let reviewer_token = reviewer_token(&idp);
    let source_auth = source_token_value(&idp);
    let list = |query: String| {
        app.clone().oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks?{query}"), "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("task page request"),
        )
    };
    let first = list("limit=1".to_owned())
        .await
        .expect("first task page response");
    assert_eq!(first.status(), StatusCode::OK);
    let first = to_bytes(first.into_body(), 32768).await.unwrap();
    assert!(!String::from_utf8_lossy(&first).contains("concealed"));
    let first: ReviewTaskPage = serde_json::from_slice(&first).unwrap();
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].request_id, visible.accepted.request_id);
    assert!(first.next_cursor.is_none());
    assert_eq!(first.status, PageStatus::Complete);

    let broad = list("limit=1&sort=reference".to_owned())
        .await
        .expect("broad reference query response");
    assert_eq!(broad.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let problem: Value =
        serde_json::from_slice(&to_bytes(broad.into_body(), 32768).await.unwrap()).unwrap();
    assert_eq!(problem["code"], "review.query-too-broad");
    assert!(!problem.to_string().contains("concealed"));
    let subject = &visible.accepted.subject;
    // This fixture's identifiers and digest contain only URI-safe ASCII.
    let query = format!(
        "subjectSource={}&subjectType={}&subjectId={}&subjectVersion={}&subjectDigest={}",
        subject.source, subject.subject_type, subject.id, subject.version, subject.digest
    );
    let second = list(format!("limit=1&sort=reference&{query}"))
        .await
        .unwrap();
    assert_eq!(second.status(), StatusCode::OK);
    let second: ReviewTaskPage =
        serde_json::from_slice(&to_bytes(second.into_body(), 32768).await.unwrap()).unwrap();
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].request_id, visible.accepted.request_id);
    assert!(second.next_cursor.is_none());
    assert_eq!(second.status, PageStatus::Complete);

    idp.stop().await;
}

#[tokio::test]
async fn mixed_context_inbox_lists_submitted_and_source_tasks_together() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let producer_token = token(&idp);
    let source_created = app
        .clone()
        .oneshot(create_http_request(
            &review_request("mixed-source-ref", &idp.issuer()),
            Some(&producer_token),
        ))
        .await
        .expect("create mixed source-context review");
    assert_eq!(source_created.status(), StatusCode::CREATED);
    let source_created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(source_created.into_body(), 32 * 1024)
            .await
            .expect("bounded mixed source create response"),
    )
    .expect("mixed source create JSON");

    let mut answer_request = review_request("mixed-answer-ref", &idp.issuer());
    answer_request.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    answer_request.subject.id = "answer-record-1".to_owned();
    answer_request.subject.digest = ContentDigest::for_bytes(b"answer-record-1");
    answer_request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };
    let answer_created = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile("/v1/review-requests", "producer"))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "create-mixed-answer")
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::from(
                    serde_json::to_vec(&answer_request).expect("serialize mixed answer create"),
                ))
                .expect("mixed answer create request"),
        )
        .await
        .expect("create mixed submitted-context review");
    assert_eq!(answer_created.status(), StatusCode::CREATED);
    let answer_created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(answer_created.into_body(), 32 * 1024)
            .await
            .expect("bounded mixed answer create response"),
    )
    .expect("mixed answer create JSON");

    let reviewer_token = reviewer_token(&idp);
    let source_auth = source_token_value(&idp);
    // A supplied source profile and source credential declare the caller's
    // source visibility; they do not narrow the unified inbox to source-backed
    // kinds, so one page carries both the approval and the answer task.
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("mixed inbox task page request"),
        )
        .await
        .expect("mixed inbox task page response");
    assert_eq!(listed.status(), StatusCode::OK);
    let listed: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(listed.into_body(), 32 * 1024)
            .await
            .expect("bounded mixed inbox task page"),
    )
    .expect("mixed inbox task page JSON");
    let mut listed_requests: Vec<Uuid> = listed.items.iter().map(|task| task.request_id).collect();
    listed_requests.sort();
    let mut expected = vec![source_created.request_id, answer_created.request_id];
    expected.sort();
    assert_eq!(
        listed_requests, expected,
        "one inbox page must list both context strategies"
    );

    // Without the profile only the submitted-context task stays visible:
    // source-backed candidates require the caller-scoped source read.
    let submitted_only = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("profile-less inbox task page request"),
        )
        .await
        .expect("profile-less inbox task page response");
    assert_eq!(submitted_only.status(), StatusCode::OK);
    let submitted_only: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(submitted_only.into_body(), 32 * 1024)
            .await
            .expect("bounded profile-less inbox task page"),
    )
    .expect("profile-less inbox task page JSON");
    assert_eq!(submitted_only.items.len(), 1);
    assert_eq!(
        submitted_only.items[0].request_id,
        answer_created.request_id
    );

    idp.stop().await;
}

async fn list_inbox(app: &axum::Router, idp: &MockIdp) -> Vec<Value> {
    let listed = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {}", reviewer_token(idp)))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    format!("Bearer {}", source_token_value(idp)),
                )
                .body(Body::empty())
                .expect("inbox task page request"),
        )
        .await
        .expect("inbox task page response");
    assert_eq!(listed.status(), StatusCode::OK);
    let page: Value = serde_json::from_slice(
        &to_bytes(listed.into_body(), 64 * 1024)
            .await
            .expect("bounded inbox task page"),
    )
    .expect("inbox task page JSON");
    page["items"].as_array().expect("inbox items").clone()
}

#[tokio::test]
async fn the_inbox_marks_a_task_whose_source_thread_has_unread_party_messages() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let suffix = Uuid::new_v4().simple().to_string();
    let unread = format!("thread-unread-{suffix}");
    let read = format!("thread-read-{suffix}");
    let without = format!("no-thread-{suffix}");
    let owner = format!("owner-thread-{suffix}");
    {
        let mut threads = SOURCE_THREADS.lock().unwrap();
        threads.insert(unread.clone(), (2, true));
        threads.insert(read.clone(), (0, true));
        // This count is the owner's unread office messages.
        threads.insert(owner.clone(), (3, false));
    }
    let mut requests = BTreeMap::new();
    for subject in [&unread, &read, &without, &owner] {
        let mut request = create_http_request(
            &review_request_for_subject(subject, &format!("ref-{subject}"), &idp.issuer()),
            Some(&token(&idp)),
        );
        request.headers_mut().insert(
            "idempotency-key",
            format!("create-{subject}")
                .parse()
                .expect("idempotency key"),
        );
        let created = app
            .clone()
            .oneshot(request)
            .await
            .expect("create a source-context review");
        assert_eq!(created.status(), StatusCode::CREATED);
        let created: ReviewRequestAccepted = serde_json::from_slice(
            &to_bytes(created.into_body(), 32 * 1024)
                .await
                .expect("bounded create response"),
        )
        .expect("create JSON");
        requests.insert(created.request_id.to_string(), subject.clone());
    }
    let unread_markers = |items: &[Value]| {
        items
            .iter()
            .filter_map(|item| {
                let subject = requests.get(item["requestId"].as_str()?)?;
                Some((subject.clone(), item.get("unreadMessages").cloned()))
            })
            .collect::<BTreeMap<_, _>>()
    };

    let items = list_inbox(&app, &idp).await;
    assert_eq!(
        unread_markers(&items),
        BTreeMap::from([
            (unread.clone(), Some(json!(2))),
            (read.clone(), None),
            (without.clone(), None),
            (owner.clone(), None),
        ]),
        "only the task whose thread has unread party messages carries the count"
    );
    // The marker is the count alone: nothing of the thread's text, author or
    // timing reaches the inbox item.
    for item in &items {
        for member in ["messages", "lastSentAt", "text", "from", "sentBy"] {
            assert!(item.get(member).is_none(), "{member} in {item}");
        }
    }

    // Reading the thread in the source moves the office's read position.
    SOURCE_THREADS
        .lock()
        .unwrap()
        .insert(unread.clone(), (0, true));
    let items = list_inbox(&app, &idp).await;
    assert_eq!(unread_markers(&items)[&unread], None);

    {
        let mut threads = SOURCE_THREADS.lock().unwrap();
        threads.remove(&unread);
        threads.remove(&read);
        threads.remove(&owner);
    }
    idp.stop().await;
}

#[tokio::test]
async fn an_answer_with_an_impossible_date_is_refused_and_can_be_corrected_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (created, task_id) = create_answer_task(&app, &database, &idp, "dated-answer").await;
    let reviewer_token = reviewer_token(&idp);
    claim_task_over_http(&app, task_id, &reviewer_token, "claim-dated-answer").await;
    let answer = |answered_on: &str| {
        json!({
            "decision": {
                "type": "answer",
                "outcome": "found",
                "result": {"answer": "The dated answer", "answeredOn": answered_on}
            }
        })
    };

    let refused = decide_task_over_http(
        &app,
        task_id,
        &reviewer_token,
        "decide-impossible-date",
        &answer("2026-02-30"),
    )
    .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    for (header, expected) in [
        (VALIDATION_PATH_HEADER, "$.result/answeredOn"),
        (VALIDATION_REASON_HEADER, "schema-mismatch"),
    ] {
        assert_eq!(
            refused
                .headers()
                .get(header)
                .and_then(|value| value.to_str().ok()),
            Some(expected)
        );
    }
    let refused = to_bytes(refused.into_body(), 32 * 1024)
        .await
        .expect("bounded impossible-date problem");
    assert!(!String::from_utf8_lossy(&refused).contains("2026-02-30"));

    let task = database
        .query_one(
            "SELECT state,holder_subject FROM casework_review_tasks WHERE task_id=$1",
            &[&task_id],
        )
        .await
        .expect("task after the refused answer");
    assert_eq!(task.get::<_, String>(0), "claimed");
    assert_eq!(
        task.get::<_, Option<String>>(1).as_deref(),
        Some("reviewer")
    );

    let corrected = decide_task_over_http(
        &app,
        task_id,
        &reviewer_token,
        "decide-corrected-date",
        &answer("2026-02-28"),
    )
    .await;
    assert_eq!(corrected.status(), StatusCode::NO_CONTENT);
    let result = review_result_over_http(&app, &idp, created.request_id).await;
    assert_eq!(
        result.result,
        Some(json!({"answer": "The dated answer", "answeredOn": "2026-02-28"}))
    );
}

#[tokio::test]
async fn standalone_structured_answer_can_be_claimed_decided_and_polled_over_http() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, _, _) = app(&idp).await;
    let mut request = review_request("answer-ref-1", &idp.issuer());
    request.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    request.subject.id = "answer-record-1".to_owned();
    request.subject.digest = ContentDigest::for_bytes(b"answer-record-1");
    request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };

    let producer_token = token(&idp);
    // An explicit JSON null must not be silently treated as an omitted field:
    // the protocol keeps it present so check() rejects the non-object shape.
    let mut null_constraints_body =
        serde_json::to_value(&request).expect("serialize null-constraints request");
    null_constraints_body["requesterReference"] = json!("answer-null-constraints");
    null_constraints_body["resultConstraints"] = Value::Null;
    let null_constraints = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile("/v1/review-requests", "producer"))
                .header("authorization", format!("Bearer {producer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("idempotency-key", "create-null-constraints")
                .body(Body::from(
                    serde_json::to_vec(&null_constraints_body)
                        .expect("serialize explicit-null constraints"),
                ))
                .expect("explicit-null constraints request"),
        )
        .await
        .expect("explicit-null constraints response");
    assert_eq!(null_constraints.status(), StatusCode::BAD_REQUEST);
    assert!(
        null_constraints
            .headers()
            .get(REVIEW_VALIDATION_PATH_HEADER)
            .is_none(),
        "the protocol rejects a non-object shape without structured detail"
    );
    let null_constraints_problem: Value = serde_json::from_slice(
        &to_bytes(null_constraints.into_body(), 32 * 1024)
            .await
            .expect("bounded explicit-null constraints problem"),
    )
    .expect("explicit-null constraints problem JSON");
    assert_eq!(null_constraints_problem["code"], "request.invalid");

    let created = app
        .clone()
        .oneshot(create_http_request(&request, Some(&producer_token)))
        .await
        .expect("create standalone answer response");
    assert_eq!(created.status(), StatusCode::CREATED);
    let created: ReviewRequestAccepted = serde_json::from_slice(
        &to_bytes(created.into_body(), 32 * 1024)
            .await
            .expect("bounded standalone answer create response"),
    )
    .expect("standalone answer create JSON");

    let reviewer_token = reviewer_token(&idp);
    let tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("standalone answer task list request"),
        )
        .await
        .expect("standalone answer task list response");
    assert_eq!(tasks.status(), StatusCode::OK);
    let tasks: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(tasks.into_body(), 32 * 1024)
            .await
            .expect("bounded standalone answer task list"),
    )
    .expect("standalone answer task list JSON");
    assert_eq!(tasks.items.len(), 1);
    let task_id = tasks.items[0].task_id;

    let submitted_history = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("submitted-context history request"),
        )
        .await
        .expect("submitted-context history response");
    assert_eq!(submitted_history.status(), StatusCode::OK);

    let submitted_history_with_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .body(Body::empty())
                .expect("submitted-context history with source profile"),
        )
        .await
        .expect("submitted-context source-profile response");
    assert_eq!(
        submitted_history_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let submitted_clocks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("submitted-context clocks request"),
        )
        .await
        .expect("submitted-context clocks response");
    assert_eq!(submitted_clocks.status(), StatusCode::OK);

    let submitted_clocks_with_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/clocks", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .body(Body::empty())
                .expect("submitted-context clocks with source profile"),
        )
        .await
        .expect("submitted-context source-profile clocks response");
    assert_eq!(
        submitted_clocks_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let submitted_note = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "submitted-note",
            "Submitted context note",
            None,
            None,
        ))
        .await
        .expect("submitted-context note response");
    assert_eq!(submitted_note.status(), StatusCode::OK);

    let submitted_note_with_source_profile = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "submitted-note-with-source-profile",
            "must not be stored",
            Some("reviewer-source"),
            None,
        ))
        .await
        .expect("submitted-context note response with source profile");
    assert_eq!(
        submitted_note_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let maximum_utf8_note = "é".repeat(1_000);
    let maximum_utf8_note_response = app
        .clone()
        .oneshot(review_note_http_request(
            created.request_id,
            &reviewer_token,
            "submitted-note-maximum-utf8",
            &maximum_utf8_note,
            None,
            None,
        ))
        .await
        .expect("maximum UTF-8 note response");
    assert_eq!(maximum_utf8_note_response.status(), StatusCode::OK);

    for (idempotency_key, invalid_note) in [
        ("submitted-note-over-maximum-utf8", "é".repeat(1_001)),
        ("submitted-note-whitespace", " \u{00a0}\u{3000}".to_owned()),
        ("submitted-note-control", "safe\u{0085}unsafe".to_owned()),
    ] {
        let response = app
            .clone()
            .oneshot(review_note_http_request(
                created.request_id,
                &reviewer_token,
                idempotency_key,
                &invalid_note,
                None,
                None,
            ))
            .await
            .expect("invalid review note response");
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    let claimed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/claim"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header("if-match", "\"1\"")
                .header("idempotency-key", "claim-answer-record-1")
                .body(Body::empty())
                .expect("claim standalone answer request"),
        )
        .await
        .expect("claim standalone answer response");
    assert_eq!(claimed.status(), StatusCode::OK);

    let previous_spelling = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", "decision-previous-spelling")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {
                            "type": "changes_requested",
                            "outcome": "found"
                        }
                    }))
                    .expect("serialize a decision in the previous spelling"),
                ))
                .expect("previous-spelling decision request"),
        )
        .await
        .expect("previous-spelling decision response");
    assert_eq!(
        previous_spelling.status(),
        StatusCode::UNPROCESSABLE_ENTITY,
        "the decision type has one spelling: changes-requested"
    );
    assert_eq!(
        previous_spelling
            .headers()
            .get(VALIDATION_PATH_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("$.decision.type")
    );
    assert_eq!(
        previous_spelling
            .headers()
            .get(VALIDATION_REASON_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("schema-mismatch")
    );
    let previous_spelling_problem: Value = serde_json::from_slice(
        &to_bytes(previous_spelling.into_body(), 32 * 1024)
            .await
            .expect("bounded previous-spelling problem"),
    )
    .expect("previous-spelling problem JSON");
    assert_eq!(previous_spelling_problem["code"], "request.unprocessable");

    let null_result = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", "answer-null-result")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {
                            "type": "answer",
                            "outcome": "found",
                            "result": null
                        }
                    }))
                    .expect("serialize explicit-null result"),
                ))
                .expect("explicit-null result request"),
        )
        .await
        .expect("explicit-null result response");
    assert_eq!(null_result.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        null_result
            .headers()
            .get(VALIDATION_PATH_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("$.result")
    );
    assert_eq!(
        null_result
            .headers()
            .get(VALIDATION_REASON_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("object-required")
    );
    let null_result_problem: Value = serde_json::from_slice(
        &to_bytes(null_result.into_body(), 32 * 1024)
            .await
            .expect("bounded explicit-null result problem"),
    )
    .expect("explicit-null result problem JSON");
    assert_eq!(null_result_problem["code"], "request.invalid");

    let oversized_public_reason = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", "answer-oversized-public-reason")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {
                            "type": "answer",
                            "outcome": "found",
                            "publicReason": "x".repeat(MAXIMUM_PUBLIC_REASON_BYTES + 1),
                            "result": {}
                        }
                    }))
                    .expect("serialize an oversized public reason"),
                ))
                .expect("oversized public reason request"),
        )
        .await
        .expect("oversized public reason response");
    assert_eq!(oversized_public_reason.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        oversized_public_reason
            .headers()
            .get(VALIDATION_PATH_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("$.publicReason")
    );
    assert_eq!(
        oversized_public_reason
            .headers()
            .get(VALIDATION_REASON_HEADER)
            .and_then(|value| value.to_str().ok()),
        Some("maximum-bytes-exceeded"),
        "an oversized public reason names the byte bound"
    );

    let decision = ReviewTaskDecisionRequest {
        decision: DecisionKind::Answer {
            outcome: "found".to_owned(),
            public_reason: None,
            reason: None,
            result: Some(json!({"answer":"The structured answer"})),
        },
    };
    let decided = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", "answer-answer-record-1")
                .body(Body::from(
                    serde_json::to_vec(&decision).expect("serialize answer decision"),
                ))
                .expect("decide standalone answer request"),
        )
        .await
        .expect("decide standalone answer response");
    if decided.status() != StatusCode::NO_CONTENT {
        let actor = ActorContext {
            principal: IssuerPrincipal {
                issuer: idp.issuer(),
                subject: "reviewer".into(),
            },
            profile_id: "staff".into(),
            role: CaseworkActsAs::Staff,
        };
        let cause = service
            .decide_review_task(
                &actor,
                task_id,
                decision.clone(),
                None,
                &reviewer_token,
                2,
                "answer-answer-record-1",
            )
            .await;
        panic!(
            "standalone decision returned {}: {cause:?}",
            decided.status()
        );
    }

    let terminal_task_with_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks/{task_id}"), "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .body(Body::empty())
                .expect("terminal submitted task with source profile"),
        )
        .await
        .expect("terminal submitted task response with source profile");
    assert_eq!(
        terminal_task_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );
    let terminal_history_with_source_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/history", created.request_id),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .body(Body::empty())
                .expect("terminal submitted history with source profile"),
        )
        .await
        .expect("terminal submitted history response with source profile");
    assert_eq!(
        terminal_history_with_source_profile.status(),
        StatusCode::BAD_REQUEST
    );

    let result = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/result", created.request_id),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::empty())
                .expect("poll standalone answer request"),
        )
        .await
        .expect("poll standalone answer response");
    assert_eq!(result.status(), StatusCode::OK);
    let result: ReviewResult = serde_json::from_slice(
        &to_bytes(result.into_body(), 32 * 1024)
            .await
            .expect("bounded standalone answer result"),
    )
    .expect("standalone answer result JSON");
    assert_eq!(result.status, ReviewResultStatus::Answered);
    assert_eq!(
        result.result,
        Some(json!({"answer":"The structured answer"}))
    );

    let unknown = app
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{}/result", Uuid::new_v4()),
                    "producer",
                ))
                .header("authorization", format!("Bearer {producer_token}"))
                .body(Body::empty())
                .expect("unknown review result request"),
        )
        .await
        .expect("unknown review result response");
    assert_eq!(unknown.status(), StatusCode::NOT_FOUND);
    assert!(to_bytes(unknown.into_body(), 1024)
        .await
        .expect("bounded unknown result body")
        .is_empty());

    idp.stop().await;
}

#[tokio::test]
async fn stage_outcomes_allow_local_changes_request_but_refuse_it_at_final_over_http() {
    let idp = MockIdp::start().await;
    let mut staged_project = project(&idp.issuer());
    let policy = &mut staged_project.review_policies[0];
    policy.context = ReviewContextPolicy::Submitted;
    policy.outcomes.extend([
        ReviewOutcomePolicy {
            id: "needs-correction".to_owned(),
            label: "Ask for changes".to_owned(),
            settlement: ReviewOutcomeSettlement::ChangesRequested,
            reason_required: true,
            public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
            maximum_public_reason_length: None,
            result_required: false,
        },
        ReviewOutcomePolicy {
            id: "rejected".to_owned(),
            label: "Reject".to_owned(),
            settlement: ReviewOutcomeSettlement::Rejected,
            reason_required: true,
            public_reason: registry_casework_core::ReviewPublicReasonRule::Optional,
            maximum_public_reason_length: None,
            result_required: false,
        },
    ]);
    policy.stages[0].id = "local-review".to_owned();
    policy.stages[0].outcomes = Some(vec![
        "approved".to_owned(),
        "needs-correction".to_owned(),
        "rejected".to_owned(),
    ]);
    policy.stages[0].exclude_previous_stage_reviewers = false;
    let mut final_stage = policy.stages[0].clone();
    final_stage.id = "final-approval".to_owned();
    final_stage.outcomes = Some(vec!["approved".to_owned(), "rejected".to_owned()]);
    final_stage.exclude_previous_stage_reviewers = true;
    policy.stages.push(final_stage);
    staged_project.check().expect("stage-local outcome project");

    let (app, _, _, _, _, _, database) = app_with_project(&idp, staged_project).await;
    let reviewer_token = reviewer_token(&idp);
    let ask_for_changes = json!({
        "decision": {
            "type": "changes-requested",
            "outcome": "needs-correction",
            "reason": "The submitted address needs correction",
            "publicReason": "Please correct the address"
        }
    });
    let approval = json!({
        "decision": {"type": "approve", "outcome": "approved"}
    });

    let mut local_request = review_request_for_subject(
        "stage-local-return",
        "stage-local-return-ref",
        &idp.issuer(),
    );
    local_request.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Return the local correction"}),
    };
    let (local_created, local_task) = create_task(&app, &database, &idp, &local_request).await;
    claim_task_over_http(
        &app,
        local_task,
        &reviewer_token,
        "claim-stage-local-return",
    )
    .await;
    let local_decision = decide_task_over_http(
        &app,
        local_task,
        &reviewer_token,
        "decide-stage-local-return",
        &ask_for_changes,
    )
    .await;
    assert_eq!(local_decision.status(), StatusCode::NO_CONTENT);
    let local_result = review_result_over_http(&app, &idp, local_created.request_id).await;
    assert_eq!(local_result.status, ReviewResultStatus::ChangesRequested);
    assert_eq!(local_result.outcome.as_deref(), Some("needs-correction"));

    let mut final_request = local_request;
    final_request.subject.version = "2".to_owned();
    final_request.subject.digest = ContentDigest::for_bytes(b"corrected submission");
    final_request.requester_reference = "stage-final-review-ref".to_owned();
    final_request.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Complete the final review"}),
    };
    let (final_created, first_task) = create_task(&app, &database, &idp, &final_request).await;
    claim_task_over_http(
        &app,
        first_task,
        &reviewer_token,
        "claim-stage-before-final",
    )
    .await;
    let first_approval = decide_task_over_http(
        &app,
        first_task,
        &reviewer_token,
        "approve-stage-before-final",
        &approval,
    )
    .await;
    assert_eq!(first_approval.status(), StatusCode::NO_CONTENT);

    let final_task: Uuid = database
        .query_one(
            "SELECT task_id FROM casework_review_tasks
             WHERE request_id=$1 AND stage_index=1 ORDER BY slot LIMIT 1",
            &[&final_created.request_id],
        )
        .await
        .expect("final approval task")
        .get(0);
    let colleague_token = colleague_token(&idp);
    claim_task_over_http(
        &app,
        final_task,
        &colleague_token,
        "claim-stage-final-approval",
    )
    .await;
    let refused = decide_task_over_http(
        &app,
        final_task,
        &colleague_token,
        "refuse-stage-final-changes",
        &ask_for_changes,
    )
    .await;
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    assert_eq!(refused.headers()[VALIDATION_PATH_HEADER], "$.outcome");
    assert_eq!(
        refused.headers()[VALIDATION_REASON_HEADER],
        "outcome-not-declared"
    );
    assert_eq!(
        refused.headers()[VALIDATION_ALLOWED_HEADER],
        "approved,rejected"
    );
    let refused_problem = to_bytes(refused.into_body(), 16 * 1024)
        .await
        .expect("bounded unavailable-outcome problem");
    assert!(
        !String::from_utf8_lossy(&refused_problem).contains("needs-correction"),
        "the submitted unavailable outcome is not copied into the problem"
    );

    let approved = decide_task_over_http(
        &app,
        final_task,
        &colleague_token,
        "approve-stage-final",
        &approval,
    )
    .await;
    assert_eq!(approved.status(), StatusCode::NO_CONTENT);

    let result = review_result_over_http(&app, &idp, final_created.request_id).await;
    assert_eq!(result.status, ReviewResultStatus::Approved);
    assert_eq!(result.outcome.as_deref(), Some("approved"));

    idp.stop().await;
}

#[tokio::test]
async fn an_initiator_reads_only_the_requester_visible_history_of_their_own_request_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let producer_token = token(&idp);
    let reviewer_token = reviewer_token(&idp);
    let own_token = initiator_token(&idp, "initiator");
    let send = |request: Request<Body>| {
        let app = app.clone();
        async move {
            let response = app.oneshot(request).await.expect("initiator test response");
            let status = response.status();
            let body = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("bounded initiator test body");
            (
                status,
                String::from_utf8(body.to_vec()).expect("UTF-8 body"),
            )
        }
    };
    let read = |request_id: Uuid, token: &str, profile: &str| {
        Request::builder()
            .uri(with_profile(
                format!("/v1/review-requests/{request_id}/history"),
                profile,
            ))
            .header("authorization", format!("Bearer {token}"))
            .body(Body::empty())
            .expect("history request")
    };
    let reviewer_source_auth = source_token_value(&idp);
    let note = |request_id: Uuid, token: &str, profile: &str, audience: &str, text: &str| {
        let mut request = Request::builder()
            .method("POST")
            .uri(with_profile(
                format!("/v1/review-requests/{request_id}/notes"),
                profile,
            ))
            .header("authorization", format!("Bearer {token}"))
            .header(CONTENT_TYPE, "application/json")
            .header("idempotency-key", format!("note-{profile}-{audience}"));
        if profile == "staff" {
            request = request
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    format!("Bearer {reviewer_source_auth}"),
                );
        }
        request
            .body(Body::from(
                serde_json::to_vec(&json!({"audience": audience, "note": text}))
                    .expect("serialize note"),
            ))
            .expect("note request")
    };

    let (status, body) = send(create_http_request(
        &review_request("initiator-history", &idp.issuer()),
        Some(&producer_token),
    ))
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let created: ReviewRequestAccepted = serde_json::from_str(&body).expect("create JSON");
    let request_id = created.request_id;
    let (status, _) = send(note(
        request_id,
        &reviewer_token,
        "staff",
        "requester",
        "REQUESTER_REASON_CANARY",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(note(
        request_id,
        &reviewer_token,
        "staff",
        "reviewers",
        "REVIEWER_ONLY_CANARY",
    ))
    .await;
    assert_eq!(status, StatusCode::OK);

    // The same request, admitted by a producer that declares no initiator
    // profile, names the same person and stays closed to them.
    let (status, body) = send(
        Request::builder()
            .method("POST")
            .uri(with_profile("/v1/review-requests", "producer-alternate"))
            .header(CONTENT_TYPE, "application/json")
            .header("idempotency-key", "create-alternate-initiator")
            .header(
                "authorization",
                format!("Bearer {}", alternate_producer_token(&idp)),
            )
            .body(Body::from(
                serde_json::to_vec(&review_request_for_subject(
                    "record-2",
                    "alternate-initiator-history",
                    &idp.issuer(),
                ))
                .expect("serialize alternate request"),
            ))
            .expect("alternate create request"),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let alternate: ReviewRequestAccepted = serde_json::from_str(&body).expect("alternate JSON");

    let (status, history) = send(read(request_id, &own_token, "initiator")).await;
    assert_eq!(status, StatusCode::OK, "{history}");
    assert!(history.contains("REQUESTER_REASON_CANARY"));
    assert!(history.contains("request-created"));
    assert!(!history.contains("REVIEWER_ONLY_CANARY"));
    let (_, producer_history) = send(read(request_id, &producer_token, "producer")).await;
    assert_eq!(
        serde_json::from_str::<Value>(&history).expect("initiator history JSON"),
        serde_json::from_str::<Value>(&producer_history).expect("producer history JSON"),
        "the initiator sees exactly the producer's view"
    );

    let other_person = initiator_token(&idp, "another-initiator");
    let (status, _) = send(read(request_id, &other_person, "initiator")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(read(alternate.request_id, &own_token, "initiator")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(read(Uuid::new_v4(), &own_token, "initiator")).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, _) = send(read(
        request_id,
        &alternate_producer_token(&idp),
        "producer-alternate",
    ))
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "another requester");

    // The initiator reads as the person themselves: an agent acting for them,
    // a grant-bearing token, or a non-human token naming the same subject is
    // refused before any request is looked up.
    for (extra, expected) in [
        (
            json!({"act": {"sub": "assistant-agent"}}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            json!({"registry_grant_request": "grant"}),
            StatusCode::FORBIDDEN,
        ),
        (
            json!({"registry_actor_kind": "service"}),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut claims = json!({
            "aud": AUDIENCE,
            "registry_principal": "initiator",
            "scope": "casework:initiator",
            "registry_actor_kind": "human"
        });
        for (key, value) in extra.as_object().expect("extra claims") {
            claims[key] = value.clone();
        }
        let (status, body) = send(read(request_id, &idp.mint_token(claims), "initiator")).await;
        assert_eq!(status, expected, "{extra}");
        assert!(!body.contains("REQUESTER_REASON_CANARY"), "{extra}");
    }

    // Read only: the initiator profile carries no producer authority.
    let (status, _) = send(note(
        request_id,
        &own_token,
        "initiator",
        "requester",
        "INITIATOR_NOTE_CANARY",
    ))
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for path in ["result", "clocks"] {
        let (status, _) = send(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-requests/{request_id}/{path}"),
                    "initiator",
                ))
                .header("authorization", format!("Bearer {own_token}"))
                .body(Body::empty())
                .expect("initiator read request"),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
    }
    let (_, history) = send(read(request_id, &producer_token, "producer")).await;
    assert!(!history.contains("INITIATOR_NOTE_CANARY"));

    idp.stop().await;
}

async fn read_task_json(app: &axum::Router, task_id: Uuid, token: &str) -> Value {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(format!("/v1/review-tasks/{task_id}"), "staff"))
                .header("authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .expect("review task read request"),
        )
        .await
        .expect("review task read response");
    assert_eq!(response.status(), StatusCode::OK);
    serde_json::from_slice(
        &to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded review task read"),
    )
    .expect("review task read JSON")
}

#[tokio::test]
async fn review_create_refuses_invalid_titles_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let base = serde_json::to_value(review_request("bad-title", &idp.issuer())).unwrap();
    let producer = token(&idp);
    for title in [
        json!(""),
        json!("é".repeat(513)),
        json!("control\u{0085}"),
        json!(null),
        json!(1),
    ] {
        let mut body = base.clone();
        body["title"] = title;
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(with_profile("/v1/review-requests", "producer"))
                    .header("authorization", format!("Bearer {producer}"))
                    .header(CONTENT_TYPE, "application/json")
                    .header("idempotency-key", "bad-title")
                    .body(Body::from(body.to_string()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(body["code"], "request.invalid");
    }
}

#[tokio::test]
async fn a_reviewer_confirms_from_the_task_read_whether_they_decided_it_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let mut request = review_request("decided-by-caller-ref", &idp.issuer());
    request.title = Some("Review licence application".to_owned());
    request.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    request.subject.id = "decided-by-caller-record".to_owned();
    request.subject.digest = ContentDigest::for_bytes(b"decided-by-caller-record");
    request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };
    let created = app
        .clone()
        .oneshot(create_http_request(&request, Some(&token(&idp))))
        .await
        .expect("create review response");
    assert_eq!(created.status(), StatusCode::CREATED);

    let reviewer_token = reviewer_token(&idp);
    let colleague_token = colleague_token(&idp);
    let tasks = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("task list request"),
        )
        .await
        .expect("task list response");
    let tasks: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(tasks.into_body(), 32 * 1024)
            .await
            .expect("bounded task list"),
    )
    .expect("task list JSON");
    assert_eq!(tasks.items.len(), 1);
    let task_id = tasks.items[0].task_id;

    // Undecided work says nothing about who decided it.
    let open = read_task_json(&app, task_id, &reviewer_token).await;
    assert_eq!(open["state"], "open");
    assert_eq!(open["title"], "Review licence application");
    assert_eq!(open["heldByCaller"], false);
    assert!(open.get("decidedByCaller").is_none(), "{open}");

    let claimed = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/claim"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header("if-match", "\"1\"")
                .header("idempotency-key", "claim-decided-by-caller")
                .body(Body::empty())
                .expect("claim request"),
        )
        .await
        .expect("claim response");
    assert_eq!(claimed.status(), StatusCode::OK);
    let held = read_task_json(&app, task_id, &reviewer_token).await;
    assert_eq!(held["heldByCaller"], true);
    let held = read_task_json(&app, task_id, &colleague_token).await;
    assert_eq!(held["heldByCaller"], false);
    let decided = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task_id}/decisions"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(CONTENT_TYPE, "application/json")
                .header("if-match", "\"2\"")
                .header("idempotency-key", "decide-decided-by-caller")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {
                            "type": "answer",
                            "outcome": "found",
                            "result": {"answer": "Recorded"}
                        }
                    }))
                    .expect("serialize decision"),
                ))
                .expect("decide request"),
        )
        .await
        .expect("decide response");
    assert_eq!(decided.status(), StatusCode::NO_CONTENT);

    // The reviewer whose decide response was lost learns the decision is
    // theirs, while a colleague on the same queue learns only that it is
    // not theirs, and neither read names the decider.
    let own = read_task_json(&app, task_id, &reviewer_token).await;
    assert_eq!(own["state"], "decided");
    assert_eq!(own["heldByCaller"], false);
    assert_eq!(own["decidedByCaller"], true);
    let other = read_task_json(&app, task_id, &colleague_token).await;
    assert_eq!(other["state"], "decided");
    assert_eq!(other["decidedByCaller"], false);
    assert_eq!(
        {
            let mut own = own.clone();
            own.as_object_mut()
                .expect("task object")
                .remove("decidedByCaller");
            own.as_object_mut()
                .expect("task object")
                .remove("decisionReceipt");
            own
        },
        {
            let mut other = other.clone();
            other
                .as_object_mut()
                .expect("task object")
                .remove("decidedByCaller");
            other
        },
        "the two reads differ only by caller-relative decision confirmation"
    );

    idp.stop().await;
}

#[tokio::test]
async fn reviewer_ownership_filters_precede_pagination_and_survive_state_changes_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (_, first) = create_answer_task(&app, &database, &idp, "ownership-first").await;
    let (_, held) = create_answer_task(&app, &database, &idp, "ownership-held").await;
    let (_, later) = create_answer_task(&app, &database, &idp, "ownership-later").await;
    let (_, assigned) = create_answer_task(&app, &database, &idp, "ownership-assigned").await;
    let (_, elsewhere) = create_answer_task(&app, &database, &idp, "ownership-elsewhere").await;
    database
        .batch_execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
         VALUES('elsewhere','review-team',1);",
        )
        .await
        .expect("serve a second queue");
    database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='elsewhere' WHERE task_id=$1",
            &[&elsewhere],
        )
        .await
        .expect("route a task to the second queue");
    let (client, server) = native_review_client(app.clone()).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    let colleague = human_token(&idp, "colleague", "staff");
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let auth = || CaseworkAuth::new(&reviewer, "staff");
    let colleague_auth = || CaseworkAuth::new(&colleague, "staff");
    client
        .claim_review_task(colleague_auth(), held, 1, "claim-other")
        .await
        .expect("other holder");
    for task in [assigned, elsewhere] {
        client
            .assign_review_task(
                CaseworkAuth::new(&supervisor, "supervisor"),
                task,
                1,
                &format!("assign-{task}"),
                &registry_casework_core::AssignmentRequest {
                    assignee: registry_casework_core::IssuerPrincipal {
                        issuer: idp.issuer(),
                        subject: "reviewer".to_owned(),
                    },
                    reason: None,
                },
            )
            .await
            .expect("supervisor assigns beyond the first unfiltered page");
    }
    let first_page = client
        .review_tasks(
            auth(),
            &ReviewStaffingQuery {
                queue: Some("review".to_owned()),
                limit: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("default first page")
        .value;
    assert_eq!(first_page.items[0].task_id, first);
    let assigned_query = ReviewStaffingQuery {
        queue: Some("review".to_owned()),
        ownership: Some(ReviewTaskOwnership::AssignedToMe),
        limit: Some(1),
        ..Default::default()
    };
    let mine = client
        .review_tasks(auth(), &assigned_query)
        .await
        .expect("assigned native view")
        .value;
    assert_eq!(mine.items.len(), 1);
    assert_eq!(mine.items[0].task_id, assigned);
    assert!(mine.next_cursor.is_none());
    let unclaimed = ReviewStaffingQuery {
        queue: Some("review".to_owned()),
        ownership: Some(ReviewTaskOwnership::Unclaimed),
        limit: Some(1),
        ..Default::default()
    };
    let available = client
        .review_tasks(auth(), &unclaimed)
        .await
        .expect("available first page")
        .value;
    assert_eq!(available.items[0].task_id, first);
    let cursor = available.next_cursor.expect("more available work");
    // The next task is the earliest-due one; a list cursor carried over from
    // the same unclaimed, due-ordered query of one does not move it.
    let next = client
        .next_review_task(
            auth(),
            &ReviewStaffingQuery {
                cursor: Some(cursor),
                ..unclaimed.clone()
            },
        )
        .await
        .expect("next with a list cursor")
        .value
        .expect("an unclaimed task");
    assert_eq!(next.task_id, first);
    client
        .claim_review_task(auth(), first, 1, "claim-cursor-anchor")
        .await
        .expect("claim anchor");
    let continuation = ReviewStaffingQuery {
        cursor: Some(cursor),
        ..unclaimed.clone()
    };
    let continued = client
        .review_tasks(auth(), &continuation)
        .await
        .expect("the list goes on past a case that moved on")
        .value;
    assert_eq!(continued.items.len(), 1);
    assert_eq!(continued.items[0].task_id, later);
    let after_claim = client.review_tasks(auth(), &unclaimed).await.unwrap().value;
    assert_eq!(
        after_claim
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        vec![later]
    );
    client
        .decide_review_task(auth(), first, 2, "decide-cursor-anchor", &answer_decision())
        .await
        .expect("decide anchor");
    let continued = client
        .review_tasks(auth(), &continuation)
        .await
        .expect("the list goes on past a case that moved on")
        .value;
    assert_eq!(continued.items.len(), 1);
    assert_eq!(continued.items[0].task_id, later);
    let after_decision = client.review_tasks(auth(), &unclaimed).await.unwrap().value;
    assert_eq!(
        after_decision
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        vec![later]
    );
    // A delegated holder immediately leaves one person's view and enters the other's.
    client
        .delegate_review_task(
            auth(),
            assigned,
            2,
            "delegate-assigned",
            &registry_casework_core::DelegateRequest {
                delegate: registry_casework_core::IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "colleague".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("delegate assigned task");
    assert!(client
        .review_tasks(auth(), &assigned_query)
        .await
        .expect("refresh mine")
        .value
        .items
        .is_empty());
    let colleagues = client
        .review_tasks(
            colleague_auth(),
            &ReviewStaffingQuery {
                limit: Some(100),
                ..assigned_query.clone()
            },
        )
        .await
        .expect("refresh colleague")
        .value;
    assert_eq!(
        colleagues
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        vec![held, assigned]
    );
    let held_cursor = client
        .review_tasks(colleague_auth(), &assigned_query)
        .await
        .expect("held first page")
        .value
        .next_cursor
        .expect("second holding");
    client
        .release_review_task(colleague_auth(), held, 2, "release-held-anchor")
        .await
        .expect("release cursor anchor");
    let after_held = client
        .review_tasks(
            colleague_auth(),
            &ReviewStaffingQuery {
                cursor: Some(held_cursor),
                ..assigned_query.clone()
            },
        )
        .await
        .expect("holdings go on past a released task")
        .value;
    assert_eq!(after_held.items.len(), 1);
    assert_eq!(after_held.items[0].task_id, assigned);
    let after_release = client
        .review_tasks(colleague_auth(), &assigned_query)
        .await
        .unwrap()
        .value;
    assert_eq!(after_release.items[0].task_id, assigned);
    client
        .release_review_task(colleague_auth(), assigned, 3, "release-delegated")
        .await
        .expect("release delegated task");
    let refreshed = client
        .review_tasks(
            auth(),
            &ReviewStaffingQuery {
                limit: Some(100),
                ..unclaimed.clone()
            },
        )
        .await
        .expect("refresh available")
        .value;
    assert_eq!(
        refreshed
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        vec![held, later, assigned]
    );
    assert!(refreshed
        .items
        .iter()
        .all(|task| task.decision_receipt.is_none()));
    // Queue service and current membership remain authority checks for every ownership value.
    database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='reviewer'",
            &[],
        )
        .await
        .expect("remove membership");
    assert!(client
        .review_tasks(auth(), &assigned_query)
        .await
        .expect("revoked first page")
        .value
        .items
        .is_empty());
    let revoked = client
        .review_tasks(auth(), &continuation)
        .await
        .expect("a cursor carries no authority of its own")
        .value;
    assert!(revoked.items.is_empty());
    assert!(revoked.next_cursor.is_none());
    assert!(client
        .review_tasks(
            CaseworkAuth::new(&supervisor, "supervisor"),
            &assigned_query
        )
        .await
        .expect("ineligible supervisor inbox")
        .value
        .items
        .is_empty());
    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn supervisory_request_lookup_precedes_pagination_and_conceals_inaccessible_requests_over_http(
) {
    let idp = MockIdp::start().await;
    let mut policy = project(&idp.issuer());
    policy.review_policies[0].stages[0].required_approvals = 3;
    policy.inbox.default_page_size = 1;
    policy.inbox.maximum_candidate_scan = 2;
    policy.inbox.maximum_source_reads = 2;
    let (app, service, revoked, changed, _, source_state, database) =
        app_with_project(&idp, policy).await;
    let (earlier, earlier_task) = create_answer_task(&app, &database, &idp, "earlier").await;
    let (other, other_task) = create_answer_task(&app, &database, &idp, "other-team").await;
    let body = review_request_for_subject("exact-source-canary", "exact-reference", &idp.issuer());
    let (target, _) = create_task(&app, &database, &idp, &body).await;
    let expected = database
        .query("SELECT task_id FROM casework_review_tasks WHERE request_id=$1 ORDER BY created_at,task_id", &[&target.request_id])
        .await.expect("request tasks").iter().map(|row| row.get::<_, Uuid>(0)).collect::<Vec<_>>();
    assert_eq!(expected.len(), 3);
    let list = |query: String, principal: &str| {
        let bearer = idp.mint_token(json!({
            "aud": AUDIENCE, "sub": principal, "registry_principal": principal,
            "scope": "casework:supervisor", "registry_actor_kind": "human"
        }));
        let source_auth = source_token_for_value(&idp, principal);
        app.clone().oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/supervision?{query}"),
                    "supervisor",
                ))
                .header("authorization", format!("Bearer {bearer}"))
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("supervisory lookup"),
        )
    };
    let page = |response: axum::response::Response| async move {
        assert_eq!(response.status(), StatusCode::OK);
        serde_json::from_slice::<Value>(
            &to_bytes(response.into_body(), 32 * 1024)
                .await
                .expect("bounded lookup page"),
        )
        .expect("lookup page JSON")
    };
    let query = format!("queue=review&requestId={}&limit=1", target.request_id);
    let first = page(
        list("queue=review&limit=1".to_owned(), "supervisor")
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        first["items"][0]["requestId"],
        earlier.request_id.to_string()
    );
    assert_ne!(
        first["items"][0]["requestId"],
        target.request_id.to_string()
    );
    let mut cursor = None;
    let mut found = Vec::new();
    for expected_task in &expected {
        let mut scoped = query.clone();
        if let Some(cursor) = cursor {
            scoped.push_str(&format!("&cursor={cursor}"));
        }
        let result = page(list(scoped, "supervisor").await.unwrap()).await;
        assert_eq!(result["items"].as_array().unwrap().len(), 1);
        assert_eq!(
            result["items"][0],
            json!({
                "taskId": expected_task, "requestId": target.request_id,
                "queue": "review", "revision": 1, "state": "open",
                "staffingDiagnostic": "insufficient-distinct-approvers"
            })
        );
        found.push(*expected_task);
        cursor = result["nextCursor"]
            .as_str()
            .map(|value| Uuid::parse_str(value).unwrap());
    }
    assert_eq!(found, expected);
    assert_eq!(cursor, None);
    // An opaque request link only narrows operational discovery. Even after it
    // reveals task identifiers, the supervisor gains no reviewer detail or
    // source context authority.
    let (client, server) = native_review_client(app.clone()).await;
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let supervisor_source = source_token_for(&idp, "supervisor");
    let linked_auth = || CaseworkAuth::new(&supervisor, "supervisor");
    let linked_source_auth = || {
        CaseworkAuth::new(&supervisor, "supervisor").with_source_credential(
            registry_casework_client::HumanSourceCredential::new(
                &supervisor_source,
                "reviewer-source",
            ),
        )
    };
    assert_client_status(
        client
            .review_task(linked_auth(), expected[0])
            .await
            .expect_err("request lookup grants no reviewer detail"),
        404,
    );
    assert_client_status(
        client
            .review_task_context(linked_source_auth(), expected[0])
            .await
            .expect_err("request lookup grants no source content"),
        404,
    );
    let submitted = page(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri(with_profile(
                        format!(
                            "/v1/review-tasks/supervision?requestId={}",
                            earlier.request_id
                        ),
                        "supervisor",
                    ))
                    .header(
                        "authorization",
                        format!(
                            "Bearer {}",
                            idp.mint_token(json!({
                                "aud": AUDIENCE, "registry_principal": "supervisor",
                                "scope": "casework:supervisor", "registry_actor_kind": "human"
                            }))
                        ),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(submitted["items"].as_array().unwrap().len(), 1);
    assert_eq!(submitted["items"][0]["taskId"], earlier_task.to_string());
    assert_client_status(
        client
            .claim_review_task(linked_auth(), earlier_task, 1, "claim-from-request-link")
            .await
            .expect_err("request lookup grants no claim authority"),
        403,
    );
    assert_client_status(
        client
            .decide_review_task(
                linked_auth(),
                earlier_task,
                1,
                "decide-from-request-link",
                &answer_decision(),
            )
            .await
            .expect_err("request lookup grants no decision authority"),
        403,
    );
    let empty = json!({"items": [], "status": "complete"});
    for (scoped, principal) in [
        (format!("requestId={}", Uuid::new_v4()), "supervisor"),
        (format!("{query}&cursor={}", expected[2]), "supervisor"),
        (
            format!("requestId={}&queue=elsewhere", target.request_id),
            "supervisor",
        ),
        (query.clone(), "outsider"),
    ] {
        assert_eq!(page(list(scoped, principal).await.unwrap()).await, empty);
    }
    // Raw anchors outside the exact request scope have the same refusal as an unknown anchor.
    for anchor in [earlier_task, Uuid::new_v4()] {
        let response = list(format!("{query}&cursor={anchor}"), "supervisor")
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::GONE);
        let problem: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(problem["code"], "review.result-expired");
        assert_eq!(problem.as_object().unwrap().len(), 6);
        assert!(!problem.to_string().contains("exact-source-canary"));
    }
    for invalid in ["not-a-uuid", ""] {
        let response = list(format!("requestId={invalid}"), "supervisor")
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }
    database.batch_execute(
        "INSERT INTO casework_teams(team_id,revision) VALUES('other-team',1);
         INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('other','other-team',1);
         INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('intake','review-team',1);"
    ).await.expect("queue composition fixture");
    database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='other' WHERE task_id=$1",
            &[&other_task],
        )
        .await
        .unwrap();
    assert_eq!(
        page(
            list(format!("requestId={}", other.request_id), "supervisor")
                .await
                .unwrap()
        )
        .await,
        empty
    );
    database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
            &[&expected[1]],
        )
        .await
        .unwrap();
    let intake = page(
        list(
            format!("requestId={}&queue=intake", target.request_id),
            "supervisor",
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(intake["items"].as_array().unwrap().len(), 1);
    assert_eq!(intake["items"][0]["taskId"], expected[1].to_string());
    database
        .execute(
            "DELETE FROM casework_queue_service WHERE queue_id='intake'",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(
        page(
            list(
                format!("requestId={}&queue=intake", target.request_id),
                "supervisor"
            )
            .await
            .unwrap()
        )
        .await,
        empty
    );
    // Concealment remains neutral even with more tasks than the source-read budget.
    revoked.store(true, Ordering::SeqCst);
    assert_eq!(
        page(list(query.clone(), "supervisor").await.unwrap()).await,
        empty
    );
    revoked.store(false, Ordering::SeqCst);
    changed.store(true, Ordering::SeqCst);
    assert_eq!(
        page(list(query.clone(), "supervisor").await.unwrap()).await,
        empty
    );
    changed.store(false, Ordering::SeqCst);
    *source_state.lock().unwrap() = SourceReviewability::Cancelled;
    assert_eq!(
        page(list(query.clone(), "supervisor").await.unwrap()).await,
        empty
    );
    *source_state.lock().unwrap() = SourceReviewability::Open;
    database
        .execute(
            "UPDATE casework_memberships SET team_id='other-team' WHERE subject='supervisor'",
            &[],
        )
        .await
        .expect("move supervisor outside the serving team");
    assert_eq!(
        page(list(query.clone(), "supervisor").await.unwrap()).await,
        empty
    );
    database
        .execute(
            "UPDATE casework_memberships SET team_id='review-team' WHERE subject='supervisor'",
            &[],
        )
        .await
        .expect("restore supervisor to the serving team");
    service
        .cancel_review_request(
            &ActorContext {
                principal: registry_casework_core::IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "registry-service".to_owned(),
                },
                profile_id: "producer".to_owned(),
                role: CaseworkActsAs::Requester,
            },
            target.request_id,
            registry_casework_core::ReviewCancelRequest {
                subject: body.subject,
                reason: "End exact lookup fixture".to_owned(),
            },
            "cancel-exact-lookup",
        )
        .await
        .unwrap();
    database.execute("UPDATE casework_review_requests SET terminal_at=now()-interval '91 days', result_available_until=now()-interval '1 day' WHERE request_id=$1", &[&target.request_id]).await.unwrap();
    assert_eq!(page(list(query, "supervisor").await.unwrap()).await, empty);
    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn supervisors_discover_operational_reviews_without_decision_eligibility_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, revoked, _, _, _, database) = app_with_database(&idp).await;
    let (_, assigned) = create_answer_task(&app, &database, &idp, "supervision-assignment").await;
    let (waiting_request, waiting) =
        create_answer_task(&app, &database, &idp, "supervision-waiting").await;
    let (_, unrelated) = create_answer_task(&app, &database, &idp, "supervision-unrelated").await;
    database.batch_execute(
        "INSERT INTO casework_teams(team_id,revision) VALUES('other-team',1);
         INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('other','other-team',1);",
    ).await.expect("unrelated serving team");
    database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='other' WHERE task_id=$1",
            &[&unrelated],
        )
        .await
        .expect("route unrelated task");
    let source_request =
        review_request_for_subject("supervision-source", "supervision-source", &idp.issuer());
    let (_, source_task) = create_task(&app, &database, &idp, &source_request).await;
    let (client, server) = native_review_client(app.clone()).await;
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let reviewer = human_token(&idp, "reviewer", "staff");
    let administrator = human_token(&idp, "administrator", "administrator");
    let auth = || CaseworkAuth::new(&supervisor, "supervisor");
    let query = SupervisoryReviewTaskQuery {
        queue: Some("review".to_owned()),
        limit: Some(1),
        ..Default::default()
    };
    assert!(client
        .review_tasks(auth(), &ReviewStaffingQuery::default())
        .await
        .expect("supervisor remains ineligible as a reviewer")
        .value
        .items
        .is_empty());
    let first = client
        .supervisory_review_tasks(auth(), &query)
        .await
        .expect("supervisor discovery")
        .value;
    assert_eq!(first.items[0].task_id, assigned);
    let cursor = first.next_cursor.expect("bounded supervisor page");
    let assignment = client
        .assign_review_task(
            auth(),
            assigned,
            first.items[0].revision,
            "assign-discovered",
            &registry_casework_core::AssignmentRequest {
                assignee: registry_casework_core::IssuerPrincipal {
                    issuer: idp.issuer(),
                    subject: "reviewer".to_owned(),
                },
                reason: None,
            },
        )
        .await
        .expect("discover then assign")
        .value;
    assert!(assignment.decision_receipt.is_none());
    let claimed = client
        .supervisory_review_tasks(auth(), &query)
        .await
        .expect("claimed task discovery")
        .value;
    assert_eq!(
        serde_json::to_value(&claimed.items[0]).expect("claimed operational row"),
        json!({
            "taskId": assigned,
            "requestId": first.items[0].request_id,
            "queue": "review",
            "revision": 2,
            "state": "held"
        }),
        "claimed discovery omits holder issuer and subject"
    );
    let next = client
        .supervisory_review_tasks(
            auth(),
            &SupervisoryReviewTaskQuery {
                cursor: Some(cursor),
                ..query.clone()
            },
        )
        .await
        .expect("assignment keeps supervisor cursor usable")
        .value;
    assert_eq!(next.items[0].task_id, waiting);
    assert_client_status(
        client
            .claim_review_task(auth(), assigned, 2, "supervisor-claim")
            .await
            .expect_err("discovery grants no claim authority"),
        403,
    );
    assert_client_status(
        client
            .decide_review_task(
                auth(),
                assigned,
                2,
                "supervisor-decision",
                &answer_decision(),
            )
            .await
            .expect_err("discovery grants no decision authority"),
        403,
    );
    assert_client_status(
        client
            .review_task(auth(), assigned)
            .await
            .expect_err("no reviewer detail"),
        404,
    );
    assert_client_status(
        client
            .review_task_context(auth(), assigned)
            .await
            .expect_err("no submitted context"),
        404,
    );
    for (bearer, profile) in [(&reviewer, "staff"), (&administrator, "administrator")] {
        assert_client_status(
            client
                .supervisory_review_tasks(CaseworkAuth::new(bearer, profile), &query)
                .await
                .expect_err("only supervisors discover this projection"),
            403,
        );
    }
    client
        .decide_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            assigned,
            2,
            "decide-assigned",
            &answer_decision(),
        )
        .await
        .expect("assigned reviewer decides");
    let all = SupervisoryReviewTaskQuery {
        limit: Some(100),
        ..query.clone()
    };
    let without_source = client
        .supervisory_review_tasks(auth(), &all)
        .await
        .expect("submitted discovery")
        .value;
    assert_eq!(
        without_source
            .items
            .iter()
            .map(|task| task.task_id)
            .collect::<Vec<_>>(),
        vec![assigned, waiting]
    );
    let completed = &without_source.items[0];
    let event_id = completed
        .accountability_event_id
        .expect("accountability reference for decided work");
    let wire = serde_json::to_value(completed).expect("operational row");
    let mut fields = wire
        .as_object()
        .expect("discovery object")
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    fields.sort_unstable();
    assert_eq!(
        fields,
        vec![
            "accountabilityEventId",
            "queue",
            "requestId",
            "revision",
            "state",
            "taskId"
        ]
    );
    let producer = BearerToken::new(token(&idp)).expect("synthetic producer bearer");
    client
        .cancel_review_request(
            CaseworkAuth::new(&producer, "producer"),
            &waiting_request,
            "cancel-waiting-discovery",
            &registry_casework_core::ReviewCancelRequest {
                subject: waiting_request.subject.clone(),
                reason: "withdrawn".to_owned(),
            },
        )
        .await
        .expect("producer closes waiting work");
    let closed = client
        .supervisory_review_tasks(auth(), &all)
        .await
        .expect("retained closed discovery")
        .value;
    let closed = closed
        .items
        .iter()
        .find(|task| task.task_id == waiting)
        .expect("closed task reference");
    assert_eq!(
        closed.state,
        registry_casework_core::SupervisoryReviewTaskState::Decided
    );
    assert!(closed.accountability_event_id.is_none());
    let cancelled = client
        .review_task(CaseworkAuth::new(&reviewer, "staff"), waiting)
        .await
        .expect("closed task read")
        .value;
    assert_eq!(cancelled.decided_by_caller, Some(false));
    assert!(cancelled.decision_receipt.is_none());
    let accountability = client
        .review_accountability(auth(), event_id)
        .await
        .expect("existing accountability authority")
        .value;
    assert_eq!(
        accountability.private_reason.as_deref(),
        Some("private-reason-canary")
    );
    assert_client_status(
        client
            .review_accountability(CaseworkAuth::new(&reviewer, "staff"), event_id)
            .await
            .expect_err("private reasons stay supervisor-only"),
        403,
    );
    let supervisor_source = source_token_for(&idp, "supervisor");
    let supervisor_source_auth = || {
        auth().with_source_credential(registry_casework_client::HumanSourceCredential::new(
            &supervisor_source,
            "reviewer-source",
        ))
    };
    let visible = client
        .supervisory_review_tasks(supervisor_source_auth(), &all)
        .await
        .expect("current source authority")
        .value;
    assert!(visible.items.iter().any(|task| task.task_id == source_task));
    assert!(visible.items.iter().all(|task| task.task_id != unrelated));
    revoked.store(true, Ordering::SeqCst);
    let concealed = client
        .supervisory_review_tasks(supervisor_source_auth(), &all)
        .await
        .expect("source revocation conceals discovery")
        .value;
    assert!(concealed
        .items
        .iter()
        .all(|task| task.task_id != source_task));
    database
        .execute(
            "UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',
         result_available_until=now()-interval '1 day' WHERE request_id=$1",
            &[&completed.request_id],
        )
        .await
        .expect("expire decided task");
    assert!(client
        .supervisory_review_tasks(auth(), &all)
        .await
        .expect("retention conceals discovery")
        .value
        .items
        .iter()
        .all(|task| task.task_id != assigned));
    database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='supervisor'",
            &[],
        )
        .await
        .expect("remove supervision");
    assert!(client
        .supervisory_review_tasks(auth(), &all)
        .await
        .expect("current membership removal")
        .value
        .items
        .is_empty());
    assert_client_status(
        client
            .review_accountability(auth(), event_id)
            .await
            .expect_err("accountability revoked"),
        404,
    );
    server.abort();
    idp.stop().await;
}

struct SupervisoryProbe<'a> {
    app: &'a axum::Router,
    idp: &'a MockIdp,
    with_source: bool,
    canaries: &'a [&'a str],
}

impl SupervisoryProbe<'_> {
    async fn get(&self, query: &str) -> axum::response::Response {
        let bearer = self.idp.mint_token(json!({
            "aud": AUDIENCE,
            "sub": "supervisor",
            "registry_principal": "supervisor",
            "scope": "casework:supervisor",
            "registry_actor_kind": "human"
        }));
        let path = if query.is_empty() {
            with_profile("/v1/review-tasks/supervision", "supervisor")
        } else {
            with_profile(
                format!("/v1/review-tasks/supervision?{query}"),
                "supervisor",
            )
        };
        let mut request = Request::builder()
            .uri(path)
            .header("authorization", format!("Bearer {bearer}"));
        if self.with_source {
            let source_auth = source_token_for_value(self.idp, "supervisor");
            request = request
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"));
        }
        self.app
            .clone()
            .oneshot(
                request
                    .body(Body::empty())
                    .expect("supervisory GET request"),
            )
            .await
            .expect("supervisory GET response")
    }

    async fn page(&self, query: &str) -> SupervisoryReviewTaskPage {
        let response = self.get(query).await;
        assert_eq!(response.status(), StatusCode::OK, "supervisory page status");
        let bytes = to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded supervisory page");
        let raw: Value = serde_json::from_slice(&bytes).expect("supervisory page JSON");
        let serialized = raw.to_string();
        for &canary in self.canaries {
            assert!(
                !serialized.contains(canary),
                "supervisory page must not disclose private or identity canary"
            );
        }
        let page_obj = raw.as_object().expect("supervisory page object");
        let mut page_keys: Vec<&str> = page_obj.keys().map(String::as_str).collect();
        page_keys.sort_unstable();
        let expected_page_keys = if page_obj.contains_key("nextCursor") {
            vec!["items", "nextCursor", "status"]
        } else {
            vec!["items", "status"]
        };
        assert_eq!(
            page_keys, expected_page_keys,
            "supervisory page must not add extra fields"
        );
        for item in page_obj["items"]
            .as_array()
            .expect("supervisory items array")
        {
            let obj = item.as_object().expect("supervisory task object");
            let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
            keys.sort_unstable();
            let mut expected = vec!["queue", "requestId", "revision", "state", "taskId"];
            if obj.contains_key("accountabilityEventId") {
                expected.push("accountabilityEventId");
            }
            if obj.contains_key("staffingDiagnostic") {
                expected.push("staffingDiagnostic");
            }
            expected.sort_unstable();
            assert_eq!(
                keys, expected,
                "supervisory task row must not add extra fields"
            );
        }
        serde_json::from_value(raw).expect("strict SupervisoryReviewTaskPage decode")
    }

    async fn complete_page(&self, query: &str, expected_ids: &[Uuid]) -> SupervisoryReviewTaskPage {
        let page = self.page(query).await;
        assert_eq!(page.status, PageStatus::Complete);
        assert_eq!(page.next_cursor, None);
        assert_eq!(supervisory_task_ids(&page), expected_ids);
        page
    }

    async fn problem(
        &self,
        query: &str,
        expected: registry_casework::problem::ProblemCode,
        extra_canaries: &[&str],
    ) {
        let response = self.get(query).await;
        assert_eq!(
            response.status(),
            expected.status(),
            "supervisory problem HTTP status"
        );
        assert_eq!(
            response
                .headers()
                .get(CONTENT_TYPE)
                .and_then(|value| value.to_str().ok()),
            Some("application/problem+json"),
            "supervisory problem content type"
        );
        let bytes = to_bytes(response.into_body(), 32 * 1024)
            .await
            .expect("bounded supervisory problem");
        let body: Value = serde_json::from_slice(&bytes).expect("supervisory problem JSON");
        assert_eq!(body["code"], expected.code(), "supervisory problem code");
        assert_eq!(
            body["status"],
            json!(expected.status().as_u16()),
            "supervisory problem status field"
        );
        assert_eq!(
            body["type"],
            expected.type_uri(),
            "supervisory problem type URI"
        );
        assert_eq!(
            body.as_object().expect("problem object").len(),
            6,
            "supervisory problem field count"
        );
        let serialized = body.to_string();
        for &canary in self.canaries {
            assert!(
                !serialized.contains(canary),
                "supervisory problem must remain value-free"
            );
        }
        for &canary in extra_canaries {
            assert!(
                !serialized.contains(canary),
                "supervisory problem must remain value-free"
            );
        }
    }

    async fn continued_page(
        &self,
        query: &str,
        expected_status: PageStatus,
        expected_ids: &[Uuid],
    ) -> (SupervisoryReviewTaskPage, Uuid) {
        let page = self.page(query).await;
        assert_eq!(page.status, expected_status);
        assert_eq!(supervisory_task_ids(&page), expected_ids);
        let cursor = page
            .next_cursor
            .expect("supervisory page continuation cursor");
        (page, cursor)
    }

    async fn refuse_changed_states(&self, base_query: &str, cursor: Uuid, states: &[Option<&str>]) {
        for state in states {
            let query = match state {
                Some(state) => format!("{base_query}&state={state}&cursor={cursor}"),
                None => format!("{base_query}&cursor={cursor}"),
            };
            self.problem(
                &query,
                registry_casework::problem::ProblemCode::ReviewResultExpired,
                &[],
            )
            .await;
        }
    }
}

fn bounded_supervisory_project(issuer: &str) -> CaseworkProject {
    let mut policy = project(issuer);
    policy.inbox = InboxPolicy {
        default_page_size: 2,
        maximum_candidate_scan: 2,
        maximum_source_reads: 2,
        maximum_concurrent_source_reads: 1,
        page_deadline_milliseconds: 5_000,
    };
    policy
}

async fn create_source_task(
    app: &axum::Router,
    database: &tokio_postgres::Client,
    idp: &MockIdp,
    subject_id: &str,
    reference: &str,
) -> Uuid {
    create_task(
        app,
        database,
        idp,
        &review_request_for_subject(subject_id, reference, &idp.issuer()),
    )
    .await
    .1
}

fn supervisory_task_ids(page: &SupervisoryReviewTaskPage) -> Vec<Uuid> {
    page.items.iter().map(|task| task.task_id).collect()
}

fn assert_supervisory_row(
    task: &SupervisoryReviewTask,
    queue: &str,
    state: SupervisoryReviewTaskState,
    expect_accountability: bool,
) {
    assert_eq!(task.queue, queue);
    assert_eq!(task.state, state);
    assert_eq!(
        task.accountability_event_id.is_some(),
        expect_accountability
    );
    assert!(task.staffing_diagnostic.is_none());
}

fn source_auth<'a>(
    token: &'a BearerToken,
    profile: &'a str,
    source: &'a BearerToken,
) -> CaseworkAuth<'a> {
    CaseworkAuth::new(token, profile).with_source_credential(
        registry_casework_client::HumanSourceCredential::new(source, "reviewer-source"),
    )
}

#[tokio::test]
async fn supervisory_state_filter_retrieves_open_beyond_first_page_and_projects_held_and_decided_over_http(
) {
    let idp = MockIdp::start().await;
    let mut policy = project(&idp.issuer());
    policy.inbox.default_page_size = 2;
    let (app, _, _, _, _, _, database) = app_with_project(&idp, policy).await;
    let (client, server) = native_review_client(app.clone()).await;

    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let reviewer = human_token(&idp, "reviewer", "staff");
    let reviewer_raw = reviewer_token(&idp);
    let colleague_raw = colleague_token(&idp);
    let producer = BearerToken::new(token(&idp)).expect("synthetic producer bearer");

    let (_, held_1) = create_answer_task(&app, &database, &idp, "state-held-1").await;
    let (_, decided_1) = create_answer_task(&app, &database, &idp, "state-decided-1").await;
    let (closed_1_request, closed_1) =
        create_answer_task(&app, &database, &idp, "state-closed-1").await;
    let (_, held_2) = create_answer_task(&app, &database, &idp, "state-held-2").await;
    let (_, open_1) = create_answer_task(&app, &database, &idp, "state-open-1").await;
    let (_, open_2) = create_answer_task(&app, &database, &idp, "state-open-2").await;
    let (_, intake_open) = create_answer_task(&app, &database, &idp, "state-intake-open").await;
    let (_, other_open) = create_answer_task(&app, &database, &idp, "state-other-open").await;

    database
        .batch_execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('other-team',1);
             INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('intake','review-team',1),('other','other-team',1);",
        )
        .await
        .expect("seed additional queues");
    for (queue_id, task_id) in [("intake", intake_open), ("other", other_open)] {
        database
            .execute(
                "UPDATE casework_review_tasks SET queue_id=$1 WHERE task_id=$2",
                &[&queue_id, &task_id],
            )
            .await
            .expect("route open task");
    }

    claim_task_over_http(&app, held_1, &reviewer_raw, "claim-state-held-1").await;
    claim_task_over_http(&app, decided_1, &reviewer_raw, "claim-state-decided-1").await;
    client
        .decide_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            decided_1,
            2,
            "decide-state-decided-1",
            &answer_decision(),
        )
        .await
        .expect("decide task");
    client
        .cancel_review_request(
            CaseworkAuth::new(&producer, "producer"),
            &closed_1_request,
            "cancel-state-closed-1",
            &registry_casework_core::ReviewCancelRequest {
                subject: closed_1_request.subject.clone(),
                reason: "cancel-reason-canary".to_owned(),
            },
        )
        .await
        .expect("producer closes task");
    claim_task_over_http(&app, held_2, &colleague_raw, "claim-state-held-2").await;

    let canaries = [
        "reviewer",
        "colleague",
        "private-reason-canary",
        "producer-result-canary",
        "cancel-reason-canary",
    ];
    let probe = SupervisoryProbe {
        app: &app,
        idp: &idp,
        with_source: false,
        canaries: &canaries,
    };

    // Unfiltered control: two full default pages precede the first open task.
    let mut cursor = None;
    for (expected_ids, expect_cursor, allow_open) in [
        ([held_1, decided_1], true, false),
        ([closed_1, held_2], true, false),
        ([open_1, open_2], false, true),
    ] {
        let page = client
            .supervisory_review_tasks(
                CaseworkAuth::new(&supervisor, "supervisor"),
                &SupervisoryReviewTaskQuery {
                    queue: Some("review".to_owned()),
                    cursor,
                    ..Default::default()
                },
            )
            .await
            .expect("unfiltered supervisory page")
            .value;
        assert_eq!(supervisory_task_ids(&page), expected_ids);
        assert_eq!(page.status, PageStatus::Complete);
        assert_eq!(page.next_cursor.is_some(), expect_cursor);
        if !allow_open {
            assert!(page
                .items
                .iter()
                .all(|task| task.state != SupervisoryReviewTaskState::Open));
        }
        cursor = page.next_cursor;
    }

    // state=open retrieves the first open task directly on page 1 despite two earlier full pages.
    let open_page = probe
        .complete_page("queue=review&state=open", &[open_1, open_2])
        .await;
    for task in &open_page.items {
        assert_supervisory_row(task, "review", SupervisoryReviewTaskState::Open, false);
    }

    // Omitting queue still restricts state=open to queues the supervisor's team serves.
    probe
        .complete_page("state=open&limit=10", &[open_1, open_2, intake_open])
        .await;

    // state=held returns only claimed tasks, without holder identities or extra fields.
    let held_page = probe
        .complete_page("queue=review&state=held", &[held_1, held_2])
        .await;
    for task in &held_page.items {
        assert_supervisory_row(task, "review", SupervisoryReviewTaskState::Held, false);
        assert_eq!(task.revision, 2);
    }

    // state=decided returns both decided tasks (with accountabilityEventId) and producer-closed
    // tasks (projected as decided without accountabilityEventId).
    let decided_page = probe
        .complete_page("queue=review&state=decided", &[decided_1, closed_1])
        .await;
    assert_supervisory_row(
        &decided_page.items[0],
        "review",
        SupervisoryReviewTaskState::Decided,
        true,
    );
    assert_supervisory_row(
        &decided_page.items[1],
        "review",
        SupervisoryReviewTaskState::Decided,
        false,
    );

    // Invalid state values (including internal DB state names) are refused value-free as 400.
    for invalid in ["claimed", "closed", "OPEN", "", "invalid-state-canary"] {
        probe
            .problem(
                &format!("queue=review&state={invalid}"),
                registry_casework::problem::ProblemCode::RequestInvalid,
                &["invalid-state-canary", "claimed", "closed"],
            )
            .await;
    }

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn supervisory_state_filter_combines_with_queue_and_request_id_and_binds_continuation_scope_over_http(
) {
    let idp = MockIdp::start().await;
    let mut policy = project(&idp.issuer());
    policy.review_policies[0].stages[0].required_approvals = 3;
    let (app, _, _, _, _, _, database) = app_with_project(&idp, policy).await;
    database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team',$1,'third-reviewer','staff')",
            &[&idp.issuer()],
        )
        .await
        .expect("seed third reviewer");
    database
        .execute(
            "INSERT INTO casework_queue_service(queue_id,team_id,revision)
             VALUES('intake','review-team',1)",
            &[],
        )
        .await
        .expect("seed intake queue");

    let (_, earlier_open) = create_answer_task(&app, &database, &idp, "state-scope-earlier").await;
    let target_body = review_request_for_subject(
        "state-scope-source-canary",
        "state-scope-target",
        &idp.issuer(),
    );
    let (target_request, _) = create_task(&app, &database, &idp, &target_body).await;
    let target_tasks: Vec<Uuid> = database
        .query(
            "SELECT task_id FROM casework_review_tasks
             WHERE request_id=$1 ORDER BY created_at,task_id",
            &[&target_request.request_id],
        )
        .await
        .expect("target request tasks")
        .iter()
        .map(|row| row.get::<_, Uuid>(0))
        .collect();
    assert_eq!(target_tasks.len(), 3);
    let (_, open_tail_1) = create_answer_task(&app, &database, &idp, "state-scope-open-1").await;
    let (_, open_tail_2) = create_answer_task(&app, &database, &idp, "state-scope-open-2").await;

    let (client, server) = native_review_client(app.clone()).await;
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let supervisor_source = source_token_for(&idp, "supervisor");
    let reviewer = human_token(&idp, "reviewer", "staff");
    let reviewer_source = source_token_for(&idp, "reviewer");
    let colleague = human_token(&idp, "colleague", "staff");
    let colleague_source = source_token_for(&idp, "colleague");

    // Put the three tasks of target_request into distinct states: decided, held, open.
    client
        .claim_review_task(
            source_auth(&reviewer, "staff", &reviewer_source),
            target_tasks[0],
            1,
            "claim-target-decided",
        )
        .await
        .expect("claim target task to decide");
    client
        .decide_review_task(
            source_auth(&reviewer, "staff", &reviewer_source),
            target_tasks[0],
            2,
            "decide-target-approved",
            &registry_casework_client::ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
        )
        .await
        .expect("approve first target task");
    client
        .claim_review_task(
            source_auth(&colleague, "staff", &colleague_source),
            target_tasks[1],
            1,
            "claim-target-held",
        )
        .await
        .expect("claim second target task");

    let canaries = ["state-scope-source-canary", "reviewer", "colleague"];
    let probe = SupervisoryProbe {
        app: &app,
        idp: &idp,
        with_source: true,
        canaries: &canaries,
    };
    let request_id = target_request.request_id;

    // Unfiltered control over queue + requestId returns all three tasks across states.
    let unfiltered_target = client
        .supervisory_review_tasks(
            source_auth(&supervisor, "supervisor", &supervisor_source),
            &SupervisoryReviewTaskQuery {
                queue: Some("review".to_owned()),
                request_id: Some(request_id),
                limit: Some(10),
                ..Default::default()
            },
        )
        .await
        .expect("unfiltered request lookup")
        .value;
    assert_eq!(
        unfiltered_target
            .items
            .iter()
            .map(|task| (task.task_id, task.state))
            .collect::<Vec<_>>(),
        vec![
            (target_tasks[0], SupervisoryReviewTaskState::Decided),
            (target_tasks[1], SupervisoryReviewTaskState::Held),
            (target_tasks[2], SupervisoryReviewTaskState::Open),
        ]
    );

    // Combined queue + requestId + state selects only the matching task in each state.
    for (state_param, expected_task, expected_state, expect_accountability) in [
        (
            "decided",
            target_tasks[0],
            SupervisoryReviewTaskState::Decided,
            true,
        ),
        (
            "held",
            target_tasks[1],
            SupervisoryReviewTaskState::Held,
            false,
        ),
        (
            "open",
            target_tasks[2],
            SupervisoryReviewTaskState::Open,
            false,
        ),
    ] {
        let page = probe
            .complete_page(
                &format!("queue=review&requestId={request_id}&state={state_param}"),
                &[expected_task],
            )
            .await;
        assert_eq!(page.items[0].request_id, request_id);
        assert_supervisory_row(
            &page.items[0],
            "review",
            expected_state,
            expect_accountability,
        );
    }

    // Wrong queue combined with matching requestId and state yields an empty complete page.
    probe
        .complete_page(
            &format!("queue=intake&requestId={request_id}&state=open"),
            &[],
        )
        .await;

    // Moving the open task to intake intersects queue, requestId, and state cleanly.
    database
        .execute(
            "UPDATE casework_review_tasks SET queue_id='intake' WHERE task_id=$1",
            &[&target_tasks[2]],
        )
        .await
        .expect("move open target task to intake");
    for (query, expected_ids) in [
        (
            format!("queue=intake&requestId={request_id}&state=open"),
            vec![target_tasks[2]],
        ),
        (
            format!("requestId={request_id}&state=open"),
            vec![target_tasks[2]],
        ),
        (
            format!("queue=review&requestId={request_id}&state=open"),
            Vec::new(),
        ),
    ] {
        let page = probe.complete_page(&query, &expected_ids).await;
        if let Some(task) = page.items.first() {
            assert_supervisory_row(task, "intake", SupervisoryReviewTaskState::Open, false);
        }
    }

    // Continuation issued under state=open resumes with state=open, and is refused whenever
    // the state filter changes (another state or omitted).
    let mut cursor = None;
    let mut open_cursor = None;
    for (expected_task, expect_next) in [
        (earlier_open, true),
        (open_tail_1, true),
        (open_tail_2, false),
    ] {
        let query = match cursor {
            Some(c) => format!("queue=review&state=open&limit=1&cursor={c}"),
            None => "queue=review&state=open&limit=1".to_owned(),
        };
        let page = probe.page(&query).await;
        assert_eq!(page.status, PageStatus::Complete);
        assert_eq!(supervisory_task_ids(&page), [expected_task]);
        assert_eq!(page.next_cursor.is_some(), expect_next);
        open_cursor = open_cursor.or(page.next_cursor);
        cursor = page.next_cursor;
    }
    let open_cursor = open_cursor.expect("open page 1 cursor");

    for changed_query in [
        format!("queue=review&state=held&limit=1&cursor={open_cursor}"),
        format!("queue=review&state=decided&limit=1&cursor={open_cursor}"),
        format!("queue=review&limit=1&cursor={open_cursor}"),
    ] {
        probe
            .problem(
                &changed_query,
                registry_casework::problem::ProblemCode::ReviewResultExpired,
                &[],
            )
            .await;
    }

    // Unfiltered continuation resumes unfiltered, and is refused if a state filter is added.
    let mut unfiltered_cursor = None;
    for expected_task in [earlier_open, target_tasks[0]] {
        let page = client
            .supervisory_review_tasks(
                source_auth(&supervisor, "supervisor", &supervisor_source),
                &SupervisoryReviewTaskQuery {
                    queue: Some("review".to_owned()),
                    cursor: unfiltered_cursor,
                    limit: Some(1),
                    ..Default::default()
                },
            )
            .await
            .expect("unfiltered cursor page")
            .value;
        assert_eq!(supervisory_task_ids(&page), [expected_task]);
        if unfiltered_cursor.is_none() {
            unfiltered_cursor = Some(page.next_cursor.expect("unfiltered page 1 cursor"));
        }
    }
    let unfiltered_cursor = unfiltered_cursor.expect("unfiltered cursor");

    for added_state in ["open", "held", "decided"] {
        probe
            .problem(
                &format!("queue=review&state={added_state}&limit=1&cursor={unfiltered_cursor}"),
                registry_casework::problem::ProblemCode::ReviewResultExpired,
                &[],
            )
            .await;
    }

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn supervisory_state_filter_preserves_partial_page_continuations_and_refuses_state_changes_over_http(
) {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) =
        app_with_project(&idp, bounded_supervisory_project(&idp.issuer())).await;
    let (client, server) = native_review_client(app.clone()).await;

    let reviewer = human_token(&idp, "reviewer", "staff");
    let reviewer_raw = reviewer_token(&idp);

    // Earlier held and decided rows must be excluded before the bounded open scan.
    let (_, earlier_held) = create_answer_task(&app, &database, &idp, "partial-earlier-held").await;
    let (_, earlier_decided) =
        create_answer_task(&app, &database, &idp, "partial-earlier-decided").await;
    claim_task_over_http(
        &app,
        earlier_held,
        &reviewer_raw,
        "claim-partial-earlier-held",
    )
    .await;
    claim_task_over_http(
        &app,
        earlier_decided,
        &reviewer_raw,
        "claim-partial-earlier-decided",
    )
    .await;
    client
        .decide_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            earlier_decided,
            2,
            "decide-partial-earlier-decided",
            &answer_decision(),
        )
        .await
        .expect("decide earlier task");

    let mut open_tasks = Vec::new();
    for (subject_id, reference) in [
        ("concealed-partial-1", "partial-concealed-1"),
        ("concealed-partial-2", "partial-concealed-2"),
        ("visible-partial-1", "partial-visible-1"),
        ("concealed-partial-3", "partial-concealed-3"),
        ("visible-partial-2", "partial-visible-2"),
    ] {
        open_tasks.push(create_source_task(&app, &database, &idp, subject_id, reference).await);
    }
    let [concealed_1, concealed_2, visible_1, concealed_3, visible_2]: [Uuid; 5] =
        open_tasks.try_into().expect("five open source tasks");
    let all_tasks = [
        earlier_held,
        earlier_decided,
        concealed_1,
        concealed_2,
        visible_1,
        concealed_3,
        visible_2,
    ];

    let canaries = [
        "concealed-partial-1",
        "concealed-partial-2",
        "concealed-partial-3",
        "visible-partial-1",
        "visible-partial-2",
        "reviewer",
        "private-reason-canary",
        "producer-result-canary",
    ];
    let probe = SupervisoryProbe {
        app: &app,
        idp: &idp,
        with_source: true,
        canaries: &canaries,
    };

    // Page 1 exhausts the scan budget on concealed open candidates and returns an empty partial
    // page with an opaque continuation cursor.
    let (_, empty_cursor) = probe
        .continued_page(
            "queue=review&state=open&limit=2",
            PageStatus::BudgetExhausted,
            &[],
        )
        .await;
    assert!(
        !all_tasks.contains(&empty_cursor),
        "empty partial-page cursor must remain opaque"
    );
    probe
        .refuse_changed_states(
            "queue=review&limit=2",
            empty_cursor,
            &[Some("held"), Some("decided"), None],
        )
        .await;

    // Resuming with the same state advances to a short partial page carrying its own opaque cursor.
    let (short_page, short_cursor) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=2&cursor={empty_cursor}"),
            PageStatus::BudgetExhausted,
            &[visible_1],
        )
        .await;
    assert_supervisory_row(
        &short_page.items[0],
        "review",
        SupervisoryReviewTaskState::Open,
        false,
    );
    assert_ne!(short_cursor, empty_cursor);
    assert!(
        !all_tasks.contains(&short_cursor),
        "short partial-page cursor must remain opaque"
    );
    probe
        .refuse_changed_states(
            "queue=review&limit=2",
            short_cursor,
            &[Some("held"), Some("decided"), None],
        )
        .await;

    // Resuming the short partial cursor with the same state completes the filtered walk.
    let final_page = probe
        .complete_page(
            &format!("queue=review&state=open&limit=2&cursor={short_cursor}"),
            &[visible_2],
        )
        .await;
    assert_supervisory_row(
        &final_page.items[0],
        "review",
        SupervisoryReviewTaskState::Open,
        false,
    );

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn supervisory_state_filter_enforces_current_access_removal_between_pages_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, revoked, _, _, _, database) =
        app_with_project(&idp, bounded_supervisory_project(&idp.issuer())).await;

    let concealed_1 = create_source_task(
        &app,
        &database,
        &idp,
        "concealed-access-1",
        "access-concealed-1",
    )
    .await;
    let concealed_2 = create_source_task(
        &app,
        &database,
        &idp,
        "concealed-access-2",
        "access-concealed-2",
    )
    .await;
    let (_, submitted_1) = create_answer_task(&app, &database, &idp, "access-submitted-1").await;
    let source_1 = create_source_task(
        &app,
        &database,
        &idp,
        "access-source-canary-1",
        "access-source-1",
    )
    .await;
    let source_2 = create_source_task(
        &app,
        &database,
        &idp,
        "access-source-canary-2",
        "access-source-2",
    )
    .await;
    let (_, submitted_2) = create_answer_task(&app, &database, &idp, "access-submitted-2").await;
    let all_tasks = [
        concealed_1,
        concealed_2,
        submitted_1,
        source_1,
        source_2,
        submitted_2,
    ];

    let canaries = [
        "concealed-access-1",
        "concealed-access-2",
        "access-source-canary-1",
        "access-source-canary-2",
        "reviewer",
    ];
    let probe = SupervisoryProbe {
        app: &app,
        idp: &idp,
        with_source: true,
        canaries: &canaries,
    };

    // Capture an undisclosed partial-page checkpoint, a disclosed submitted anchor, and a
    // disclosed current-source anchor while access is intact.
    let (_, opaque_cursor) = probe
        .continued_page(
            "queue=review&state=open&limit=2",
            PageStatus::BudgetExhausted,
            &[],
        )
        .await;
    assert!(!all_tasks.contains(&opaque_cursor));

    let (_, submitted_cursor) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=1&cursor={opaque_cursor}"),
            PageStatus::Complete,
            &[submitted_1],
        )
        .await;

    let (_, source_cursor) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=1&cursor={submitted_cursor}"),
            PageStatus::Complete,
            &[source_1],
        )
        .await;

    // Revoking current-source access between pages expires a disclosed current-source anchor,
    // while concealing later current-source rows behind submitted anchors, opaque checkpoints,
    // and fresh reads.
    revoked.store(true, Ordering::SeqCst);

    probe
        .problem(
            &format!("queue=review&state=open&limit=1&cursor={source_cursor}"),
            registry_casework::problem::ProblemCode::ReviewResultExpired,
            &[],
        )
        .await;

    let (_, after_revoked_cursor) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=1&cursor={submitted_cursor}"),
            PageStatus::BudgetExhausted,
            &[],
        )
        .await;
    assert!(!all_tasks.contains(&after_revoked_cursor));
    probe
        .complete_page(
            &format!("queue=review&state=open&limit=1&cursor={after_revoked_cursor}"),
            &[submitted_2],
        )
        .await;

    let (_, after_source_1_cursor) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=2&cursor={opaque_cursor}"),
            PageStatus::BudgetExhausted,
            &[submitted_1],
        )
        .await;
    assert!(!all_tasks.contains(&after_source_1_cursor));
    probe
        .complete_page(
            &format!("queue=review&state=open&limit=2&cursor={after_source_1_cursor}"),
            &[submitted_2],
        )
        .await;

    let mut fresh_cursor = None;
    let mut fresh_ids = Vec::new();
    for _ in 0..5 {
        let query = match fresh_cursor {
            Some(cursor) => format!("queue=review&state=open&limit=2&cursor={cursor}"),
            None => "queue=review&state=open&limit=2".to_owned(),
        };
        let page = probe.page(&query).await;
        fresh_ids.extend(supervisory_task_ids(&page));
        fresh_cursor = page.next_cursor;
        if fresh_cursor.is_none() {
            assert_eq!(page.status, PageStatus::Complete);
            break;
        }
        assert_eq!(page.status, PageStatus::BudgetExhausted);
    }
    assert_eq!(fresh_cursor, None);
    assert_eq!(fresh_ids, [submitted_1, submitted_2]);

    // Restoring source access confirms the current-source cursor remains valid until supervision
    // membership is removed.
    revoked.store(false, Ordering::SeqCst);
    probe
        .continued_page(
            &format!("queue=review&state=open&limit=1&cursor={source_cursor}"),
            PageStatus::Complete,
            &[source_2],
        )
        .await;

    // Removing directory supervision membership between pages expires every existing continuation
    // and conceals all tasks on fresh filtered reads.
    database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='supervisor'",
            &[],
        )
        .await
        .expect("remove supervisor membership");

    for (limit, cursor) in [
        (2, opaque_cursor),
        (1, submitted_cursor),
        (1, source_cursor),
    ] {
        probe
            .problem(
                &format!("queue=review&state=open&limit={limit}&cursor={cursor}"),
                registry_casework::problem::ProblemCode::ReviewResultExpired,
                &[],
            )
            .await;
    }
    for fresh_query in ["queue=review&state=open&limit=10", "state=open&limit=10"] {
        probe.complete_page(fresh_query, &[]).await;
    }

    idp.stop().await;
}

#[tokio::test]
async fn supervisory_state_filter_reflects_claim_and_release_between_pages_without_stale_state_over_http(
) {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (client, server) = native_review_client(app.clone()).await;

    let reviewer = human_token(&idp, "reviewer", "staff");
    let reviewer_source = source_token_for(&idp, "reviewer");

    let mut tasks = Vec::new();
    for index in 1..=4 {
        tasks.push(
            create_source_task(
                &app,
                &database,
                &idp,
                &format!("claim-release-source-canary-{index}"),
                &format!("claim-release-{index}"),
            )
            .await,
        );
    }
    let [task_1, task_2, task_3, task_4]: [Uuid; 4] = tasks.try_into().expect("four source tasks");

    client
        .claim_review_task(
            source_auth(&reviewer, "staff", &reviewer_source),
            task_3,
            1,
            "claim-initial-task-3",
        )
        .await
        .expect("claim initial held task");

    let canaries = [
        "claim-release-source-canary-1",
        "claim-release-source-canary-2",
        "claim-release-source-canary-3",
        "claim-release-source-canary-4",
        "reviewer",
    ];
    let probe = SupervisoryProbe {
        app: &app,
        idp: &idp,
        with_source: true,
        canaries: &canaries,
    };

    // Walk state=open while claiming the anchor, claiming the next candidate, and releasing a
    // later held task between pages.
    let (open_page_1, open_cursor_1) = probe
        .continued_page(
            "queue=review&state=open&limit=1",
            PageStatus::Complete,
            &[task_1],
        )
        .await;
    assert_supervisory_row(
        &open_page_1.items[0],
        "review",
        SupervisoryReviewTaskState::Open,
        false,
    );
    assert_eq!(open_page_1.items[0].revision, 1);

    for (task_id, key) in [(task_1, "claim-open-anchor"), (task_2, "claim-open-next")] {
        client
            .claim_review_task(
                source_auth(&reviewer, "staff", &reviewer_source),
                task_id,
                1,
                key,
            )
            .await
            .expect("claim open task");
    }
    client
        .release_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            task_3,
            2,
            "release-into-open",
        )
        .await
        .expect("release task into open state");

    let (open_page_2, open_cursor_2) = probe
        .continued_page(
            &format!("queue=review&state=open&limit=1&cursor={open_cursor_1}"),
            PageStatus::Complete,
            &[task_3],
        )
        .await;
    assert_supervisory_row(
        &open_page_2.items[0],
        "review",
        SupervisoryReviewTaskState::Open,
        false,
    );
    assert_eq!(open_page_2.items[0].revision, 3);

    client
        .claim_review_task(
            source_auth(&reviewer, "staff", &reviewer_source),
            task_4,
            1,
            "claim-open-tail",
        )
        .await
        .expect("claim tail open task");

    probe
        .complete_page(
            &format!("queue=review&state=open&limit=1&cursor={open_cursor_2}"),
            &[],
        )
        .await;

    // Walk state=held while releasing the anchor, releasing the next candidate, and claiming a
    // later open task between pages.
    let (held_page_1, held_cursor_1) = probe
        .continued_page(
            "queue=review&state=held&limit=1",
            PageStatus::Complete,
            &[task_1],
        )
        .await;
    assert_supervisory_row(
        &held_page_1.items[0],
        "review",
        SupervisoryReviewTaskState::Held,
        false,
    );
    assert_eq!(held_page_1.items[0].revision, 2);

    for (task_id, key) in [
        (task_1, "release-held-anchor"),
        (task_2, "release-held-next"),
    ] {
        client
            .release_review_task(CaseworkAuth::new(&reviewer, "staff"), task_id, 2, key)
            .await
            .expect("release held task");
    }
    client
        .claim_review_task(
            source_auth(&reviewer, "staff", &reviewer_source),
            task_3,
            3,
            "claim-into-held",
        )
        .await
        .expect("claim task into held state");

    let (held_page_2, held_cursor_2) = probe
        .continued_page(
            &format!("queue=review&state=held&limit=1&cursor={held_cursor_1}"),
            PageStatus::Complete,
            &[task_3],
        )
        .await;
    assert_supervisory_row(
        &held_page_2.items[0],
        "review",
        SupervisoryReviewTaskState::Held,
        false,
    );
    assert_eq!(held_page_2.items[0].revision, 4);

    client
        .release_review_task(
            CaseworkAuth::new(&reviewer, "staff"),
            task_4,
            2,
            "release-held-tail",
        )
        .await
        .expect("release tail held task");

    probe
        .complete_page(
            &format!("queue=review&state=held&limit=1&cursor={held_cursor_2}"),
            &[],
        )
        .await;

    // Fresh filtered reads match the final live states without disclosing stale rows.
    let final_open = probe
        .complete_page(
            "queue=review&state=open&limit=10",
            &[task_1, task_2, task_4],
        )
        .await;
    for task in &final_open.items {
        assert_supervisory_row(task, "review", SupervisoryReviewTaskState::Open, false);
        assert_eq!(task.revision, 3);
    }
    let final_held = probe
        .complete_page("queue=review&state=held&limit=10", &[task_3])
        .await;
    assert_supervisory_row(
        &final_held.items[0],
        "review",
        SupervisoryReviewTaskState::Held,
        false,
    );
    assert_eq!(final_held.items[0].revision, 4);

    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn decision_receipts_disclose_only_the_callers_retained_pinned_outcome_over_http() {
    let idp = MockIdp::start().await;
    let (app, service, revoked, _, _, _, database) = app_with_database(&idp).await;
    let (accepted, task) = create_answer_task(&app, &database, &idp, "own-receipt").await;
    let (client, server) = native_review_client(app.clone()).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    let colleague = human_token(&idp, "colleague", "staff");
    let auth = || CaseworkAuth::new(&reviewer, "staff");
    client
        .claim_review_task(auth(), task, 1, "claim-receipt")
        .await
        .expect("claim receipt task");
    assert_client_status(
        client
            .decide_review_task(auth(), task, 1, "stale-receipt", &answer_decision())
            .await
            .expect_err("stale attempt refused"),
        412,
    );
    assert!(client
        .review_task(auth(), task)
        .await
        .expect("read after refused decision")
        .value
        .decision_receipt
        .is_none());
    client
        .decide_review_task(auth(), task, 2, "decide-receipt", &answer_decision())
        .await
        .expect("commit exact answer");
    // A new bearer and client recover only the authoritative decision, independent of local attempts.
    let fresh_reviewer = human_token(&idp, "reviewer", "staff");
    let own = client
        .review_task(CaseworkAuth::new(&fresh_reviewer, "staff"), task)
        .await
        .expect("fresh session receipt")
        .value;
    assert_eq!(own.decided_by_caller, Some(true));
    let receipt = own.decision_receipt.as_ref().expect("own retained receipt");
    assert_eq!(receipt.policy, accepted.policy);
    assert_eq!(
        receipt.decision,
        registry_casework_core::ReviewDecisionType::Answer
    );
    assert_eq!(receipt.outcome, "found");
    let receipt_wire = serde_json::to_value(receipt).expect("receipt wire");
    assert_eq!(receipt_wire.as_object().expect("receipt object").len(), 5);
    assert_eq!(receipt_wire["outcomeLabel"], "Found");
    assert!(receipt_wire.get("privateReason").is_none());
    assert!(receipt_wire.get("reason").is_none());
    assert!(receipt_wire.get("result").is_none());
    let other = client
        .review_task(CaseworkAuth::new(&colleague, "staff"), task)
        .await
        .expect("colleague read")
        .value;
    assert_eq!(other.decided_by_caller, Some(false));
    assert!(other.decision_receipt.is_none());
    assert_client_status(
        client
            .decide_review_task(
                CaseworkAuth::new(&colleague, "staff"),
                task,
                2,
                "other-late-attempt",
                &answer_decision(),
            )
            .await
            .expect_err("another caller cannot replace decision"),
        404,
    );
    let source = review_request_for_subject("source-receipt", "source-receipt", &idp.issuer());
    let (_, source_task) = create_task(&app, &database, &idp, &source).await;
    let reviewer_source = source_token(&idp);
    let source_auth = || {
        auth().with_source_credential(registry_casework_client::HumanSourceCredential::new(
            &reviewer_source,
            "reviewer-source",
        ))
    };
    client
        .claim_review_task(source_auth(), source_task, 1, "claim-source-receipt")
        .await
        .expect("source-authorized claim");
    client
        .decide_review_task(
            source_auth(),
            source_task,
            2,
            "approve-source-receipt",
            &registry_casework_client::ReviewTaskDecisionRequest {
                decision: DecisionKind::Approve {
                    outcome: "approved".into(),
                    public_reason: None,
                },
            },
        )
        .await
        .expect("source-authorized approval");
    let approved = client
        .review_task(source_auth(), source_task)
        .await
        .expect("own approval receipt")
        .value
        .decision_receipt
        .expect("approval receipt");
    assert_eq!(
        approved.decision,
        registry_casework_core::ReviewDecisionType::Approve
    );
    assert_eq!(approved.outcome, "approved");
    revoked.store(true, Ordering::SeqCst);
    let retained_approved = client
        .review_task(source_auth(), source_task)
        .await
        .expect("source revocation preserves Casework-owned receipt")
        .value
        .decision_receipt
        .expect("retained approval receipt");
    assert_eq!(retained_approved, approved);
    assert_client_status(
        client
            .review_task_context(source_auth(), source_task)
            .await
            .expect_err("source revocation conceals context"),
        404,
    );
    database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='reviewer'",
            &[],
        )
        .await
        .expect("remove reviewer");
    assert_client_status(
        client
            .review_task(auth(), task)
            .await
            .expect_err("membership removal conceals receipt"),
        404,
    );
    database.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('review-team',$1,'reviewer','staff')",
        &[&idp.issuer()]).await.expect("restore membership");
    database
        .execute(
            "UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',
         result_available_until=now()-interval '1 day' WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .expect("expire own result");
    assert_client_status(
        client
            .review_task(auth(), task)
            .await
            .expect_err("expiry conceals receipt"),
        404,
    );
    service
        .erase_expired_reviews()
        .await
        .expect("erase expired review payloads");
    let decisions: i64 = database
        .query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("erased decision count")
        .get(0);
    assert_eq!(decisions, 0);
    assert_client_status(
        client
            .review_task(auth(), task)
            .await
            .expect_err("erasure conceals receipt"),
        404,
    );
    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn an_excluded_initiator_and_a_missing_initiator_get_their_own_problem_codes_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _) = app(&idp).await;
    let send = |request: Request<Body>| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(request)
                .await
                .expect("initiator problem response");
            let status = response.status();
            let body: Value = serde_json::from_slice(
                &to_bytes(response.into_body(), 32 * 1024)
                    .await
                    .expect("bounded initiator problem body"),
            )
            .expect("initiator problem JSON");
            (status, body)
        }
    };
    let mut request = review_request("initiator-codes", &idp.issuer());
    request.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    request.subject.id = "initiator-codes-record".to_owned();
    request.subject.digest = ContentDigest::for_bytes(b"initiator-codes-record");
    request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };

    // A kind that excludes its initiator cannot be admitted without one.
    let mut anonymous = request.clone();
    anonymous.initiator = None;
    let (status, problem) = send(create_http_request(&anonymous, Some(&token(&idp)))).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{problem}");
    assert_eq!(problem["code"], "review.initiator-required");

    // The reviewer submitted this request, so the stage refuses their claim
    // with a code a UI can explain.
    request.initiator = Some(HumanIdentity {
        issuer: idp.issuer(),
        principal_claim: REVIEW_PRINCIPAL_CLAIM.to_owned(),
        subject: "reviewer".to_owned(),
    });
    let (status, created) = send(create_http_request(&request, Some(&token(&idp)))).await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let reviewer = reviewer_token(&idp);
    let (status, tasks) = send(
        Request::builder()
            .uri(with_profile("/v1/review-tasks", "staff"))
            .header("authorization", format!("Bearer {reviewer}"))
            .body(Body::empty())
            .expect("initiator task list request"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{tasks}");
    let task_id = tasks["items"][0]["taskId"]
        .as_str()
        .expect("listed initiator task")
        .to_owned();
    let claim = |token: String, key: &'static str| {
        Request::builder()
            .method("POST")
            .uri(with_profile(
                format!("/v1/review-tasks/{task_id}/claim"),
                "staff",
            ))
            .header("authorization", format!("Bearer {token}"))
            .header("if-match", "\"1\"")
            .header("idempotency-key", key)
            .body(Body::empty())
            .expect("initiator claim request")
    };
    let (status, problem) = send(claim(reviewer, "claim-own-request")).await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "review.initiator-excluded");

    // Anyone else on the stage still claims it.
    let (status, claimed) = send(claim(colleague_token(&idp), "claim-colleague")).await;
    assert_eq!(status, StatusCode::OK, "{claimed}");

    idp.stop().await;
}

#[tokio::test]
async fn own_decision_discovery_and_audited_outcomes_are_minimal_over_http() {
    let idp = MockIdp::start().await;
    let mut policy = project(&idp.issuer());
    policy.review_policies[1].outcomes =
        [("confirm", "Confirm"), ("return", "Return for correction")]
            .into_iter()
            .map(|(id, label)| ReviewOutcomePolicy {
                id: id.to_owned(),
                label: label.to_owned(),
                settlement: ReviewOutcomeSettlement::Answered,
                reason_required: true,
                public_reason: registry_casework_core::ReviewPublicReasonRule::Required,
                maximum_public_reason_length: None,
                result_required: true,
            })
            .collect();
    policy
        .access_profiles
        .push(profile("other-staff", CaseworkActsAs::Staff));
    let (app, service, _, _, _, _, database) = app_with_project(&idp, policy).await;
    let (client, server) = native_review_client(app.clone()).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    let mut rows = Vec::new();
    for (code, label) in [("confirm", "Confirm"), ("return", "Return for correction")] {
        let (accepted, task) =
            create_answer_task(&app, &database, &idp, &format!("BATCH-{code}")).await;
        client
            .claim_review_task(
                CaseworkAuth::new(&reviewer, "staff"),
                task,
                1,
                &format!("claim-{code}"),
            )
            .await
            .unwrap();
        client
            .decide_review_task(
                CaseworkAuth::new(&reviewer, "staff"),
                task,
                2,
                &format!("decide-{code}"),
                &registry_casework_client::ReviewTaskDecisionRequest {
                    decision: DecisionKind::Answer {
                        outcome: code.to_owned(),
                        public_reason: Some("PUBLIC_REASON_CANARY".to_owned()),
                        reason: Some("OWN_REASON_CANARY".to_owned()),
                        result: Some(json!({"answer": "PRODUCER_RESULT_CANARY"})),
                    },
                },
            )
            .await
            .unwrap();
        let event: Uuid = database
            .query_one(
                "SELECT event_id FROM casework_review_accountability WHERE task_id=$1",
                &[&task],
            )
            .await
            .unwrap()
            .get(0);
        rows.push((accepted, task, event, code, label));
    }
    let fresh = human_token(&idp, "reviewer", "staff");
    let first = client
        .own_review_decisions(
            CaseworkAuth::new(&fresh, "staff"),
            &registry_casework_client::OwnReviewDecisionQuery {
                queue: Some("review".to_owned()),
                limit: Some(1),
                ..Default::default()
            },
        )
        .await
        .unwrap()
        .value;
    assert_eq!(first.items.len(), 1);
    assert_eq!(first.items[0].task_id, rows[1].1);
    assert_eq!(first.items[0].requester_reference, "BATCH-return");
    let wire = serde_json::to_value(&first.items[0]).unwrap();
    assert_eq!(wire.as_object().unwrap().len(), 5);
    assert!(!wire.to_string().contains("CANARY"));
    assert_eq!(
        wire["decisionReceipt"]["outcomeLabel"],
        "Return for correction"
    );
    let second = client
        .own_review_decisions(
            CaseworkAuth::new(&fresh, "staff"),
            &registry_casework_client::OwnReviewDecisionQuery {
                queue: Some("review".to_owned()),
                limit: Some(1),
                cursor: first.next_cursor,
            },
        )
        .await
        .unwrap()
        .value;
    assert_eq!(second.items.len(), 1);
    assert_eq!(second.items[0].task_id, rows[0].1);
    assert_eq!(second.next_cursor, None);
    let own = client
        .review_task(CaseworkAuth::new(&fresh, "staff"), rows[0].1)
        .await
        .unwrap()
        .value;
    assert_eq!(
        own.decision_receipt,
        Some(second.items[0].decision_receipt.clone())
    );
    let colleague = human_token(&idp, "colleague", "staff");
    let wrong = human_token(&idp, "reviewer", "other-staff");
    for auth in [
        CaseworkAuth::new(&colleague, "staff"),
        CaseworkAuth::new(&wrong, "other-staff"),
    ] {
        assert!(client
            .own_review_decisions(auth, &Default::default())
            .await
            .unwrap()
            .value
            .items
            .is_empty());
    }
    let administrator = human_token(&idp, "reviewer", "administrator");
    assert_client_status(
        client
            .own_review_decisions(
                CaseworkAuth::new(&administrator, "administrator"),
                &Default::default(),
            )
            .await
            .unwrap_err(),
        403,
    );
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    for (accepted, task, event, code, label) in &rows {
        let record = client
            .review_accountability(CaseworkAuth::new(&supervisor, "supervisor"), *event)
            .await
            .unwrap()
            .value;
        let receipt = record.decision_receipt.unwrap();
        assert_eq!(receipt.policy, accepted.policy);
        assert_eq!(receipt.outcome, *code);
        assert_eq!(receipt.outcome_label.as_deref(), Some(*label));
        assert_eq!(receipt.decided_at, record.occurred_at);
        assert_eq!(
            receipt,
            client
                .review_task(CaseworkAuth::new(&fresh, "staff"), *task)
                .await
                .unwrap()
                .value
                .decision_receipt
                .unwrap()
        );
    }
    assert_client_status(
        client
            .own_review_decisions(
                CaseworkAuth::new(&colleague, "staff"),
                &registry_casework_client::OwnReviewDecisionQuery {
                    cursor: first.next_cursor,
                    ..Default::default()
                },
            )
            .await
            .unwrap_err(),
        410,
    );
    let ids = rows.iter().map(|row| row.0.request_id).collect::<Vec<_>>();
    database.execute("UPDATE casework_review_requests SET terminal_at=now()-interval '91 days',result_available_until=now()-interval '1 day' WHERE request_id=ANY($1)", &[&ids]).await.unwrap();
    assert!(client
        .own_review_decisions(CaseworkAuth::new(&fresh, "staff"), &Default::default())
        .await
        .unwrap()
        .value
        .items
        .is_empty());
    service.erase_expired_reviews().await.unwrap();
    assert!(client
        .own_review_decisions(CaseworkAuth::new(&fresh, "staff"), &Default::default())
        .await
        .unwrap()
        .value
        .items
        .is_empty());
    assert!(client
        .review_accountability(CaseworkAuth::new(&supervisor, "supervisor"), rows[0].2)
        .await
        .unwrap()
        .value
        .decision_receipt
        .is_some());
    server.abort();
    idp.stop().await;
}

/// Insert a second, different value for the first member of `object` into
/// its serialized text, so the only defect is the duplicate member.
fn with_duplicate_member(object: &serde_json::Map<String, Value>) -> String {
    let text = serde_json::to_string(object).expect("serialize fixture object");
    match object.keys().next() {
        Some(first) => format!(
            "{{{}:\"smuggled\",{}",
            serde_json::to_string(first).expect("serialize member name"),
            &text[1..]
        ),
        None => r#"{"member":1,"member":2}"#.to_owned(),
    }
}

/// The first nested object member of `body` receives a duplicate member.
fn with_nested_duplicate_member(body: &Value) -> Option<String> {
    let object = body.as_object()?;
    let (name, nested) = object
        .iter()
        .find(|(_, value)| value.as_object().is_some_and(|nested| !nested.is_empty()))?;
    let mut rest = object.clone();
    rest.remove(name);
    let rest = serde_json::to_string(&rest).expect("serialize fixture object");
    let separator = if rest == "{}" { "" } else { "," };
    Some(format!(
        "{{{}:{}{separator}{}",
        serde_json::to_string(name).expect("serialize member name"),
        with_duplicate_member(nested.as_object().expect("nested object")),
        &rest[1..]
    ))
}

struct StrictJsonRoute {
    method: &'static str,
    path: String,
    body: Value,
    producer: bool,
    source_profile: bool,
    /// Hand-written bodies whose duplicate sits inside a free-form JSON
    /// member, which a typed field's own duplicate check never saw.
    free_form_duplicates: Vec<String>,
}

fn strict_route(method: &'static str, path: String, body: Value) -> StrictJsonRoute {
    StrictJsonRoute {
        method,
        path,
        body,
        producer: false,
        source_profile: false,
        free_form_duplicates: Vec::new(),
    }
}

async fn send_strict_json(
    app: &axum::Router,
    idp: &MockIdp,
    route: &StrictJsonRoute,
    body: String,
) -> (StatusCode, Value) {
    let (token, profile) = if route.producer {
        (token(idp), "producer")
    } else {
        (reviewer_token(idp), "staff")
    };
    let mut request = Request::builder()
        .method(route.method)
        .uri(with_profile(&route.path, profile))
        .header("authorization", format!("Bearer {token}"))
        .header(CONTENT_TYPE, "application/json")
        .header("if-match", "\"1\"")
        .header("idempotency-key", "strict-json");
    if route.source_profile {
        request = request.header(SOURCE_PROFILE_HEADER, "reviewer-source");
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).expect("strict JSON request"))
        .await
        .expect("strict JSON response");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("bounded response");
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

/// Every route refuses a duplicate member at the top level and inside a
/// nested object with 422 request.unprocessable, while the same body without
/// the duplicate passes body parsing and closed-type validation.
async fn assert_duplicate_members_are_refused(routes: impl FnOnce(&str) -> Vec<StrictJsonRoute>) {
    let idp = MockIdp::start().await;
    let (app, ..) = app(&idp).await;
    for route in &routes(&idp.issuer()) {
        let label = format!("{} {}", route.method, route.path);
        let mut duplicated = vec![with_duplicate_member(
            route.body.as_object().expect("fixture bodies are objects"),
        )];
        duplicated.extend(with_nested_duplicate_member(&route.body));
        duplicated.extend(route.free_form_duplicates.iter().cloned());
        for body in duplicated {
            assert!(
                parse_json_strict_refuses(&body),
                "{label}: fixture {body} must carry a duplicate member"
            );
            let (status, problem) = send_strict_json(&app, &idp, route, body).await;
            assert_eq!(
                status,
                StatusCode::UNPROCESSABLE_ENTITY,
                "{label}: {problem}"
            );
            assert_eq!(problem["code"], "request.unprocessable", "{label}");
        }
        let (status, problem) = send_strict_json(&app, &idp, route, route.body.to_string()).await;
        assert!(
            !matches!(
                problem["code"].as_str(),
                Some("request.invalid" | "request.unprocessable")
            ),
            "{label}: the valid twin was refused as a body: {status} {problem}"
        );
    }
}

fn parse_json_strict_refuses(body: &str) -> bool {
    serde_json::from_str::<Value>(body).is_ok()
        && registry_platform_canonical_json::parse_json_strict(body.as_bytes()).is_err()
}

fn principal(subject: &str) -> Value {
    json!({"issuer": "https://issuer.example.test", "subject": subject})
}

#[tokio::test]
async fn review_request_routes_refuse_a_duplicate_member() {
    let id = Uuid::new_v4();
    let producer = |mut route: StrictJsonRoute| {
        route.producer = true;
        route
    };
    assert_duplicate_members_are_refused(|issuer| {
        let request = review_request("strict-json", issuer);
        let body = serde_json::to_value(&request).expect("serialize review request");
        let text = body.to_string();
        let mut create = producer(strict_route("POST", "/v1/review-requests".to_owned(), body));
        create.free_form_duplicates.push(format!(
            r#"{},"resultConstraints":{{"type":"object","type":"string"}}}}"#,
            &text[..text.len() - 1]
        ));
        vec![
            create,
            producer(strict_route(
                "POST",
                format!("/v1/review-requests/{id}/cancel"),
                json!({"subject": request.subject, "reason": "withdrawn"}),
            )),
            strict_route(
                "POST",
                format!("/v1/review-requests/{id}/notes"),
                json!({"audience": "reviewers", "note": "checked"}),
            ),
        ]
    })
    .await;
}

#[tokio::test]
async fn review_task_routes_refuse_a_duplicate_member() {
    let id = Uuid::new_v4();
    assert_duplicate_members_are_refused(|_issuer| {
        vec![
            strict_route(
                "POST",
                format!("/v1/review-tasks/{id}/assign"),
                json!({"assignee": principal("colleague"), "reason": "cover"}),
            ),
            strict_route(
                "POST",
                format!("/v1/review-tasks/{id}/delegate"),
                json!({"delegate": principal("colleague"), "reason": "cover"}),
            ),
            strict_route(
                "PUT",
                format!("/v1/review-tasks/{id}/draft"),
                json!({"body": {"summary": "draft"}}),
            ),
            StrictJsonRoute {
                free_form_duplicates: vec![concat!(
                    r#"{"decision":{"type":"reject","outcome":"returned","#,
                    r#""result":{"note":"a","note":"b"}}}"#
                )
                .to_owned()],
                ..strict_route(
                    "POST",
                    format!("/v1/review-tasks/{id}/decisions"),
                    json!({"decision": {"type": "approve", "outcome": "approved"}}),
                )
            },
        ]
    })
    .await;
}

#[tokio::test]
async fn retired_work_item_and_attempt_routes_are_absent() {
    let idp = MockIdp::start().await;
    let (app, ..) = app(&idp).await;
    let id = Uuid::new_v4();
    for path in [
        format!("/v1/work-items/{id}/draft"),
        format!("/v1/work-items/{id}/decisions"),
        format!("/v1/work-items/{id}/attempts/recover"),
        format!("/v1/work-items/{id}/attempts/{}/recover", Uuid::new_v4()),
        format!("/v1/work-items/{id}/task-grants"),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(path)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from("{}"))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    idp.stop().await;
}

#[tokio::test]
async fn assignment_directory_and_absence_routes_refuse_a_duplicate_member() {
    let id = Uuid::new_v4();
    let absence = json!({
        "person": principal("reviewer"),
        "from": "2026-10-01T00:00:00Z",
        "until": "2026-10-02T00:00:00Z",
        "cover": principal("colleague"),
    });
    let movement = json!({
        "from": principal("reviewer"),
        "to": principal("colleague"),
        "reason": "rebalance",
    });
    assert_duplicate_members_are_refused(|_issuer| vec![
        strict_route(
            "POST",
            format!("/v1/review-tasks/{id}/assign"),
            json!({"assignee": principal("colleague")}),
        ),
        strict_route(
            "POST",
            format!("/v1/review-tasks/{id}/delegate"),
            json!({"delegate": principal("colleague")}),
        ),
        strict_route("POST", "/v1/directory/absences".to_owned(), absence.clone()),
        strict_route("PUT", format!("/v1/directory/absences/{id}"), absence),
        strict_route(
            "POST",
            "/v1/directory/caseload/preview".to_owned(),
            movement.clone(),
        ),
        strict_route(
            "POST",
            "/v1/directory/caseload/apply".to_owned(),
            json!({"previewId": id}),
        ),
        strict_route(
            "PUT",
            "/v1/directory/teams/review-team".to_owned(),
            json!({"staff": [principal("reviewer")], "supervisors": [], "servedQueues": ["review"]}),
        ),
        strict_route(
            "POST",
            "/v1/directory/bootstrap".to_owned(),
            json!({"teamId": "review-team", "staff": [], "supervisors": [], "queueId": "review"}),
        ),
        strict_route(
            "POST",
            "/v1/directory/holidays".to_owned(),
            json!({"document": {"holidaySet": "office", "revision": 1, "dates": ["2026-09-07"]}}),
        ),
        strict_route(
            "POST",
            "/v1/directory/clocks/recompute/preview".to_owned(),
            json!({"taskIds": [id]}),
        ),
        strict_route(
            "POST",
            "/v1/directory/clocks/recompute/apply".to_owned(),
            json!({"previewId": id}),
        ),
    ])
    .await;
}

#[tokio::test]
async fn task_grant_approval_routes_refuse_a_duplicate_member() {
    let id = Uuid::new_v4();
    let source = |mut route: StrictJsonRoute| {
        route.source_profile = true;
        route
    };
    let approval = json!({"templateId": "review-assistant", "templateVersion": "1"});
    assert_duplicate_members_are_refused(|_issuer| {
        vec![source(strict_route(
            "POST",
            format!("/v1/review-tasks/{id}/task-grants"),
            approval,
        ))]
    })
    .await;
}

#[tokio::test]
async fn a_review_request_with_a_duplicate_member_creates_nothing_and_its_twin_does() {
    let idp = MockIdp::start().await;
    let (app, ..) = app(&idp).await;
    let request = review_request("strict-json-twin", &idp.issuer());
    let body = serde_json::to_value(&request).expect("serialize review request");
    let object = body.as_object().expect("review request object");
    let mut smuggled = object.clone();
    smuggled.remove("requesterReference");
    let smuggled = format!(
        "{{\"requesterReference\":\"first\",\"requesterReference\":\"second\",{}",
        &serde_json::to_string(&smuggled).expect("serialize remaining members")[1..]
    );
    let producer = |body: String| {
        Request::builder()
            .method("POST")
            .uri(with_profile("/v1/review-requests", "producer"))
            .header(CONTENT_TYPE, "application/json")
            .header("idempotency-key", "strict-json-twin")
            .header("authorization", format!("Bearer {}", token(&idp)))
            .body(Body::from(body))
            .expect("review HTTP request")
    };
    let refused = app.clone().oneshot(producer(smuggled)).await.unwrap();
    assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    // The same idempotency key then creates the request: the refused body
    // reserved nothing.
    let created = app.oneshot(producer(body.to_string())).await.unwrap();
    assert_eq!(created.status(), StatusCode::CREATED);
}

#[tokio::test]
async fn every_paged_route_names_its_limit_range_when_refusing_it() {
    let idp = MockIdp::start().await;
    let (app, ..) = app(&idp).await;
    let id = Uuid::new_v4();
    // (method, path with query prefix, maximum, producer, source profile, body)
    type PagedRoute = (&'static str, String, usize, bool, bool, Option<Value>);
    let routes: [PagedRoute; 8] = [
        (
            "GET",
            "/v1/review-tasks?".to_owned(),
            100,
            false,
            false,
            None,
        ),
        (
            "GET",
            "/v1/review-results?".to_owned(),
            100,
            true,
            false,
            None,
        ),
        (
            "GET",
            format!("/v1/review-requests/{id}/history?"),
            100,
            false,
            false,
            None,
        ),
        (
            "GET",
            "/v1/review-tasks/supervision?".to_owned(),
            100,
            false,
            true,
            None,
        ),
        (
            "GET",
            "/v1/review-tasks/own-decisions?".to_owned(),
            100,
            false,
            true,
            None,
        ),
        (
            "GET",
            "/v1/review-tasks/holdings?".to_owned(),
            100,
            false,
            true,
            None,
        ),
        (
            "GET",
            "/v1/directory/targets?purpose=absence-person&".to_owned(),
            100,
            false,
            false,
            None,
        ),
        (
            "GET",
            "/v1/directory/absences?".to_owned(),
            1_000,
            false,
            false,
            None,
        ),
    ];
    for (method, prefix, maximum, producer, source_profile, body) in routes {
        for (limit, refused) in [(0, true), (maximum + 1, true), (maximum, false)] {
            let (token, profile) = if producer {
                (token(&idp), "producer")
            } else {
                (reviewer_token(&idp), "staff")
            };
            let mut request = Request::builder()
                .method(method)
                .uri(with_profile(format!("{prefix}limit={limit}"), profile))
                .header("authorization", format!("Bearer {token}"));
            if source_profile {
                request = request
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .header(
                        SOURCE_AUTHORIZATION_HEADER,
                        format!("Bearer {}", source_token_value(&idp)),
                    );
            }
            let body = match &body {
                Some(body) => {
                    request = request.header(CONTENT_TYPE, "application/json");
                    Body::from(body.to_string())
                }
                None => Body::empty(),
            };
            let response = app
                .clone()
                .oneshot(request.body(body).expect("paged request"))
                .await
                .expect("paged response");
            let status = response.status();
            let problem: Value = serde_json::from_slice(
                &to_bytes(response.into_body(), 1024 * 1024)
                    .await
                    .expect("bounded response"),
            )
            .unwrap_or(Value::Null);
            let label = format!("{method} {prefix}limit={limit}");
            if refused {
                assert_eq!(status, StatusCode::BAD_REQUEST, "{label}: {problem}");
                assert_eq!(problem["code"], "request.limit-out-of-range", "{label}");
                let detail = problem["detail"].as_str().expect("problem detail");
                assert!(detail.contains("limit"), "{label}");
                assert!(detail.contains("1 to 100"), "{label}");
                assert!(detail.contains("1 to 1000"), "{label}");
            } else {
                assert_ne!(
                    problem["code"], "request.limit-out-of-range",
                    "{label}: {status} {problem}"
                );
            }
        }
    }
    idp.stop().await;
}

#[tokio::test]
async fn a_statically_source_only_inbox_requires_a_source_profile() {
    let idp = MockIdp::start().await;
    let mut policy = project(&idp.issuer());
    policy
        .review_policies
        .retain(|policy| policy.id == "registry-correction");
    for producer in &mut policy.trusted_producers {
        producer
            .review_policies
            .retain(|id| id == "registry-correction");
    }
    let expected = policy
        .compile_policy("registry-correction")
        .unwrap()
        .binding();
    let (app, ..) = app_with_project(&idp, policy).await;
    let mut request = review_request("source-only-ref", &idp.issuer());
    request.policy = expected.into();
    let created = app
        .clone()
        .oneshot(create_http_request(&request, Some(&token(&idp))))
        .await
        .expect("create source-context review");
    assert_eq!(created.status(), StatusCode::CREATED);
    let reviewer_token = reviewer_token(&idp);
    let source_auth = source_token_value(&idp);
    let list = |source_profile: Option<&str>, send_source_auth: bool| {
        let mut request = Request::builder()
            .uri(with_profile("/v1/review-tasks", "staff"))
            .header("authorization", format!("Bearer {reviewer_token}"));
        if let Some(source_profile) = source_profile {
            request = request.header(SOURCE_PROFILE_HEADER, source_profile);
        }
        if send_source_auth {
            request = request.header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"));
        }
        app.clone()
            .oneshot(request.body(Body::empty()).expect("inbox request"))
    };

    // Every candidate is source-backed: omitting Registry-Source-Authorization
    // refuses with 401 source-authorization.required before I/O, and sending
    // it without Registry-Source-Profile refuses with 400 source-profile.required.
    let refused_no_auth = list(None, false).await.expect("auth-less inbox response");
    assert_eq!(refused_no_auth.status(), StatusCode::UNAUTHORIZED);
    let auth_problem: Value = serde_json::from_slice(
        &to_bytes(refused_no_auth.into_body(), 32 * 1024)
            .await
            .expect("bounded problem"),
    )
    .expect("problem JSON");
    assert_eq!(auth_problem["code"], "source-authorization.required");
    assert_eq!(
        auth_problem.as_object().expect("problem object").len(),
        6,
        "the refusal names no task: {auth_problem}"
    );

    let refused = list(None, true).await.expect("profile-less inbox response");
    assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
    let problem: Value = serde_json::from_slice(
        &to_bytes(refused.into_body(), 32 * 1024)
            .await
            .expect("bounded problem"),
    )
    .expect("problem JSON");
    assert_eq!(problem["code"], "source-profile.required");
    assert_eq!(
        problem.as_object().expect("problem object").len(),
        6,
        "the refusal names no task: {problem}"
    );

    let listed = list(Some("reviewer-source"), true)
        .await
        .expect("profiled inbox response");
    assert_eq!(listed.status(), StatusCode::OK);
    let listed: ReviewTaskPage = serde_json::from_slice(
        &to_bytes(listed.into_body(), 32 * 1024)
            .await
            .expect("bounded page"),
    )
    .expect("page JSON");
    assert_eq!(listed.items.len(), 1);

    // A source profile that hides the task from this caller still yields an
    // ordinary empty page: only the absent header is refused.
    let logs = InboxLogs::default();
    let subscriber = logs.subscriber();
    let hidden = list(Some("other-source-profile"), true)
        .with_subscriber(subscriber)
        .await
        .expect("mismatched profile inbox response");
    assert_eq!(hidden.status(), StatusCode::OK);
    let hidden_body = to_bytes(hidden.into_body(), 32 * 1024)
        .await
        .expect("bounded hidden page");
    let hidden_page: ReviewTaskPage =
        serde_json::from_slice(&hidden_body).expect("hidden page JSON");
    assert!(hidden_page.items.is_empty());

    let logs_for_next = InboxLogs::default();
    let subscriber = logs_for_next.subscriber();
    let next = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks/next", "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .header(SOURCE_PROFILE_HEADER, "other-source-profile")
                .header(SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source_auth}"))
                .body(Body::empty())
                .expect("next request"),
        )
        .with_subscriber(subscriber)
        .await
        .expect("mismatched profile next response");
    assert_eq!(next.status(), StatusCode::OK);
    let next_body = to_bytes(next.into_body(), 32 * 1024)
        .await
        .expect("bounded next body");
    assert_eq!(next_body.as_ref(), b"null");
    for entries in [logs.entries(), logs_for_next.entries()] {
        let summaries = entries
            .iter()
            .filter(|entry| {
                entry["fields"]["message"]
                    == "Casework review inbox omitted current-source work during expected concealment or source authorization filtering"
            })
            .collect::<Vec<_>>();
        assert_eq!(summaries.len(), 1, "one summary per request: {entries:?}");
        assert_eq!(summaries[0]["level"], "INFO");
        assert_eq!(summaries[0]["fields"]["source_concealed"], true);
        let rendered = serde_json::to_string(&entries).unwrap();
        assert!(!rendered.contains("source-only-ref"));
        assert!(!rendered.contains("other-source-profile"));
        assert!(!rendered.contains(&reviewer_token));
    }
    idp.stop().await;
}

#[tokio::test]
async fn submitted_tasks_remain_discoverable_without_spending_human_source_read_budget() {
    let idp = MockIdp::start().await;
    let (app, service, _, _, source_failure, _) = app(&idp).await;
    let producer = ActorContext {
        principal: registry_casework_core::IssuerPrincipal {
            issuer: idp.issuer(),
            subject: "registry-service".to_owned(),
        },
        profile_id: "producer".to_owned(),
        role: CaseworkActsAs::Requester,
    };
    // More source-backed candidates than the default source-read budget of
    // 25, then one submitted-context task the caller can see without a
    // source profile.
    for index in 0..30 {
        service
            .create_review_request(
                &producer,
                review_request_for_subject(
                    &format!("budget-source-{index:04}"),
                    &format!("budget-source-reference-{index:04}"),
                    &idp.issuer(),
                ),
                &format!("budget-source-create-{index:04}"),
            )
            .await
            .expect("create source-backed review task");
    }
    let mut answer_request = review_request_for_subject(
        "budget-answer-record",
        "budget-answer-reference",
        &idp.issuer(),
    );
    answer_request.title = Some("Review submitted answer".to_owned());
    answer_request.policy = project(&idp.issuer())
        .compile_policy("registry-answer")
        .unwrap()
        .binding()
        .into();
    answer_request.context = ReviewContext::Submitted {
        snapshot: json!({}),
    };
    let answer = service
        .create_review_request(&producer, answer_request, "budget-answer-create")
        .await
        .expect("create submitted-context review task");

    let reviewer_token = reviewer_token(&idp);
    let list = |cursor: Option<Uuid>| {
        let uri = match cursor {
            Some(cursor) => format!("/v1/review-tasks?limit=10&cursor={cursor}"),
            None => "/v1/review-tasks?limit=10".to_owned(),
        };
        app.clone().oneshot(
            Request::builder()
                .uri(with_profile(uri, "staff"))
                .header("authorization", format!("Bearer {reviewer_token}"))
                .body(Body::empty())
                .expect("profile-less inbox request"),
        )
    };

    source_failure.store(1, Ordering::SeqCst);
    let response = list(None).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let page: ReviewTaskPage =
        serde_json::from_slice(&to_bytes(response.into_body(), 32768).await.unwrap()).unwrap();
    assert_eq!(page.items.len(), 1);
    assert_eq!(page.items[0].request_id, answer.accepted.request_id);
    assert_eq!(
        page.items[0].title.as_deref(),
        Some("Review submitted answer")
    );
    assert_eq!(page.status, PageStatus::Complete);
    assert!(page.next_cursor.is_none());

    idp.stop().await;
}

#[tokio::test]
async fn no_cover_notice_crosses_the_real_router_and_native_client_without_identity_disclosure() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (request, task) = create_answer_task(&app, &database, &idp, "no-cover-http").await;
    let absence = Uuid::new_v4();
    database.execute(
        "INSERT INTO casework_absences(absence_id,person_issuer,person_subject,
            starts_at,ends_at,cover_issuer,cover_subject,revision)
         VALUES($1,$2,'reviewer',now()-interval '1 hour',now()+interval '1 hour',$2,'ineligible-cover',1)",
        &[&absence, &idp.issuer()]
    ).await.expect("seed cover that does not serve the review queue");
    let (client, server) = native_review_client(app).await;
    let supervisor = human_token(&idp, "supervisor", "supervisor");
    let reviewer = human_token(&idp, "reviewer", "staff");
    let nomination = AssignmentRequest {
        assignee: IssuerPrincipal {
            issuer: idp.issuer(),
            subject: "reviewer".into(),
        },
        reason: None,
    };
    let blocked = client
        .assign_review_task(
            CaseworkAuth::new(&supervisor, "supervisor"),
            task,
            1,
            "assign-no-cover-http",
            &nomination,
        )
        .await
        .expect("assign without eligible cover over HTTP")
        .value;
    assert_eq!(blocked.state, ReviewTaskState::Open);
    assert_eq!(
        blocked.staffing_diagnostic,
        Some(StaffingDiagnostic::NoCoverAvailable)
    );
    let visible = client
        .review_task(CaseworkAuth::new(&reviewer, "staff"), task)
        .await
        .expect("reviewer reads notice over HTTP")
        .value;
    assert_eq!(visible.staffing_diagnostic, blocked.staffing_diagnostic);
    let query = SupervisoryReviewTaskQuery {
        request_id: Some(request.request_id),
        ..Default::default()
    };
    let page = client
        .supervisory_review_tasks(CaseworkAuth::new(&supervisor, "supervisor"), &query)
        .await
        .expect("supervisor reads notice over HTTP")
        .value;
    assert_eq!(
        serde_json::to_value(&page.items[0]).unwrap(),
        json!({
            "taskId":task, "requestId":request.request_id, "queue":"review", "revision":2,
            "state":"open", "staffingDiagnostic":"no-cover-available"
        })
    );
    assert_client_status(
        client
            .review_task(CaseworkAuth::new(&supervisor, "supervisor"), task)
            .await
            .expect_err("supervisory notice grants no review authority"),
        404,
    );
    database
        .execute(
            "DELETE FROM casework_absences WHERE absence_id=$1",
            &[&absence],
        )
        .await
        .expect("end cover absence");
    let assigned = client
        .assign_review_task(
            CaseworkAuth::new(&supervisor, "supervisor"),
            task,
            blocked.revision,
            "assign-available-http",
            &nomination,
        )
        .await
        .expect("assign available reviewer over HTTP")
        .value;
    assert_eq!(assigned.staffing_diagnostic, None);
    let page = client
        .supervisory_review_tasks(CaseworkAuth::new(&supervisor, "supervisor"), &query)
        .await
        .expect("supervision reflects recovered responsibility")
        .value;
    assert!(serde_json::to_value(&page.items[0])
        .unwrap()
        .get("staffingDiagnostic")
        .is_none());
    server.abort();
    idp.stop().await;
}

#[path = "support/distinct_approvers.rs"]
mod distinct_approvers;

#[path = "support/inbox_pagination_http.rs"]
mod inbox_pagination_http;

#[path = "support/producer_cancellation.rs"]
mod producer_cancellation;

#[derive(Clone)]
struct SeparateHumanSource {
    expected: String,
    calls: Arc<std::sync::atomic::AtomicUsize>,
}
#[async_trait]
impl ReviewContextProvider for SeparateHumanSource {
    fn provider_id(&self) -> &str {
        "registry"
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        &[
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
        ]
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        // Models downstream source-client/profile admission independently of Casework.
        if request.credential.expose() != self.expected
            || request.source_profile_id != "reviewer-source"
        {
            return Err(ReviewContextError::Concealed);
        }
        Ok(HumanDisplayObservation {
            additional_forms: Default::default(),
            messages: None,
            office_unread_messages: None,
            answers: Default::default(),
            identity: request.identity.clone(),
            reviewable: true,
            display_reference: None,
            fields: BTreeMap::from([("summary".into(), json!("Authorized source view"))]),
        })
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ServiceStatusObservation {
            identity: identity.clone(),
            reviewable: true,
        })
    }
}

#[tokio::test]
async fn separate_human_source_credentials_bind_before_empty_inbox_and_guard_mutations() {
    use registry_casework_client::HumanSourceCredential;
    const TRACE: &str = "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01";
    fn protected(response: &axum::response::Response) {
        let headers = response.headers();
        assert_eq!(
            headers.get("cache-control").and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        assert_eq!(headers["x-content-type-options"], "nosniff");
        assert_eq!(headers["referrer-policy"], "no-referrer");
        assert_eq!(headers["x-frame-options"], "DENY");
        assert!(headers.contains_key("content-security-policy"));
        assert!(headers.contains_key("permissions-policy"));
        assert!(headers.contains_key("traceparent"));
    }
    /// One call as the primary caller. `source` is the full source
    /// authorization value, sent with the reviewer source profile. Every call
    /// carries the same trace, so problem bodies compare byte for byte.
    async fn exchange(
        app: &axum::Router,
        method: &str,
        path: &str,
        primary: &BearerToken,
        source: Option<&str>,
        headers: &[(&str, &str)],
        body: Option<&Value>,
    ) -> (StatusCode, String) {
        let mut request = Request::builder()
            .method(method)
            .uri(with_profile(path, "staff"))
            .header("traceparent", TRACE)
            .header("authorization", primary.authorization_header_value());
        if let Some(source) = source {
            request = request
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(SOURCE_AUTHORIZATION_HEADER, source);
        }
        for (name, value) in headers {
            request = request.header(*name, *value);
        }
        let body = match body {
            Some(body) => {
                request = request.header(CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(body).unwrap())
            }
            None => Body::empty(),
        };
        let response = app
            .clone()
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap();
        protected(&response);
        let status = response.status();
        let body = to_bytes(response.into_body(), 32768).await.unwrap();
        (status, String::from_utf8(body.to_vec()).unwrap())
    }
    const SOURCE_AUDIENCE: &str = "urn:test:breg-human-source";
    let idp = MockIdp::start().await;
    let (legacy, service, _, _, _, _, database) = app_with_database(&idp).await;
    let project = project(&idp.issuer());
    let primary = BearerToken::new(idp.mint_token(json!({"aud":AUDIENCE,"sub":"human-one","client_id":"casework-client","registry_principal":"reviewer","scope":"casework:staff","registry_actor_kind":"human"}))).unwrap();
    let source_claims = json!({"aud":SOURCE_AUDIENCE,"sub":"human-one","client_id":"source-client","registry_principal":"reviewer","scope":"source-read","registry_actor_kind":"human"});
    let source_text = idp.mint_token(source_claims.clone());
    let source = BearerToken::new(source_text.clone()).unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let separate_service = CaseworkService::new(
        service.store().clone(),
        project.clone(),
        [Arc::new(SeparateHumanSource {
            expected: source_text,
            calls: calls.clone(),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = CaseworkAuthenticator::new(
        &project,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_allowed_clients(vec!["casework-client".into()]),
            keys: keys.clone(),
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .expect("one issuer entry")
    .with_human_source_audiences(BTreeMap::from([(
        "registry".into(),
        SOURCE_AUDIENCE.into(),
    )]));
    let state = HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        ),
        service: separate_service,
        authenticator: Arc::new(authenticator),
        project: Arc::new(project.clone()),
    };
    let app = router(state.clone());
    let missing_profile = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("traceparent", TRACE)
                .header("authorization", primary.authorization_header_value())
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_profile.status(), StatusCode::BAD_REQUEST);
    protected(&missing_profile);
    let problem: Value =
        serde_json::from_slice(&to_bytes(missing_profile.into_body(), 32768).await.unwrap())
            .unwrap();
    assert_eq!(problem["code"], "source-profile.required");
    assert_eq!(problem["traceId"], "0123456789abcdef0123456789abcdef");
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for selector in [
        SOURCE_PROFILE_HEADER,
        SOURCE_AUTHORIZATION_HEADER,
        "authorization",
    ] {
        let mut request = Request::builder()
            .uri("/v1/review-tasks?accessProfile=staff")
            .header("authorization", primary.authorization_header_value())
            .header(SOURCE_PROFILE_HEADER, "reviewer-source")
            .header(
                SOURCE_AUTHORIZATION_HEADER,
                source.authorization_header_value(),
            )
            .body(Body::empty())
            .unwrap();
        let second = request.headers().get(selector).unwrap().clone();
        request.headers_mut().append(
            axum::http::HeaderName::from_bytes(selector.as_bytes()).unwrap(),
            second,
        );
        let refused = app.clone().oneshot(request).await.unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST);
        protected(&refused);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }
    let duplicate_query = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/review-tasks?accessProfile=staff&accessProfile=staff")
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_query.status(), StatusCode::BAD_REQUEST);
    protected(&duplicate_query);
    assert_eq!(calls.load(Ordering::SeqCst), 0);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let served = app.clone();
    let server = tokio::spawn(async move {
        axum::serve(listener, served).await.unwrap();
    });
    let client = CaseworkClient::new(CaseworkClientConfig::new_without_peer_policy(
        format!("http://{address}/").parse().unwrap(),
    ))
    .unwrap();
    let auth = || {
        CaseworkAuth::new(&primary, "staff")
            .with_source_credential(HumanSourceCredential::new(&source, "reviewer-source"))
    };
    assert!(client
        .review_tasks(auth(), &Default::default())
        .await
        .unwrap()
        .value
        .items
        .is_empty());
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    for (patch, expected_status, expected_code) in [
        (
            json!({"sub":"different-human"}),
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
        (
            json!({"iat":0,"exp":1}),
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
        (
            json!({"aud":AUDIENCE}),
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
        (
            json!({"registry_actor_kind":"service"}),
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            json!({"aud":[SOURCE_AUDIENCE]}),
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
    ] {
        let mut claims = source_claims.clone();
        claims
            .as_object_mut()
            .unwrap()
            .extend(patch.as_object().unwrap().clone());
        let bad = BearerToken::new(idp.mint_token(claims)).unwrap();
        let refused = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(with_profile("/v1/review-tasks", "staff"))
                    .header("traceparent", TRACE)
                    .header("authorization", primary.authorization_header_value())
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .header(
                        SOURCE_AUTHORIZATION_HEADER,
                        bad.authorization_header_value(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused.status(), expected_status, "{patch}");
        protected(&refused);
        let problem: Value =
            serde_json::from_slice(&to_bytes(refused.into_body(), 32768).await.unwrap()).unwrap();
        assert_eq!(problem["code"], expected_code, "{patch}");
        assert_eq!(problem["traceId"], "0123456789abcdef0123456789abcdef");
        assert!(client
            .review_tasks(
                CaseworkAuth::new(&primary, "staff")
                    .with_source_credential(HumanSourceCredential::new(&bad, "reviewer-source")),
                &Default::default()
            )
            .await
            .is_err());
        assert_eq!(
            calls.load(Ordering::SeqCst),
            0,
            "local admission cannot become omitted observations on empty pages"
        );
    }
    // No first-provider or successful partial inbox when two immutable providers apply.
    let mut multiple = project.clone();
    let mut policy = multiple
        .review_policies
        .iter()
        .find(|p| matches!(p.context, ReviewContextPolicy::CurrentSource { .. }))
        .unwrap()
        .clone();
    policy.id = "second-source-policy".into();
    if let ReviewContextPolicy::CurrentSource { provider, .. } = &mut policy.context {
        *provider = "second-provider".into();
    }
    let mut provider = multiple.context_providers[0].clone();
    provider.id = "second-provider".into();
    provider.deployment_ref = "second-provider".into();
    multiple.context_providers.push(provider);
    multiple.review_policies.push(policy);
    let mut multiple_state = state.clone();
    multiple_state.service = CaseworkService::new(
        service.store().clone(),
        multiple.clone(),
        [Arc::new(SeparateHumanSource {
            expected: "not-used".into(),
            calls: calls.clone(),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    multiple_state.project = Arc::new(multiple);
    let response = router(multiple_state)
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut submitted = project.clone();
    for p in &mut submitted.review_policies {
        p.context = ReviewContextPolicy::Submitted;
    }
    let mut submitted_state = state.clone();
    submitted_state.service = CaseworkService::new(
        service.store().clone(),
        submitted.clone(),
        [Arc::new(SeparateHumanSource {
            expected: "not-used".into(),
            calls: calls.clone(),
        }) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    submitted_state.project = Arc::new(submitted);
    let response = router(submitted_state)
        .oneshot(
            Request::builder()
                .uri(with_profile("/v1/review-tasks", "staff"))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let (created, task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request("dual-source-review", &idp.issuer()),
    )
    .await;
    let (submitted_created, submitted_task) =
        create_answer_task(&legacy, &database, &idp, "dual-source-submitted").await;
    database
        .execute(
            "DELETE FROM casework_memberships WHERE subject='reviewer'",
            &[],
        )
        .await
        .unwrap();
    // A supplied invalid source bearer must not reveal whether a
    // current-source task or request exists before its normal row/source
    // disclosure checks. A submitted-context target reads no source, so its
    // source pair is neither verified nor forwarded, whatever its validity:
    // the caller gets the response the same call gets without the pair.
    let mut mismatched = source_claims.clone();
    mismatched["sub"] = json!("different-human");
    let mut wrong_signature = idp.mint_token(source_claims.clone());
    let signature_start = wrong_signature.rfind('.').unwrap() + 1;
    wrong_signature.replace_range(
        signature_start..signature_start + 1,
        if &wrong_signature[signature_start..signature_start + 1] == "A" {
            "B"
        } else {
            "A"
        },
    );
    let mut expired = source_claims.clone();
    expired["iat"] = json!(0);
    expired["exp"] = json!(1);
    for bad_source in [
        idp.mint_token(expired),
        idp.mint_token(mismatched),
        wrong_signature,
        idp.mint_token(source_claims.clone()),
    ] {
        let bad_header = format!("Bearer {bad_source}");
        for (existing, missing, submitted) in [
            (
                format!("/v1/review-tasks/{task}/context"),
                format!("/v1/review-tasks/{}/context", Uuid::new_v4()),
                false,
            ),
            (
                format!("/v1/review-requests/{}/history", created.request_id),
                format!("/v1/review-requests/{}/history", Uuid::new_v4()),
                false,
            ),
            (
                format!("/v1/review-tasks/{submitted_task}/context"),
                format!("/v1/review-tasks/{}/context", Uuid::new_v4()),
                true,
            ),
            (
                format!(
                    "/v1/review-requests/{}/history",
                    submitted_created.request_id
                ),
                format!("/v1/review-requests/{}/history", Uuid::new_v4()),
                true,
            ),
        ] {
            let mut observations = Vec::new();
            let before = calls.load(Ordering::SeqCst);
            for path in [&existing, &missing] {
                let (status, body) = exchange(
                    &app,
                    "GET",
                    path,
                    &primary,
                    Some(bad_header.as_str()),
                    &[],
                    None,
                )
                .await;
                let body: Value = serde_json::from_str(&body).unwrap();
                observations.push((status, body["code"].clone()));
            }
            assert_eq!(
                observations[0], observations[1],
                "source admission disclosed target existence"
            );
            assert_eq!(observations[0].0, StatusCode::NOT_FOUND);
            if submitted {
                assert_eq!(
                    exchange(
                        &app,
                        "GET",
                        &existing,
                        &primary,
                        Some(bad_header.as_str()),
                        &[],
                        None,
                    )
                    .await,
                    exchange(&app, "GET", &existing, &primary, None, &[], None).await,
                    "a submitted-context target answered differently with a source pair"
                );
            }
            assert_eq!(calls.load(Ordering::SeqCst), before);
        }
    }
    // The primary credential alone decides a submitted-context target. A
    // caller it does not admit gets exactly the response the same call gets
    // without the source pair, including a request-shape refusal that runs
    // before any task is read.
    let source_header = source
        .authorization_header_value()
        .to_str()
        .unwrap()
        .to_owned();
    let submitted_claim = format!("/v1/review-tasks/{submitted_task}/claim");
    let before = calls.load(Ordering::SeqCst);
    for (if_match, key) in [
        (Some("\"1\""), "dual-outsider-claim"),
        (None, "dual-outsider-unconditional-claim"),
    ] {
        let mut observed = Vec::new();
        for (supplied, idempotency_key) in [
            (Some(source_header.as_str()), format!("{key}-with-source")),
            (None, format!("{key}-without-source")),
        ] {
            let mut headers = vec![("idempotency-key", idempotency_key.as_str())];
            headers.extend(if_match.map(|value| ("if-match", value)));
            observed.push(
                exchange(
                    &app,
                    "POST",
                    &submitted_claim,
                    &primary,
                    supplied,
                    &headers,
                    None,
                )
                .await,
            );
        }
        assert_eq!(
            observed[0], observed[1],
            "a source pair changed what a caller without access learns about a submitted-context task"
        );
    }
    assert_eq!(calls.load(Ordering::SeqCst), before);
    database.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('review-team',$1,'reviewer','staff')", &[&idp.issuer()]).await.unwrap();
    assert_eq!(
        client
            .review_tasks(auth(), &Default::default())
            .await
            .unwrap()
            .value
            .items
            .len(),
        2
    );
    client
        .next_review_task(auth(), &Default::default())
        .await
        .unwrap();
    client.review_task_context(auth(), task).await.unwrap();
    // A current-source task keeps every source check for a caller with
    // access: a refused source answers as not found, and a missing source is
    // refused before any source is asked.
    let mut wrong_audience_claims = source_claims.clone();
    wrong_audience_claims["aud"] = json!(AUDIENCE);
    let wrong_audience_header = format!("Bearer {}", idp.mint_token(wrong_audience_claims));
    let mut other_subject_claims = source_claims.clone();
    other_subject_claims["sub"] = json!("different-human");
    let other_subject_header = format!("Bearer {}", idp.mint_token(other_subject_claims));
    let current_context = format!("/v1/review-tasks/{task}/context");
    let before = calls.load(Ordering::SeqCst);
    for (supplied, headers, status, code) in [
        (
            Some(wrong_audience_header.as_str()),
            vec![],
            StatusCode::NOT_FOUND,
            "request.not-found",
        ),
        (
            Some(other_subject_header.as_str()),
            vec![],
            StatusCode::NOT_FOUND,
            "request.not-found",
        ),
        (
            None,
            vec![],
            StatusCode::UNAUTHORIZED,
            "source-authorization.required",
        ),
        (
            None,
            vec![(SOURCE_AUTHORIZATION_HEADER, source_header.as_str())],
            StatusCode::BAD_REQUEST,
            "source-profile.required",
        ),
    ] {
        let (observed, body) = exchange(
            &app,
            "GET",
            &current_context,
            &primary,
            supplied,
            &headers,
            None,
        )
        .await;
        assert_eq!(observed, status, "{body}");
        assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["code"], code);
    }
    assert_eq!(calls.load(Ordering::SeqCst), before);
    let mut denied_claims = source_claims.clone();
    denied_claims["client_id"] = json!("unadmitted-source-client");
    let denied = BearerToken::new(idp.mint_token(denied_claims)).unwrap();
    assert!(client
        .claim_review_task(
            CaseworkAuth::new(&primary, "staff")
                .with_source_credential(HumanSourceCredential::new(&denied, "reviewer-source")),
            task,
            1,
            "dual-denied-claim"
        )
        .await
        .is_err());
    assert_eq!(
        database
            .query_one(
                "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
                &[&task]
            )
            .await
            .unwrap()
            .get::<_, i64>(0),
        1
    );
    let held = client
        .claim_review_task(auth(), task, 1, "dual-claim")
        .await
        .unwrap();
    assert_eq!(held.value.revision, 2);
    let draft = client
        .save_review_task_draft(
            auth(),
            task,
            2,
            "dual-draft",
            &registry_casework_client::ReviewTaskDraftInput {
                body: json!({"note":"private draft"}),
            },
        )
        .await
        .unwrap();
    assert_eq!(draft.value.body, json!({"note":"private draft"}));
    client.review_task_draft(auth(), task).await.unwrap();
    let current_revision = client
        .review_task(auth(), task)
        .await
        .unwrap()
        .value
        .revision;
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/decisions"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .header("if-match", format!("\"{current_revision}\""))
                .header("idempotency-key", "dual-decision")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(
                        &json!({"decision":{"type":"approve","outcome":"approved"}}),
                    )
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    // A submitted-context task reads no source. With a valid or a refused
    // source pair, a reviewer opens and acts on it exactly as without the
    // pair, and no source is asked.
    let before = calls.load(Ordering::SeqCst);
    for supplied in [&source_header, &wrong_audience_header] {
        for path in [
            format!("/v1/review-tasks/{submitted_task}"),
            format!("/v1/review-tasks/{submitted_task}/context"),
            format!(
                "/v1/review-requests/{}/history",
                submitted_created.request_id
            ),
            format!(
                "/v1/review-requests/{}/clocks",
                submitted_created.request_id
            ),
        ] {
            let without = exchange(&app, "GET", &path, &primary, None, &[], None).await;
            assert_eq!(without.0, StatusCode::OK, "{path}: {}", without.1);
            assert_eq!(
                exchange(
                    &app,
                    "GET",
                    &path,
                    &primary,
                    Some(supplied.as_str()),
                    &[],
                    None,
                )
                .await,
                without,
                "{path}"
            );
        }
    }
    let (status, body) = exchange(
        &app,
        "POST",
        &submitted_claim,
        &primary,
        Some(source_header.as_str()),
        &[
            ("if-match", "\"1\""),
            ("idempotency-key", "dual-submitted-claim"),
        ],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(serde_json::from_str::<Value>(&body).unwrap()["revision"], 2);
    let (status, body) = exchange(
        &app,
        "POST",
        &format!("/v1/review-requests/{}/notes", submitted_created.request_id),
        &primary,
        Some(source_header.as_str()),
        &[("idempotency-key", "dual-submitted-note")],
        Some(&json!({"audience": "reviewers", "note": "checked"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = exchange(
        &app,
        "POST",
        &format!("/v1/review-tasks/{submitted_task}/decisions"),
        &primary,
        Some(source_header.as_str()),
        &[
            ("if-match", "\"2\""),
            ("idempotency-key", "dual-submitted-decision"),
        ],
        Some(&serde_json::to_value(answer_decision()).unwrap()),
    )
    .await;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    assert_eq!(calls.load(Ordering::SeqCst), before);
    for (method, path) in [
        ("POST", "/v1/review-requests".into()),
        ("POST", format!("/v1/review-tasks/{task}/release")),
        ("GET", "/health".into()),
        ("GET", format!("/v1/review-accountability/{task}")),
        (
            "POST",
            format!("/v1/review-tasks/{task}/task-grants/{task}/revoke"),
        ),
    ] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(path)
                    .header(
                        SOURCE_AUTHORIZATION_HEADER,
                        source.authorization_header_value(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        protected(&response);
        let problem: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), 32768).await.unwrap()).unwrap();
        assert_eq!(problem["code"], "request.invalid");
        assert!(problem["type"]
            .as_str()
            .unwrap()
            .starts_with(CASEWORK_PROBLEM_TYPE_BASE));
    }
    server.abort();
    idp.stop().await;
}

const SOURCE_PAIR_AUDIENCE: &str = "urn:test:breg-human-source";

/// One call with exactly the headers given. A name listed twice is sent twice.
async fn pair_call(
    app: &axum::Router,
    method: &str,
    path: &str,
    headers: &[(&str, String)],
    body: Option<&Value>,
) -> (StatusCode, Value) {
    let mut uri = path.to_owned();
    let mut request = Request::builder().method(method);
    for (name, value) in headers {
        if *name == ACCESS_PROFILE_QUERY_PARAM {
            uri = with_profile(&uri, value);
        } else {
            request = request.header(*name, value.as_str());
        }
    }
    request = request.uri(uri);
    let body = match body {
        Some(body) => {
            request = request.header(CONTENT_TYPE, "application/json");
            Body::from(serde_json::to_vec(body).unwrap())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(request.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body = if bytes.is_empty() {
        Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| json!(String::from_utf8_lossy(&bytes)))
    };
    (status, body)
}

/// Primary credential and profile for `profile`, plus a well-formed source
/// pair that no source is ever asked to honour.
fn pair_headers(idp: &MockIdp, profile: &str, with_pair: bool) -> Vec<(&'static str, String)> {
    let primary = human_token(idp, "reviewer", profile);
    let mut headers = vec![
        (
            "authorization",
            primary
                .authorization_header_value()
                .to_str()
                .unwrap()
                .to_owned(),
        ),
        (ACCESS_PROFILE_QUERY_PARAM, profile.to_owned()),
        (
            "traceparent",
            "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".to_owned(),
        ),
    ];
    if with_pair {
        let source = idp.mint_token(json!({"aud":SOURCE_PAIR_AUDIENCE,"sub":"human-one","client_id":"source-client","registry_principal":"reviewer","scope":"source-read","registry_actor_kind":"human"}));
        headers.push((SOURCE_PROFILE_HEADER, "reviewer-source".to_owned()));
        headers.push((SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source}")));
    }
    headers
}

/// Admission refuses on header shape and caller role before it looks at the
/// target's policy, so a submitted-context target refuses the same way a
/// current-source one does. Only a well-formed pair from a staff caller is
/// neither verified nor forwarded.
#[tokio::test]
async fn source_pair_refusals_before_policy_lookup_apply_to_submitted_context_targets() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (created, task) = create_answer_task(&app, &database, &idp, "pair-refusals").await;
    let targets = [
        format!("/v1/review-tasks/{task}/context"),
        format!("/v1/review-requests/{}/history", created.request_id),
        format!("/v1/review-tasks/{task}"),
        format!("/v1/review-requests/{}/clocks", created.request_id),
    ];
    let requester = pair_headers(&idp, "initiator", true);
    type Headers = Vec<(&'static str, String)>;
    type Edit = fn(&mut Headers);
    type Case<'a> = (&'a str, Edit, Headers, StatusCode, &'a str);
    let cases: Vec<Case> = vec![
        (
            "malformed source bearer",
            |h| {
                h.retain(|(n, _)| *n != SOURCE_AUTHORIZATION_HEADER);
                h.push((SOURCE_AUTHORIZATION_HEADER, "Bearer not-a-token".into()));
            },
            vec![],
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
        (
            "empty source bearer",
            |h| {
                h.retain(|(n, _)| *n != SOURCE_AUTHORIZATION_HEADER);
                h.push((SOURCE_AUTHORIZATION_HEADER, "Bearer".into()));
            },
            vec![],
            StatusCode::UNAUTHORIZED,
            "authentication.refused",
        ),
        (
            "duplicated source authorization",
            |h| {
                let again = h
                    .iter()
                    .find(|(n, _)| *n == SOURCE_AUTHORIZATION_HEADER)
                    .cloned()
                    .unwrap();
                h.push(again);
            },
            vec![],
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "duplicated primary authorization",
            |h| {
                let again = h
                    .iter()
                    .find(|(n, _)| *n == "authorization")
                    .cloned()
                    .unwrap();
                h.push(again);
            },
            vec![],
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "duplicated casework profile",
            |h| {
                let again = h
                    .iter()
                    .find(|(n, _)| *n == ACCESS_PROFILE_QUERY_PARAM)
                    .cloned()
                    .unwrap();
                h.push(again);
            },
            vec![],
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "source bearer without source profile",
            |h| h.retain(|(n, _)| *n != SOURCE_PROFILE_HEADER),
            vec![],
            StatusCode::BAD_REQUEST,
            "source-profile.required",
        ),
        (
            "duplicated source profile",
            |h| {
                let again = h
                    .iter()
                    .find(|(n, _)| *n == SOURCE_PROFILE_HEADER)
                    .cloned()
                    .unwrap();
                h.push(again);
            },
            vec![],
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "invalid source profile identifier",
            |h| {
                h.retain(|(n, _)| *n != SOURCE_PROFILE_HEADER);
                h.push((SOURCE_PROFILE_HEADER, "Not A Profile!".into()));
            },
            vec![],
            StatusCode::BAD_REQUEST,
            "request.invalid",
        ),
        (
            "requester caller",
            |_| {},
            requester,
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
    ];
    for (name, edit, replacement, status, code) in cases {
        for path in &targets {
            let mut headers = if replacement.is_empty() {
                pair_headers(&idp, "staff", true)
            } else {
                replacement.clone()
            };
            edit(&mut headers);
            let (observed, body) = pair_call(&app, "GET", path, &headers, None).await;
            assert_eq!(observed, status, "{name} on {path}: {body}");
            assert_eq!(body["code"], code, "{name} on {path}");
            let problem_type = body["type"].as_str().unwrap();
            assert!(
                problem_type.starts_with(CASEWORK_PROBLEM_TYPE_BASE)
                    && problem_type.ends_with(&code.replace('.', "/")),
                "{name} on {path}: {problem_type}"
            );
        }
    }
    // A profile header with no source bearer is the single-bearer forwarding
    // form: a submitted-context target has no source to forward it to. The
    // task context read does not check it, so it is not pinned here.
    let mut profile_only = pair_headers(&idp, "staff", true);
    profile_only.retain(|(n, _)| *n != SOURCE_AUTHORIZATION_HEADER);
    for path in &targets[1..] {
        let (observed, body) = pair_call(&app, "GET", path, &profile_only, None).await;
        assert_eq!(observed, StatusCode::BAD_REQUEST, "{path}: {body}");
        assert_eq!(body["code"], "source-profile.not-applicable", "{path}");
    }
    idp.stop().await;
}

/// A well-formed pair from a staff caller on a submitted-context target is
/// decided as without the pair, on every single-target route the admission
/// table accepts. Requests carry no body or preconditions so each call is a
/// deterministic read or refusal and repeats without mutating state.
#[tokio::test]
async fn well_formed_source_pair_is_ignored_on_every_admitted_submitted_context_route() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (created, task) = create_answer_task(&app, &database, &idp, "pair-routes").await;
    let request = created.request_id;
    let mut routes: Vec<(&str, String)> = Vec::new();
    for suffix in ["", "/context", "/draft", "/task-templates", "/task-grants"] {
        routes.push(("GET", format!("/v1/review-tasks/{task}{suffix}")));
    }
    for suffix in [
        "/claim",
        "/assign",
        "/delegate",
        "/decisions",
        "/asks",
        "/task-grants",
    ] {
        routes.push(("POST", format!("/v1/review-tasks/{task}{suffix}")));
    }
    for method in ["PUT", "DELETE"] {
        routes.push((method, format!("/v1/review-tasks/{task}/draft")));
    }
    for suffix in ["history", "clocks"] {
        routes.push(("GET", format!("/v1/review-requests/{request}/{suffix}")));
    }
    routes.push(("POST", format!("/v1/review-requests/{request}/notes")));
    for (method, path) in &routes {
        let without = pair_call(
            &app,
            method,
            path,
            &pair_headers(&idp, "staff", false),
            None,
        )
        .await;
        let with = pair_call(&app, method, path, &pair_headers(&idp, "staff", true), None).await;
        assert_eq!(
            with, without,
            "{method} {path} decided differently with the pair"
        );
        assert_ne!(
            with.1["code"], "source-profile.not-applicable",
            "{method} {path} reached a handler that saw the pair"
        );
    }
    idp.stop().await;
}

/// Casework keys a person by issuer and subject. A token from a second
/// configured issuer that carries the same principal value is another person:
/// it neither lists nor claims the first person's work.
#[tokio::test]
async fn a_subject_from_one_issuer_does_not_reach_records_of_the_same_subject_from_another() {
    let idp = MockIdp::start().await;
    let other = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_two_issuers(&idp, &other).await;
    let (_, task_id) = create_answer_task(&app, &database, &idp, "issuer-keyed").await;
    let list = |token: String| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .uri(with_profile("/v1/review-tasks", "staff"))
                        .header("authorization", format!("Bearer {token}"))
                        .body(Body::empty())
                        .expect("task list request"),
                )
                .await
                .expect("task list response");
            let status = response.status();
            let body = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("bounded task list");
            (
                status,
                String::from_utf8(body.to_vec()).expect("a UTF-8 body"),
            )
        }
    };

    let claim = |token: String, idempotency_key: &'static str| {
        let app = app.clone();
        async move {
            let response = app
                .oneshot(
                    Request::builder()
                        .method("POST")
                        .uri(with_profile(
                            format!("/v1/review-tasks/{task_id}/claim"),
                            "staff",
                        ))
                        .header("authorization", format!("Bearer {token}"))
                        .header("if-match", "\"1\"")
                        .header("idempotency-key", idempotency_key)
                        .body(Body::empty())
                        .expect("claim request"),
                )
                .await
                .expect("claim response");
            let status = response.status();
            let body = to_bytes(response.into_body(), 64 * 1024)
                .await
                .expect("bounded claim response");
            (
                status,
                serde_json::from_slice::<Value>(&body).unwrap_or(Value::Null),
            )
        }
    };

    // The other issuer's token authenticates, and its subject is not the
    // first issuer's member of the same name: it lists nothing and may not
    // claim.
    let (status, body) = list(reviewer_token(&other)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        serde_json::from_str::<Value>(&body).expect("a JSON task list"),
        json!({"items": [], "status": "complete"}),
        "the other issuer's subject listed the task"
    );
    let (status, problem) = claim(reviewer_token(&other), "claim-other-issuer").await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], "operation.not-authorized", "{problem}");

    let (status, body) = list(reviewer_token(&idp)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(body.contains(&task_id.to_string()), "{body}");
    claim_task_over_http(&app, task_id, &reviewer_token(&idp), "claim-own-issuer").await;

    // An idempotency key is scoped to its issuer too. Once the other
    // issuer's subject is a member, the first person's request with the same
    // key is not replayed for it: it runs, and meets the claimed revision.
    database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('review-team',$1,'reviewer','staff')",
            &[&other.issuer()],
        )
        .await
        .expect("make the other issuer's subject a member");
    let (status, problem) = claim(reviewer_token(&other), "claim-own-issuer").await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{problem}");
    assert_eq!(problem["code"], "precondition.failed", "{problem}");
    idp.stop().await;
    other.stop().await;
}

fn asks_http_project(idp: &MockIdp) -> CaseworkProject {
    let mut asking = project(&idp.issuer());
    asking.review_policies[0].context = ReviewContextPolicy::Submitted;
    asking.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy::default());
    asking.trusted_producers[0].reads_asks = true;
    asking.trusted_producers[1].reads_asks = true;
    asking.check().expect("asking project");
    asking
}

#[tokio::test]
async fn an_unanswered_required_ask_refuses_approval_over_http() {
    approval_with_an_unanswered_ask_over_http(true).await;
}

#[tokio::test]
async fn an_unanswered_ask_allows_approval_by_default_over_http() {
    approval_with_an_unanswered_ask_over_http(false).await;
}

async fn approval_with_an_unanswered_ask_over_http(require_answer: bool) {
    let idp = MockIdp::start().await;
    let mut project = asks_http_project(&idp);
    if require_answer {
        project.review_policies[0].stages[0]
            .asks
            .as_mut()
            .expect("asks policy")
            .require_answer_before_approval = true;
    }
    let (app, _, _, _, _, _, database) = app_with_project(&idp, project).await;
    let mut input =
        review_request_for_subject("ask-required-http", "ask-required-http-ref", &idp.issuer());
    input.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Required ask over HTTP"}),
    };
    let (_, task) = create_task(&app, &database, &idp, &input).await;
    let reviewer = reviewer_token(&idp);
    claim_task_over_http(&app, task, &reviewer, "claim-required-ask").await;
    let staff = vec![("authorization", format!("Bearer {reviewer}"))];
    let mut ask_headers = staff.clone();
    ask_headers.extend([
        ("if-match", "\"2\"".into()),
        ("idempotency-key", "open-required-ask".into()),
    ]);
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{task}/asks"), "staff"),
        &ask_headers,
        Some(json!({"text":"Complete the requested form.","wants":[{"kind":"answer"}]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let asked: ReviewTaskAsked = serde_json::from_slice(&body).expect("asked response");

    let mut decision_headers = staff;
    decision_headers.extend([
        ("if-match", format!("\"{}\"", asked.task.revision)),
        ("idempotency-key", "approve-before-answer".into()),
    ]);
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{task}/decisions"), "staff"),
        &decision_headers,
        Some(json!({"decision":{"type":"approve","outcome":"approved"}})),
    )
    .await;
    if !require_answer {
        assert_eq!(
            status,
            StatusCode::NO_CONTENT,
            "legacy asks permit approval"
        );
        idp.stop().await;
        return;
    }
    assert_eq!(status, StatusCode::CONFLICT);
    let problem: Value = serde_json::from_slice(&body).expect("problem response");
    assert_eq!(problem["code"], "review.ask-answer-required");
    assert_eq!(
        problem["type"],
        "https://id.registrystack.org/problems/registry-casework/review/ask-answer-required"
    );
    let decisions: i64 = database
        .query_one(
            "SELECT count(*) FROM casework_review_decisions WHERE task_id=$1",
            &[&task],
        )
        .await
        .expect("decision count")
        .get(0);
    assert_eq!(decisions, 0, "the HTTP refusal must write no decision");
    idp.stop().await;
}

async fn http_json(
    app: &axum::Router,
    method: &str,
    uri: String,
    headers: &[(&str, String)],
    body: Option<Value>,
) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let mut request = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let request = match body {
        Some(body) => request
            .header(CONTENT_TYPE, "application/json")
            .body(Body::from(serde_json::to_vec(&body).unwrap())),
        None => request.body(Body::empty()),
    }
    .expect("request");
    let response = app.clone().oneshot(request).await.expect("response");
    let status = response.status();
    let response_headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("bounded body")
        .to_vec();
    (status, response_headers, bytes)
}

#[tokio::test]
async fn c2_due_pause_expiry_and_delivery_lag_follow_the_http_contract() {
    let idp = MockIdp::start().await;
    let mut project = asks_http_project(&idp);
    project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy {
        answer_within: Some(ElapsedDuration::Hours(1)),
        pause_clocks: true,
        ..Default::default()
    });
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
    let (app, service, _, _, _, _, database) = app_with_project(&idp, project).await;
    let mut input = review_request_for_subject("ask-due-http", "ask-due-http-ref", &idp.issuer());
    input.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Timed ask"}),
    };
    let (created, task) = create_task(&app, &database, &idp, &input).await;
    let reviewer = reviewer_token(&idp);
    claim_task_over_http(&app, task, &reviewer, "claim").await;
    let staff = vec![("authorization", format!("Bearer {reviewer}"))];
    let mut mutation = staff.clone();
    mutation.extend([
        ("if-match", "\"2\"".into()),
        ("idempotency-key", "ask".into()),
    ]);
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(format!("/v1/review-tasks/{task}/asks"), "staff"),
        &mutation,
        Some(json!({"text":"Why?","wants":[{"kind":"answer"}]})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let asked: ReviewTaskAsked = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        asked.ask.due_at,
        Some(asked.ask.asked_at + chrono::TimeDelta::hours(1))
    );
    let clock_uri = with_profile(
        format!("/v1/review-requests/{}/clocks", created.request_id),
        "staff",
    );
    let (status, _, body) = http_json(&app, "GET", clock_uri.clone(), &staff, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()[0]["state"],
        "paused"
    );
    let due = chrono::Utc::now() - chrono::TimeDelta::minutes(1);
    let due = chrono::DateTime::parse_from_rfc3339(
        &due.to_rfc3339_opts(chrono::SecondsFormat::Micros, true),
    )
    .unwrap()
    .with_timezone(&chrono::Utc);
    database
        .execute(
            "UPDATE casework_review_asks SET asked_at=$2,due_at=$3 WHERE ask_id=$1",
            &[
                &asked.ask.ask_id,
                &(due - chrono::TimeDelta::hours(1)),
                &due,
            ],
        )
        .await
        .unwrap();
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 1);
    let (status, _, body) = http_json(
        &app,
        "GET",
        "/v1/review-tasks?accessProfile=staff&marker=expired".into(),
        &staff,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let page: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 1);
    assert_eq!(page["items"][0]["marker"], "expired");
    let producer = vec![
        ("authorization", format!("Bearer {}", token(&idp))),
        ("idempotency-key", "answer-late".into()),
    ];
    let answer_uri = with_profile(
        format!(
            "/v1/review-requests/{}/asks/{}/answer",
            created.request_id, asked.ask.ask_id
        ),
        "producer",
    );
    let (status, _, body) = http_json(
        &app,
        "POST",
        answer_uri.clone(),
        &producer,
        Some(json!({"subject":input.subject,"answeredAt":due+chrono::TimeDelta::microseconds(1)})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["code"],
        "review.ask-not-open"
    );
    let mut producer = producer;
    producer[1].1 = "answer-on-time".into();
    let (status, _, body) = http_json(
        &app,
        "POST",
        answer_uri,
        &producer,
        Some(json!({"subject":input.subject,"answeredAt":due})),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["state"],
        "answered"
    );
    let (_, _, body) = http_json(&app, "GET", clock_uri, &staff, None).await;
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()[0]["state"],
        "running"
    );
    idp.stop().await;
}

async fn open_final_review_ask(
    client: &CaseworkClient,
    project: &CaseworkProject,
    requester: &BearerToken,
    reviewer: &BearerToken,
    version: &str,
) -> (TimedReviewCreateRequest, ReviewAcceptance, ReviewTaskAsked) {
    let producer = &project.trusted_producers[0];
    let policy = &project.review_policies[0];
    let auth = || CaseworkAuth::new(requester, &producer.profile);
    let staff = || CaseworkAuth::without_profile(reviewer);
    let key = format!("submission-{version}");
    let snapshot = json!({"summary": format!("Application revision {version}")});
    let mut request = review_request_for_subject("application", &key, &producer.issuer);
    request.policy = project.compile_policy(&policy.id).unwrap().binding().into();
    request.subject.source = producer.source_namespaces[0].clone();
    request.subject.version = version.into();
    request.subject.digest = ContentDigest::for_bytes(&serde_json::to_vec(&snapshot).unwrap());
    request.initiator = None;
    request.context = ReviewContext::Submitted { snapshot };
    // The review outlasts the ask but is due before the policy's subject clock.
    let timed = TimedReviewCreateRequest {
        request,
        expires_after_seconds: 3 * 24 * 3600,
    };
    let digest =
        timed_submission_digest(&producer.id, &timed.request.subject.source, &timed).unwrap();
    let accepted = client
        .create_or_recover_timed_review_request(auth(), &key, &timed, &digest)
        .await
        .unwrap()
        .value;
    let receipt = client
        .review_acceptance(auth(), &accepted.accepted)
        .await
        .unwrap()
        .value;
    assert_eq!(receipt.timed_binding().as_ref(), Some(&accepted));

    let claim = || async {
        let page = client
            .review_tasks(staff(), &ReviewStaffingQuery::default())
            .await
            .unwrap()
            .value;
        let [task] = page.items.as_slice() else {
            panic!("expected just the current review task");
        };
        assert_eq!(task.request_id, accepted.accepted.request_id);
        assert_eq!(task.deadline_at, Some(accepted.due_at));
        client
            .claim_review_task(staff(), task.task_id, task.revision, "claim")
            .await
            .unwrap()
            .value
    };
    let first = claim().await;
    let approval = ReviewTaskDecisionRequest {
        decision: DecisionKind::Approve {
            outcome: policy.outcomes[0].id.clone(),
            public_reason: None,
        },
    };
    client
        .decide_review_task(staff(), first.task_id, first.revision, "advance", &approval)
        .await
        .unwrap();
    let held = claim().await;
    let question = ReviewTaskAskRequest {
        text: "Confirm the submitted details.".into(),
        wants: vec![ReviewAskWant::Answer {}],
    };
    let asked = client
        .ask_applicant(staff(), held.task_id, held.revision, "ask", &question)
        .await
        .unwrap()
        .value;
    assert_eq!(asked.task.deadline_at, Some(accepted.due_at));
    (timed, receipt, asked)
}

#[tokio::test]
async fn an_applicant_answer_replays_after_restart_past_the_ask_deadline() {
    use chrono::{SubsecRound, TimeDelta, Utc};

    let idp = MockIdp::start().await;
    let mut project = CaseworkProject::read(
        "casework.yaml",
        include_bytes!("../../../products/casework/examples/applicant-asks/casework.yaml"),
    )
    .unwrap()
    .value;
    project.trusted_producers[0].issuer = idp.issuer();
    let producer = &project.trusted_producers[0];
    let policy = &project.review_policies[0];
    let (app, owner, _, _, _, _, db) = app_with_project(&idp, project.clone()).await;
    db.execute(
        "INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES($1,'review-team',1)",
        &[&policy.stages[0].queue],
    )
    .await
    .unwrap();
    let requester = idp.mint_token(json!({
        "aud": AUDIENCE, "sub": producer.subject, "scope": "casework:request",
        "registry_actor_kind": "service"
    }));
    let bearer = BearerToken::new(requester.clone()).unwrap();
    let auth = || CaseworkAuth::new(&bearer, &producer.profile);
    let reviewer = human_token(&idp, "reviewer", "review");
    let staff = || CaseworkAuth::without_profile(&reviewer);
    let (client, server) = native_review_client(app.clone()).await;
    let (timed, receipt, asked) =
        open_final_review_ask(&client, &project, &bearer, &reviewer, "1").await;
    let id = receipt.accepted.request_id;
    let paused = client.review_clocks(staff(), id).await.unwrap().value;
    let [budget] = paused.as_slice() else {
        panic!("expected one subject clock");
    };
    assert_eq!(budget.state, ReviewClockState::Paused);
    let ask = asked.ask;
    let stage = &policy.stages[usize::from(asked.task.stage_index)];
    let window = stage.asks.unwrap().answer_within.unwrap();
    let due = ask.asked_at + TimeDelta::seconds(window.seconds());
    assert_eq!(ask.due_at, Some(due));
    assert!(due < receipt.due_at.unwrap());
    let answer = ReviewAskAnswer {
        subject: timed.request.subject.clone(),
        answered_at: Utc::now().trunc_subsecs(6),
    };
    assert!(answer.answered_at < due);
    let post = |request_id, ask_id, key: &str, body: &ReviewAskAnswer| {
        Request::post(with_profile(
            review_ask_answer_path(request_id, ask_id),
            &producer.profile,
        ))
        .header("authorization", format!("Bearer {requester}"))
        .header("idempotency-key", key)
        .header(CONTENT_TYPE, "application/json")
        .body(Body::from(serde_json::to_vec(body).unwrap()))
        .unwrap()
    };
    let response = app
        .oneshot(post(id, ask.ask_id, "answer", &answer))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    // The producer loses the reply without reading the committed answer.
    drop(response);
    drop(client);
    server.abort();
    let _ = server.await;
    let store = owner.store().clone().with_audit(CaseworkAudit::capture().0);
    drop(owner);

    // Only the live ask's cutoff moves. The answer, receipts and review deadline stay put.
    let cutoff = Utc::now().trunc_subsecs(6);
    let revision: i64 = db
        .query_one(
            "UPDATE casework_review_asks a SET due_at=$2
             FROM casework_review_requests r
             WHERE a.ask_id=$1 AND a.request_id=r.request_id AND a.state='answered'
               AND a.answered_at < $2 AND $2 < a.due_at
             RETURNING r.revision",
            &[&ask.ask_id, &cutoff],
        )
        .await
        .expect("answer committed before the cutoff")
        .get(0);
    let service = CaseworkService::new(store, project.clone(), []).unwrap();
    assert!(Utc::now() > cutoff);
    assert_eq!(service.process_due_review_clocks(100).await.unwrap(), 0);
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service,
        authenticator: Arc::new(
            CaseworkAuthenticator::new(&project, vec![issuer_verifier("main", &idp, false)])
                .unwrap(),
        ),
        project: Arc::new(project.clone()),
    });

    let (client, server) = native_review_client(app.clone()).await;

    let report = async |request_id, ask_id, key: &str, body: &ReviewAskAnswer| {
        let response = app
            .clone()
            .oneshot(post(request_id, ask_id, key, body))
            .await
            .unwrap();
        (
            response.status(),
            to_bytes(response.into_body(), 8192).await.unwrap(),
        )
    };
    let original = ReviewAsk {
        state: ReviewAskState::Answered,
        answered_at: Some(answer.answered_at),
        ..ask
    };
    let replay = || async {
        let (status, body) = report(id, original.ask_id, "answer", &answer).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            serde_json::from_slice::<ReviewAsk>(&body).unwrap(),
            original
        );
    };
    replay().await;

    // POST replays the original response. GET reads the current ask.
    let (status, _, body) = http_json(
        &app,
        "GET",
        with_profile(review_ask_path(id, original.ask_id), &producer.profile),
        &[("authorization", format!("Bearer {requester}"))],
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let current: ReviewAsk = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        current,
        ReviewAsk {
            due_at: Some(cutoff),
            ..original.clone()
        }
    );

    let changed = ReviewAskAnswer {
        answered_at: answer.answered_at + TimeDelta::microseconds(1),
        ..answer.clone()
    };
    for (key, body, code) in [
        ("answer", &changed, IDEMPOTENCY_KEY_REUSED_PROBLEM),
        ("new-key", &answer, REVIEW_ASK_NOT_OPEN_PROBLEM),
    ] {
        let (status, bytes) = report(id, original.ask_id, key, body).await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(
            serde_json::from_slice::<Value>(&bytes).unwrap()["code"],
            code
        );
    }

    let key = &timed.request.requester_reference;
    let digest = &receipt.accepted.submission_digest;
    let recovered = client
        .lookup_timed_review_acceptance(auth(), key, &timed, digest)
        .await
        .unwrap()
        .value;
    assert_eq!(recovered, receipt);
    let resubmitted = client
        .create_or_recover_timed_review_request(auth(), key, &timed, digest)
        .await
        .unwrap()
        .value;
    assert_eq!(Some(resubmitted), receipt.timed_binding());

    let task = client
        .review_task(staff(), asked.task.task_id)
        .await
        .unwrap()
        .value;
    assert_eq!(task.revision, asked.task.revision + 1);
    assert_eq!(task.marker, Some(ReviewTaskMarker::Answered));
    assert_eq!(task.deadline_at, receipt.due_at);

    let row = db
        .query_one(
            "SELECT r.revision, i.response, e.changed_at,
                    ARRAY(SELECT change FROM casework_review_ask_events
                          WHERE request_id=$1 ORDER BY feed_position) AS feed,
                    ARRAY(SELECT kind FROM casework_review_history WHERE request_id=$1
                          AND kind IN ('ask-answered','clock-resumed') ORDER BY kind) AS history
             FROM casework_review_requests r
             JOIN casework_idempotency i ON i.review_request_id=r.request_id
             JOIN casework_review_ask_events e ON e.request_id=r.request_id
             WHERE r.request_id=$1 AND i.operation='review.ask.answer' AND e.change='answered'",
            &[&id],
        )
        .await
        .expect("one answer receipt and one answer event");
    assert_eq!(row.get::<_, i64>("revision"), revision);
    assert_eq!(row.get::<_, Value>("response"), json!(original));
    assert_eq!(row.get::<_, Vec<String>>("feed"), ["opened", "answered"]);
    assert_eq!(
        row.get::<_, Vec<String>>("history"),
        ["ask-answered", "clock-resumed"]
    );
    let arrived: chrono::DateTime<Utc> = row.get("changed_at");
    let resumed = client.review_clocks(staff(), id).await.unwrap().value;
    assert_eq!(
        resumed,
        [ReviewClockOccurrence {
            state: ReviewClockState::Running,
            due_at: Some(budget.due_at.unwrap() + (arrived - original.asked_at)),
            ..budget.clone()
        }]
    );

    // Replaying the old path cannot answer the next revision, even with the same key.
    let (_, second, next) = open_final_review_ask(&client, &project, &bearer, &reviewer, "2").await;
    let next_id = second.accepted.request_id;
    assert_ne!(next_id, id);
    assert_ne!(next.ask.ask_id, original.ask_id);
    replay().await;
    let revised = ReviewAskAnswer {
        subject: second.accepted.subject,
        answered_at: next.ask.asked_at,
    };
    let stale = ReviewAskAnswer {
        subject: answer.subject.clone(),
        ..revised.clone()
    };
    for (ask_id, body) in [(next.ask.ask_id, &stale), (original.ask_id, &revised)] {
        let (status, bytes) = report(next_id, ask_id, "answer", body).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(bytes.is_empty());
    }
    let waiting = client
        .review_task(staff(), next.task.task_id)
        .await
        .unwrap()
        .value;
    assert_eq!(waiting.revision, next.task.revision);
    assert_eq!(waiting.marker, Some(ReviewTaskMarker::Waiting));
    let (status, bytes) = report(next_id, next.ask.ask_id, "answer", &revised).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<ReviewAsk>(&bytes).unwrap(),
        ReviewAsk {
            state: ReviewAskState::Answered,
            answered_at: Some(revised.answered_at),
            ..next.ask
        }
    );
    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn the_ask_command_and_the_producer_ask_routes_follow_the_contract_over_http() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_project(&idp, asks_http_project(&idp)).await;
    let mut created_request = review_request_for_subject("ask-http", "ask-http-ref", &idp.issuer());
    created_request.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Ask over HTTP"}),
    };
    let (created, task) = create_task(&app, &database, &idp, &created_request).await;
    let request_id = created.request_id;
    let reviewer = reviewer_token(&idp);
    claim_task_over_http(&app, task, &reviewer, "claim-ask-http").await;
    let staff_headers = |key: &str, revision: &str| {
        vec![
            ("authorization", format!("Bearer {reviewer}")),
            ("if-match", format!("\"{revision}\"")),
            ("idempotency-key", key.to_owned()),
        ]
    };
    let ask_body = json!({"text": "Send the signed form.", "wants": [{"kind": "answer"}]});
    let uri = with_profile(format!("/v1/review-tasks/{task}/asks"), "staff");

    // A stale revision is refused before anything changes.
    let (status, _, _) = http_json(
        &app,
        "POST",
        uri.clone(),
        &staff_headers("ask-stale", "1"),
        Some(ask_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED);

    let (status, _, body) = http_json(
        &app,
        "POST",
        uri.clone(),
        &staff_headers("ask-1", "2"),
        Some(ask_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let asked: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(asked["task"]["marker"], "waiting");
    assert_eq!(asked["task"]["revision"], 3);
    assert_eq!(asked["ask"]["state"], "open");
    let ask_id = asked["ask"]["askId"].as_str().unwrap().to_owned();

    // A second open ask is its own problem.
    let (status, _, body) = http_json(
        &app,
        "POST",
        uri.clone(),
        &staff_headers("ask-2", "3"),
        Some(ask_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["code"],
        "review.ask-already-open"
    );

    let producer = vec![("authorization", format!("Bearer {}", token(&idp)))];
    let other = vec![(
        "authorization",
        format!("Bearer {}", alternate_producer_token(&idp)),
    )];
    let (status, _, body) = http_json(
        &app,
        "GET",
        "/v1/review-asks?accessProfile=producer&limit=10".to_owned(),
        &producer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let feed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(feed["items"].as_array().unwrap().len(), 1);
    assert_eq!(feed["items"][0]["askId"], ask_id.as_str());
    let (_, _, body) = http_json(
        &app,
        "GET",
        "/v1/review-asks?accessProfile=producer-alternate".to_owned(),
        &other,
        None,
    )
    .await;
    assert!(serde_json::from_slice::<Value>(&body).unwrap()["items"]
        .as_array()
        .unwrap()
        .is_empty());

    let ask_uri = format!("/v1/review-requests/{request_id}/asks/{ask_id}");
    let (status, _, body) = http_json(
        &app,
        "GET",
        with_profile(&ask_uri, "producer"),
        &producer,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["text"],
        "Send the signed form."
    );
    // Another producer's read is a bare empty 404 with no content type.
    let (status, headers, body) = http_json(
        &app,
        "GET",
        with_profile(&ask_uri, "producer-alternate"),
        &other,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_empty());
    assert!(headers.get(CONTENT_TYPE).is_none());

    let subject = serde_json::to_value(&created_request.subject).unwrap();
    let answered_at = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true);
    let answer_uri = format!("{ask_uri}/answer");
    let answer_headers = |key: &str, mut base: Vec<(&'static str, String)>| {
        base.push(("idempotency-key", key.to_owned()));
        base
    };
    let answer = json!({"subject": subject, "answeredAt": answered_at});

    // The answer carries no text: an extra member is refused.
    let mut with_text = answer.clone();
    with_text["text"] = json!("my answer");
    let (status, _, _) = http_json(
        &app,
        "POST",
        with_profile(&answer_uri, "producer"),
        &answer_headers("answer-text", producer.clone()),
        Some(with_text),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    // Another producer: concealed.
    let (status, headers, body) = http_json(
        &app,
        "POST",
        with_profile(&answer_uri, "producer-alternate"),
        &answer_headers("answer-other", other.clone()),
        Some(answer.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(body.is_empty() && headers.get(CONTENT_TYPE).is_none());

    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(&answer_uri, "producer"),
        &answer_headers("answer-1", producer.clone()),
        Some(answer.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let answered: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(answered["state"], "answered");
    // Compare instants: the wire form may spell the same time differently.
    assert_eq!(
        chrono::DateTime::parse_from_rfc3339(answered["answeredAt"].as_str().unwrap()).unwrap(),
        chrono::DateTime::parse_from_rfc3339(&answered_at).unwrap(),
    );
    // A second answer under another key is the not-open problem.
    let (status, _, body) = http_json(
        &app,
        "POST",
        with_profile(&answer_uri, "producer"),
        &answer_headers("answer-2", producer),
        Some(answer),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(
        serde_json::from_slice::<Value>(&body).unwrap()["code"],
        "review.ask-not-open"
    );

    // The reviewer's task read carries the answered marker.
    let task_json = read_task_json(&app, task, &reviewer).await;
    assert_eq!(task_json["marker"], "answered");
    idp.stop().await;
}

#[tokio::test]
async fn delegated_institutional_reads_carry_neither_asks_nor_markers() {
    let idp = MockIdp::start().await;
    let barrier = Arc::new(DelegatedSourceBarrier::default());
    let mut project = asks_http_project(&idp);
    project.review_policies[0].context = ReviewContextPolicy::CurrentSource {
        provider: "registry".into(),
        contract: context_contract(),
    };
    let (app, _, _, _, _, _, database) =
        app_with_project_options(&idp, project, Some(barrier.clone()), true, None, None).await;
    let (client, server) = native_review_client(app.clone()).await;
    // The subject has a source thread with unread party messages.
    let subject = format!("ask-delegated-{}", Uuid::new_v4().simple());
    SOURCE_THREADS
        .lock()
        .unwrap()
        .insert(subject.clone(), (3, true));
    let created_request = review_request_for_subject(&subject, "ask-delegated-ref", &idp.issuer());
    let (_, task_id) = create_task(&app, &database, &idp, &created_request).await;
    let reviewer = human_token(&idp, "reviewer", "staff");
    let reviewer_source = source_token(&idp);
    let reviewer_auth = || {
        CaseworkAuth::new(&reviewer, "staff").with_source_credential(
            registry_casework_client::HumanSourceCredential::new(
                &reviewer_source,
                "reviewer-source",
            ),
        )
    };
    client
        .claim_review_task(reviewer_auth(), task_id, 1, "claim")
        .await
        .expect("claim");
    let asked = client
        .ask_applicant(
            reviewer_auth(),
            task_id,
            2,
            "ask",
            &registry_casework_client::ReviewTaskAskRequest {
                text: "Send the signed form.".to_owned(),
                wants: vec![registry_casework_client::ReviewAskWant::Answer {}],
            },
        )
        .await
        .expect("ask")
        .value;
    assert_eq!(
        asked.task.marker,
        Some(registry_casework_client::ReviewTaskMarker::Waiting)
    );
    barrier.answers.lock().unwrap().insert(
        asked.ask.ask_id,
        ReviewContextAnswer {
            form_entries: Vec::new(),
            text: Some("source answer excluded from institutional delegation".into()),
            documents: vec![],
            answered_at: asked.ask.asked_at,
        },
    );
    // The reviewer sees the ask, its live answer and the marker.
    let own = client
        .review_task_context(reviewer_auth(), task_id)
        .await
        .expect("reviewer context")
        .value;
    assert_eq!(own.asks.len(), 1);
    assert!(own.asks[0].answer.is_some());
    // The reviewer's own list carries the thread's unread count.
    let own_list = client
        .review_tasks(reviewer_auth(), &ReviewStaffingQuery::default())
        .await
        .expect("reviewer list")
        .value;
    assert_eq!(own_list.items.len(), 1);
    assert_eq!(own_list.items[0].unread_messages, Some(3));
    barrier.release.notify_one();

    let delegated = delegated_staff_read_token(&idp, "reviewer");
    let context = client
        .delegated_review_task_context(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader")
                .with_source_profile("reviewer-source"),
            task_id,
        )
        .await
        .expect("delegated context")
        .value;
    assert!(context.asks.is_empty());
    assert!(!serde_json::to_string(&context)
        .unwrap()
        .contains("source answer excluded"));
    barrier.release.notify_one();
    let list = client
        .delegated_review_tasks(
            DelegatedStaffReadAuth::new(&delegated, "assistant-reader")
                .with_source_profile("reviewer-source"),
            None,
            25,
        )
        .await
        .expect("delegated list")
        .value;
    assert_eq!(list.items.len(), 1);
    assert_eq!(list.items[0].marker, None);
    // The delegated context carries no thread, so the delegated list carries
    // no count of it either.
    assert_eq!(list.items[0].unread_messages, None);
    SOURCE_THREADS.lock().unwrap().remove(&subject);
    server.abort();
    idp.stop().await;
}

#[tokio::test]
async fn ask_creation_conceals_tasks_outside_reviewer_access_across_context_modes() {
    let idp = MockIdp::start().await;
    let outsider = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "outsider-reviewer",
        "registry_principal": "outsider-reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    }));
    let ask_body = json!({"text": "Probe?", "wants": [{"kind": "answer"}]});
    let headers = |key: &str, source_profile: Option<&str>| {
        let mut h = vec![
            ("authorization", format!("Bearer {outsider}")),
            ("if-match", "\"1\"".to_owned()),
            ("idempotency-key", key.to_owned()),
        ];
        if let Some(profile) = source_profile {
            h.push((SOURCE_PROFILE_HEADER, profile.to_owned()));
        }
        h
    };

    // Submitted-context task on another team's queue.
    let (submitted_app, _, _, _, _, _, submitted_db) =
        app_with_project(&idp, asks_http_project(&idp)).await;
    let mut submitted_req =
        review_request_for_subject("ask-conceal-sub", "ask-conceal-sub-ref", &idp.issuer());
    submitted_req.context = ReviewContext::Submitted {
        snapshot: json!({"summary": "Hidden submitted task"}),
    };
    let (_, submitted_task) =
        create_task(&submitted_app, &submitted_db, &idp, &submitted_req).await;
    for (case, target_id, source_profile) in [
        ("submitted-unknown-no-sp", Uuid::new_v4(), None),
        (
            "submitted-unknown-with-sp",
            Uuid::new_v4(),
            Some("reviewer-source"),
        ),
        ("submitted-hidden-no-sp", submitted_task, None),
        (
            "submitted-hidden-with-sp",
            submitted_task,
            Some("reviewer-source"),
        ),
    ] {
        let (status, _, body) = http_json(
            &submitted_app,
            "POST",
            with_profile(format!("/v1/review-tasks/{target_id}/asks"), "staff"),
            &headers(case, source_profile),
            Some(ask_body.clone()),
        )
        .await;
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND, "{case}: {body}");
        assert_eq!(body["code"], "request.not-found", "{case}: {body}");
    }

    // Current-source task on another team's queue.
    let mut current_project = asks_http_project(&idp);
    current_project.review_policies[0].context = ReviewContextPolicy::CurrentSource {
        provider: "registry".into(),
        contract: context_contract(),
    };
    let barrier = Arc::new(DelegatedSourceBarrier::default());
    let (current_app, _, _, _, _, _, current_db) =
        app_with_project_options(&idp, current_project, Some(barrier), false, None, None).await;
    let current_req =
        review_request_for_subject("ask-conceal-cur", "ask-conceal-cur-ref", &idp.issuer());
    let (_, current_task) = create_task(&current_app, &current_db, &idp, &current_req).await;
    for (case, target_id, source_profile) in [
        ("current-unknown-no-sp", Uuid::new_v4(), None),
        (
            "current-unknown-with-sp",
            Uuid::new_v4(),
            Some("reviewer-source"),
        ),
        ("current-hidden-no-sp", current_task, None),
        (
            "current-hidden-with-sp",
            current_task,
            Some("reviewer-source"),
        ),
    ] {
        let (status, _, body) = http_json(
            &current_app,
            "POST",
            with_profile(format!("/v1/review-tasks/{target_id}/asks"), "staff"),
            &headers(case, source_profile),
            Some(ask_body.clone()),
        )
        .await;
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(status, StatusCode::NOT_FOUND, "{case}: {body}");
        assert_eq!(body["code"], "request.not-found", "{case}: {body}");
    }
    idp.stop().await;
}

#[derive(Clone)]
struct RecordingSourceProvider {
    id: &'static str,
    session_profile: Option<&'static str>,
    expected_token: String,
    calls: Arc<std::sync::atomic::AtomicUsize>,
    tokens_seen: Arc<Mutex<Vec<String>>>,
    answers: Arc<Mutex<BTreeMap<Uuid, ReviewContextAnswer>>>,
    fields: BTreeMap<String, Value>,
}

#[async_trait]
impl ReviewContextProvider for RecordingSourceProvider {
    fn provider_id(&self) -> &str {
        self.id
    }
    fn session_read_profile(&self) -> Option<&str> {
        self.session_profile
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        &[
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
        ]
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let token = request.credential.expose().to_owned();
        self.tokens_seen.lock().unwrap().push(token.clone());
        if token != self.expected_token || request.source_profile_id != "reviewer-source" {
            return Err(ReviewContextError::Concealed);
        }
        Ok(HumanDisplayObservation {
            additional_forms: Default::default(),
            messages: None,
            office_unread_messages: None,
            answers: if request.include_answers {
                self.answers.lock().unwrap().clone()
            } else {
                BTreeMap::new()
            },
            identity: request.identity.clone(),
            reviewable: true,
            display_reference: None,
            fields: self.fields.clone(),
        })
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(ServiceStatusObservation {
            identity: identity.clone(),
            reviewable: true,
        })
    }
}

fn session_source_test_authenticator(
    idp: &MockIdp,
    project: &CaseworkProject,
) -> CaseworkAuthenticator {
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    CaseworkAuthenticator::new(
        project,
        vec![CaseworkIssuerVerifier {
            id: "main".into(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_assertion_issuers(BTreeMap::from([(
                    "registry-mcp".to_owned(),
                    vec![idp.issuer()],
                )])),
            keys,
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .unwrap()
}

#[tokio::test]
async fn session_source_routes_use_one_casework_bearer_and_refuse_the_pair() {
    let idp = MockIdp::start().await;
    let (base, service, _, _, _, _, database) = app_with_database(&idp).await;
    let (_, task) = create_task(
        &base,
        &database,
        &idp,
        &review_request("session-source", &idp.issuer()),
    )
    .await;
    let project = project(&idp.issuer());
    let primary = reviewer_token(&idp);
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let provider: Arc<dyn ReviewContextProvider> = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: Some("reviewer-source"),
        expected_token: primary.clone(),
        calls: calls.clone(),
        tokens_seen: Arc::new(Mutex::new(Vec::new())),
        answers: Arc::new(Mutex::new(BTreeMap::new())),
        fields: BTreeMap::from([("summary".into(), json!("Session source summary"))]),
    });
    let authenticator = session_source_test_authenticator(&idp, &project);
    let multiple_audiences = idp.mint_token(json!({
        "aud": [AUDIENCE, "urn:test:another-audience"],
        "sub": "reviewer",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    }));
    assert!(authenticator
        .authenticate(&multiple_audiences, "staff")
        .await
        .is_ok());
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), [provider])
            .unwrap(),
        authenticator: Arc::new(authenticator),
        project: Arc::new(project),
    });
    let before = calls.load(Ordering::SeqCst);
    let refused = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/context"),
                    "staff",
                ))
                .header("authorization", format!("Bearer {multiple_audiences}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        calls.load(Ordering::SeqCst),
        before,
        "the primary token must be checked before the provider reads"
    );
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    let problem: Value =
        serde_json::from_slice(&to_bytes(refused.into_body(), 32 * 1024).await.unwrap()).unwrap();
    assert_eq!(problem["code"], "authentication.refused");

    for path in [
        "/v1/review-tasks".into(),
        format!("/v1/review-tasks/{task}/context"),
    ] {
        let request = || {
            Request::builder()
                .uri(with_profile(&path, "staff"))
                .header("authorization", format!("Bearer {primary}"))
                .header("cookie", "session=ignored")
        };
        let before = calls.load(Ordering::SeqCst);
        let refused = app
            .clone()
            .oneshot(
                request()
                    .header(
                        SOURCE_AUTHORIZATION_HEADER,
                        format!("Bearer {}", source_token_value(&idp)),
                    )
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(refused.status(), StatusCode::BAD_REQUEST, "{path}");
        assert_eq!(calls.load(Ordering::SeqCst), before);
        let admitted = app
            .clone()
            .oneshot(request().body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(admitted.status(), StatusCode::OK, "{path}");
        assert!(calls.load(Ordering::SeqCst) > before, "{path}");
        let body = to_bytes(admitted.into_body(), 32 * 1024).await.unwrap();
        assert!(
            String::from_utf8_lossy(&body).contains(&task.to_string()),
            "{path}"
        );
    }
    claim_task_over_http(&app, task, &primary, "session-source-claim").await;
    idp.stop().await;
}

fn session_breg_export(project: &mut CaseworkProject) -> registry_casework_breg::BregContextExport {
    let policy = project
        .review_policies
        .iter_mut()
        .find(|policy| policy.id == "registry-correction")
        .unwrap();
    let ReviewContextPolicy::CurrentSource { contract, .. } = &mut policy.context else {
        panic!("expected a current-source policy");
    };
    let mut schema = display_schema();
    schema["$id"] = json!("urn:registry:breg:review-context:registry:correct-address:address");
    schema["x-registry-review-context"] = json!({
        "sourceNamespace": "registry", "actionId": "correct-address", "contextId": "address"
    });
    let revision = ContentDigest::for_bytes(
        &registry_platform_canonical_json::canonicalize_json(&schema).unwrap(),
    );
    schema["x-registry-definition-revision"] = json!(revision);
    let schema_bytes = schema.to_string();
    *contract = ReviewContextContract {
        id: schema["$id"].as_str().unwrap().to_owned(),
        revision,
        schema_digest: ContentDigest::for_bytes(schema_bytes.as_bytes()),
    };
    registry_casework_breg::BregContextExport {
        api_version: registry_casework_breg::DESCRIPTION_API_VERSION.into(),
        kind: registry_casework_breg::DESCRIPTION_KIND.into(),
        source_namespace: "registry".into(),
        action_id: "correct-address".into(),
        context_id: "address".into(),
        contract: contract.clone(),
        schema,
        schema_bytes,
    }
}

fn session_breg_provider(
    project: &CaseworkProject,
    export: &registry_casework_breg::BregContextExport,
    base_url: &str,
    read_url: &str,
) -> Arc<dyn ReviewContextProvider> {
    use registry_casework_breg::{build_provider, BregBinding};
    use std::os::unix::fs::PermissionsExt;

    let binding: BregBinding = serde_json::from_value(json!({
        "baseUrl": base_url,
        "humanSourceReads": {
            "mode": "session", "readUrl": read_url,
            "accessProfile": "reviewer-source"
        },
        "statusProfile": "status-reader",
        "tokenEndpoint": format!("{base_url}/token"),
        "clientAssertionAudience": "https://identity.example.test",
        "clientIdRef": "secret:file/client-id",
        "clientAssertionKeyRef": "secret:file/client-key"
    }))
    .unwrap();
    let root = tempfile::tempdir().unwrap();
    for (name, contents) in [
        ("client-id", "status-reader"),
        (
            "client-key",
            registry_platform_testing::fixtures::ED25519_PRIVATE_JWK,
        ),
    ] {
        let file = root.path().join(name);
        std::fs::write(&file, contents).unwrap();
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let secrets =
        SecretResolver::new([SecretProvider::File], root.path().canonicalize().unwrap()).unwrap();
    let provider_id = &project.context_providers[0].id;
    let review_policy_ids = project
        .review_policies
        .iter()
        .filter_map(|policy| match &policy.context {
            ReviewContextPolicy::CurrentSource { provider, .. } if provider == provider_id => {
                Some(policy.id.clone())
            }
            ReviewContextPolicy::Submitted | ReviewContextPolicy::CurrentSource { .. } => None,
        })
        .collect();
    Arc::new(
        build_provider(
            &binding,
            &project.context_providers[0],
            export,
            &secrets,
            Posture::Production,
        )
        .map(|provider| provider.with_review_policy_ids(review_policy_ids))
        .unwrap(),
    )
}

#[tokio::test]
async fn source_projection_warning_changes_no_inbox_response_or_source_read_count() {
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    const TRACE: &str = "00-223344556677889900aabbccddeeff11-0123456789abcdef-01";

    async fn inbox_response(
        app: &axum::Router,
        bearer: &axum::http::HeaderValue,
        path: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(with_profile(path, "staff"))
                    .header("traceparent", TRACE)
                    .header("authorization", bearer.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = to_bytes(response.into_body(), 32 * 1024)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    async fn mount_source_refusal(
        server: &MockServer,
        input: &ReviewCreateRequest,
        readable_context_fields: Value,
        deny_batch: bool,
    ) {
        let reply = |body: Value| {
            ResponseTemplate::new(200)
                .insert_header(
                    "registry-engine-version",
                    registry_platform_buildinfo::DISPLAY_VERSION,
                )
                .insert_header(
                    "traceparent",
                    "00-223344556677889900aabbccddeeff11-0123456789abcdef-01",
                )
                .insert_header("cache-control", "no-store")
                .insert_header("vary", "authorization, accept")
                .set_body_json(body)
        };
        Mock::given(method("GET"))
            .and(path("/source/v1/registry"))
            .and(query_param("accessProfile", "reviewer-source"))
            .respond_with(reply(json!({
                "metadataVersion": "2",
                "id": "registry",
                "version": "1",
                "revision": input.subject.digest,
                "recordTypes": [],
                "operations": [],
                "proposals": {
                    "method": "GET",
                    "path": "/v1/proposals",
                    "accessProfiles": [],
                    "get": {
                        "method": "GET",
                        "path": "/v1/proposals/{proposal_id}",
                        "accessProfiles": []
                    },
                    "actions": [{
                        "actionId": "correct-address",
                        "accessProfile": "reviewer-source",
                        "operations": ["get-review-context"],
                        "readableInputs": [],
                        "readableContextFields": readable_context_fields
                    }]
                }
            })))
            .mount(server)
            .await;
        let batch = if deny_batch {
            ResponseTemplate::new(403)
                .insert_header(
                    "traceparent",
                    "00-223344556677889900aabbccddeeff11-0123456789abcdef-01",
                )
                .insert_header("cache-control", "no-store")
                .set_body_raw(
                    json!({
                        "type": "https://id.registrystack.org/problems/registry-breg/profile/not-authorized",
                        "title": "Forbidden",
                        "status": 403,
                        "detail": "No access profile admits this caller for this request.",
                        "code": "profile.not-authorized",
                        "traceId": "223344556677889900aabbccddeeff11"
                    })
                    .to_string(),
                    "application/problem+json",
                )
        } else {
            reply(json!({
                "items": [{"id": input.subject.id, "status": "concealed"}]
            }))
        };
        Mock::given(method("GET"))
            .and(path("/source/v1/proposals/review-context"))
            .and(query_param("accessProfile", "reviewer-source"))
            .and(query_param("ids", input.subject.id.as_str()))
            .respond_with(batch)
            .mount(server)
            .await;
    }

    fn app_with_provider(
        idp: &MockIdp,
        service: &CaseworkService,
        project: &CaseworkProject,
        provider: Arc<dyn ReviewContextProvider>,
    ) -> axum::Router {
        router(HttpState {
            posture: PostureReport::new(DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            }),
            service: CaseworkService::new(service.store().clone(), project.clone(), [provider])
                .unwrap(),
            authenticator: Arc::new(session_source_test_authenticator(idp, project)),
            project: Arc::new(project.clone()),
        })
    }

    let idp = MockIdp::start().await;
    let mut project = project(&idp.issuer());
    let export = session_breg_export(&mut project);
    let warning_policy_id = "projection-warning-correction";
    project
        .review_policies
        .iter_mut()
        .find(|policy| policy.id == "registry-correction")
        .unwrap()
        .id = warning_policy_id.into();
    for producer in &mut project.trusted_producers {
        for policy in &mut producer.review_policies {
            if policy == "registry-correction" {
                *policy = warning_policy_id.into();
            }
        }
    }
    let (base, service, _, _, _, _, database) = app_with_project(&idp, project.clone()).await;
    let proposal = Uuid::new_v4().to_string();
    let mut input = review_request_for_subject(&proposal, "concealed-inbox-item", &idp.issuer());
    input.policy = PolicySelection::current(warning_policy_id);
    input.subject.subject_type = "proposal".into();
    create_task(&base, &database, &idp, &input).await;

    let service_source = MockServer::start().await;
    let concealed_source = MockServer::start().await;
    mount_source_refusal(&concealed_source, &input, json!(["summary"]), false).await;
    let concealed = app_with_provider(
        &idp,
        &service,
        &project,
        session_breg_provider(
            &project,
            &export,
            &service_source.uri(),
            &format!("{}/source/", concealed_source.uri()),
        ),
    );

    let denied_source = MockServer::start().await;
    mount_source_refusal(&denied_source, &input, json!(["summary"]), true).await;
    let denied = app_with_provider(
        &idp,
        &service,
        &project,
        session_breg_provider(
            &project,
            &export,
            &service_source.uri(),
            &format!("{}/source/", denied_source.uri()),
        ),
    );

    let mismatched_source = MockServer::start().await;
    mount_source_refusal(&mismatched_source, &input, json!([]), false).await;
    let mismatched = app_with_provider(
        &idp,
        &service,
        &project,
        session_breg_provider(
            &project,
            &export,
            &service_source.uri(),
            &format!("{}/source/", mismatched_source.uri()),
        ),
    );

    let reviewer: axum::http::HeaderValue =
        format!("Bearer {}", reviewer_token(&idp)).parse().unwrap();
    let outsider = human_token(&idp, "outsider", "staff").authorization_header_value();
    let concealed_responses = [
        inbox_response(&concealed, &reviewer, "/v1/review-tasks?limit=1").await,
        inbox_response(&concealed, &reviewer, "/v1/review-tasks/next?limit=1").await,
    ];
    let concealed_requests = concealed_source.received_requests().await.unwrap();
    let concealed_paths = concealed_requests
        .iter()
        .map(|request| request.url.path().to_owned())
        .collect::<Vec<_>>();
    assert_eq!(
        concealed_paths,
        [
            "/source/v1/registry",
            "/source/v1/proposals/review-context",
            "/source/v1/registry",
            "/source/v1/proposals/review-context",
        ]
    );

    let denied_responses = [
        inbox_response(&denied, &reviewer, "/v1/review-tasks?limit=1").await,
        inbox_response(&denied, &reviewer, "/v1/review-tasks/next?limit=1").await,
    ];
    let denied_requests = denied_source.received_requests().await.unwrap();
    assert_eq!(
        denied_requests
            .iter()
            .map(|request| request.url.path().to_owned())
            .collect::<Vec<_>>(),
        concealed_paths,
        "per-item concealment and a BReg denial make the same source requests"
    );

    let logs = InboxLogs::default();
    let subscriber = logs.subscriber();
    let mismatched_responses = async {
        [
            inbox_response(&mismatched, &reviewer, "/v1/review-tasks?limit=1").await,
            inbox_response(&mismatched, &reviewer, "/v1/review-tasks/next?limit=1").await,
        ]
    }
    .with_subscriber(subscriber)
    .await;
    let mismatched_requests = mismatched_source.received_requests().await.unwrap();
    assert_eq!(
        mismatched_requests
            .iter()
            .map(|request| request.url.path().to_owned())
            .collect::<Vec<_>>(),
        concealed_paths,
        "projection warnings must not change the source requests"
    );

    let before_unauthorized = concealed_source.received_requests().await.unwrap().len();
    let unauthorized_responses = [
        inbox_response(&concealed, &outsider, "/v1/review-tasks?limit=1").await,
        inbox_response(&concealed, &outsider, "/v1/review-tasks/next?limit=1").await,
    ];
    assert_eq!(
        concealed_source.received_requests().await.unwrap().len(),
        before_unauthorized,
        "work outside the caller's Casework authority must cause no source read"
    );

    assert_eq!(denied_responses, concealed_responses);
    assert_eq!(mismatched_responses, concealed_responses);
    assert_eq!(unauthorized_responses, concealed_responses);
    for (_, headers, _) in &concealed_responses {
        assert_eq!(headers["traceparent"], TRACE);
    }
    assert_eq!(
        concealed_responses[0].2, br#"{"items":[],"status":"complete"}"#,
        "the empty list retains its complete pagination result"
    );
    assert_eq!(concealed_responses[1].2, b"null");

    let warnings = logs
        .entries()
        .into_iter()
        .filter(|entry| {
            entry["fields"]["message"]
                == "A source profile cannot supply all required display fields. Compare the paired display schema with the Action's readableContextFields."
        })
        .collect::<Vec<_>>();
    assert_eq!(warnings.len(), 1, "warn once per policy/profile pair");
    assert_eq!(warnings[0]["level"], "WARN");
    assert_eq!(warnings[0]["fields"]["source_projection_mismatch"], true);
    assert_eq!(warnings[0]["fields"]["review_policy"], warning_policy_id);
    assert_eq!(warnings[0]["fields"]["access_profile"], "reviewer-source");
    assert_eq!(warnings[0]["fields"]["action"], "correct-address");
    assert_eq!(warnings[0]["fields"]["missing_fields"], "summary");
    assert_eq!(warnings[0]["fields"].as_object().unwrap().len(), 6);
    idp.stop().await;
}

#[tokio::test]
async fn session_source_routes_return_marked_door_refusals_to_the_caller() {
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    let idp = MockIdp::start().await;
    let mut project = project(&idp.issuer());
    let export = session_breg_export(&mut project);
    let (base, service, _, _, _, _, database) = app_with_project(&idp, project.clone()).await;
    let mut request = review_request_for_subject(
        &Uuid::new_v4().to_string(),
        "session-door-refusal",
        &idp.issuer(),
    );
    request.subject.subject_type = "proposal".into();
    let (_, task) = create_task(&base, &database, &idp, &request).await;
    let door = MockServer::start().await;
    let direct = MockServer::start().await;
    let provider = session_breg_provider(
        &project,
        &export,
        &direct.uri(),
        &format!("{}/source/", door.uri()),
    );
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), [provider])
            .unwrap(),
        authenticator: Arc::new(session_source_test_authenticator(&idp, &project)),
        project: Arc::new(project),
    });
    let primary = reviewer_token(&idp);
    for (door_status, status, code) in [
        (
            401,
            StatusCode::UNAUTHORIZED,
            "source-authorization.required",
        ),
        (403, StatusCode::SERVICE_UNAVAILABLE, "source.unavailable"),
        (503, StatusCode::SERVICE_UNAVAILABLE, "source.unavailable"),
    ] {
        door.reset().await;
        Mock::given(method("GET"))
            .and(path("/source/v1/registry"))
            .and(query_param("accessProfile", "reviewer-source"))
            .respond_with(
                ResponseTemplate::new(door_status).insert_header("registry-session-answer", "1"),
            )
            .mount(&door)
            .await;
        for route in [
            format!("/v1/review-tasks/{task}/context"),
            format!("/v1/review-tasks/{task}"),
            "/v1/review-tasks".to_owned(),
        ] {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(with_profile(&route, "staff"))
                        .header("authorization", format!("Bearer {primary}"))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                status,
                "{route} after marked {door_status}"
            );
            let problem: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 32 * 1024).await.unwrap())
                    .unwrap();
            assert_eq!(problem["code"], code, "{route} after marked {door_status}");
        }
        assert_eq!(door.received_requests().await.unwrap().len(), 3);
    }
    assert!(direct.received_requests().await.unwrap().is_empty());
    idp.stop().await;
}

#[tokio::test]
async fn a_decision_waits_while_the_register_refuses_the_sign_in_of_casework() {
    use wiremock::{
        matchers::{any, method, path},
        Mock, MockServer, ResponseTemplate,
    };

    const TRACE: &str = "00-223344556677889900aabbccddeeff11-0123456789abcdef-01";
    let idp = MockIdp::start().await;
    let mut project = project(&idp.issuer());
    let export = session_breg_export(&mut project);
    let (base, service, _, _, _, _, database) = app_with_project(&idp, project.clone()).await;
    let mut request = review_request_for_subject(
        &Uuid::new_v4().to_string(),
        "refused-casework-sign-in",
        &idp.issuer(),
    );
    request.subject.subject_type = "proposal".into();
    let (accepted, task) = create_task(&base, &database, &idp, &request).await;
    let door = MockServer::start().await;
    let direct = MockServer::start().await;
    let provider = session_breg_provider(
        &project,
        &export,
        &direct.uri(),
        &format!("{}/source/", door.uri()),
    );
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), [provider])
            .unwrap(),
        authenticator: Arc::new(session_source_test_authenticator(&idp, &project)),
        project: Arc::new(project),
    });

    let reply = |body: Value| {
        ResponseTemplate::new(200)
            .insert_header(
                "registry-engine-version",
                registry_platform_buildinfo::DISPLAY_VERSION,
            )
            .insert_header("traceparent", TRACE)
            .insert_header("cache-control", "no-store")
            .insert_header("vary", "authorization, accept")
            .set_body_json(body)
    };
    let subject = &request.subject;
    let id = subject.id.clone();
    let metadata = |profile: &str, operation: &str, fields: Value| {
        json!({
            "metadataVersion": "2", "id": "registry", "version": "1",
            "revision": subject.digest, "recordTypes": [], "operations": [],
            "proposals": {
                "method": "GET", "path": "/v1/proposals", "accessProfiles": [],
                "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": []},
                "actions": [{
                    "actionId": "correct-address", "accessProfile": profile,
                    "operations": [operation], "readableInputs": [],
                    "readableContextFields": fields
                }]
            }
        })
    };
    let mut document = json!({
        "id": id, "actionId": "correct-address", "actionRevision": subject.digest,
        "submissionVersion": 1, "revision": 1, "effectDigest": subject.digest,
        "subject": {
            "source": subject.source, "subjectType": "proposal", "id": id,
            "version": subject.version, "digest": subject.digest
        },
        "context": {
            "reference": "native-proposal", "contract": export.contract,
            "fields": {"summary": "Correct the address"}
        },
        "reviewable": true
    });
    for (at, body) in [
        (
            "/source/v1/registry".to_owned(),
            metadata("reviewer-source", "get-review-context", json!(["summary"])),
        ),
        (
            format!("/source/v1/proposals/{id}/review-context"),
            document.clone(),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(reply(body))
            .mount(&door)
            .await;
    }
    document["context"]
        .as_object_mut()
        .unwrap()
        .remove("fields");
    // The register admits the reviewer throughout. Only the credential of
    // Casework itself is refused for a while.
    let admit = || async {
        direct.reset().await;
        Mock::given(method("POST"))
            .and(path("/token"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({
                "access_token": "casework-status-token", "token_type": "Bearer", "expires_in": 600
            })))
            .mount(&direct)
            .await;
        for (at, body) in [
            (
                "/v1/registry".to_owned(),
                metadata("status-reader", "get-review-status", json!([])),
            ),
            (
                format!("/v1/proposals/{id}/review-status"),
                document.clone(),
            ),
        ] {
            Mock::given(method("GET"))
                .and(path(at))
                .respond_with(reply(body))
                .mount(&direct)
                .await;
        }
    };
    admit().await;
    let reviewer = reviewer_token(&idp);
    claim_task_over_http(&app, task, &reviewer, "refused-sign-in-claim").await;
    let decision = json!({"decision": {"type": "approve", "outcome": "approved"}});
    let decide =
        || decide_task_over_http(&app, task, &reviewer, "refused-sign-in-decision", &decision);
    direct.reset().await;
    Mock::given(any())
        .respond_with(
            ResponseTemplate::new(401)
                .insert_header("traceparent", TRACE)
                .insert_header("cache-control", "no-store")
                .set_body_raw(
                    json!({
                        "type": "https://id.registrystack.org/problems/registry-breg/authentication/refused",
                        "title": "Unauthorized", "status": 401, "detail": "Sign-in refused.",
                        "code": "authentication.refused",
                        "traceId": "223344556677889900aabbccddeeff11"
                    })
                    .to_string(),
                    "application/problem+json",
                ),
        )
        .mount(&direct)
        .await;
    // Once with the metadata Casework kept, once without it.
    for _ in 0..2 {
        let refused = decide().await;
        assert_eq!(refused.status(), StatusCode::SERVICE_UNAVAILABLE);
        let problem: Value =
            serde_json::from_slice(&to_bytes(refused.into_body(), 32 * 1024).await.unwrap())
                .unwrap();
        assert_eq!(problem["code"], "source.unavailable");
    }
    admit().await;
    assert!(decide().await.status().is_success());
    let result = review_result_over_http(&app, &idp, accepted.request_id).await;
    assert_eq!(result.status, ReviewResultStatus::Approved);
    idp.stop().await;
}

#[tokio::test]
async fn session_mode_serves_every_source_pair_shape_with_one_bearer() {
    use registry_platform_crypto::{
        jws::{parse_compact_jws, JwsLimits},
        SigningAlgorithm,
    };
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    #[derive(serde::Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Shape {
        operation_id: String,
        method: String,
        path: String,
        headers: Vec<String>,
        json_body: bool,
    }
    #[derive(serde::Deserialize)]
    struct Contract {
        shapes: Vec<Shape>,
    }
    let Contract { mut shapes } = serde_json::from_str(include_str!(
        "../../../products/casework/contracts/source-pair-routes.json"
    ))
    .unwrap();
    // The reads see an open task first. After claim, exercise its draft and
    // grant before moving the caseload and transferring the same task.
    shapes.sort_by_key(|shape| match shape.operation_id.as_str() {
        "claimReviewTask" => 1,
        "saveReviewDecisionDraft" => 2,
        "getReviewDecisionDraft" => 3,
        "deleteReviewDecisionDraft" => 4,
        "attachReviewTaskFile"
        | "getReviewTaskFile"
        | "openReviewTaskFile"
        | "openReviewTaskContextFile"
        | "removeReviewTaskFile" => 5,
        "previewReviewTaskTemplates" | "previewReviewClockRecompute" => 5,
        "approveReviewTaskGrant" | "applyReviewClockRecompute" => 6,
        "listReviewTaskGrants" | "previewReviewCaseload" => 7,
        "applyReviewCaseload" => 8,
        "assignReviewTask" => 9,
        "delegateReviewTask" => 10,
        "askApplicant" => 11,
        "decideReviewTask" => 12,
        "listOwnReviewDecisions" => 13,
        _ => 0,
    });

    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let mut project = project(&issuer);
    project.review_policies[0].stages[0].asks = Some(ReviewStageAsksPolicy::default());
    for producer in &mut project.trusted_producers {
        producer.reads_asks = true;
    }
    project.task_templates = vec![serde_json::from_value(json!({
        "id": "summary", "version": "1", "label": "Prepare summary",
        "eligibleTeams": ["review-team"], "eligibleProfiles": ["staff"],
        "source": "registry", "reviewPolicies": ["registry-correction"],
        "agent": {"issuer": issuer, "subject": "summary-agent"},
        "client": "summary-client", "resource": "urn:example:breg",
        "purpose": "prepare-summary", "scopes": ["records:get"],
        "bounds": {"type": "breg", "permissions": [{"collection": "records", "operations": ["get"]}]},
        "subjects": {}, "lifetimeSeconds": 120
    }))
    .unwrap()];
    let export = session_breg_export(&mut project);
    let (base, service, _, _, _, _, database) = app_with_project(&idp, project.clone()).await;
    let template = &project.task_templates[0];
    database
        .execute(
            "INSERT INTO casework_task_templates(template_id,template_version,document,active)
             VALUES($1,$2,$3,true)",
            &[
                &template.id,
                &template.version,
                &serde_json::to_value(template).unwrap(),
            ],
        )
        .await
        .unwrap();
    let proposal = Uuid::new_v4().to_string();
    let mut input = review_request_for_subject(&proposal, "session-shapes", &issuer);
    input.subject.subject_type = "proposal".into();
    let (created, task) = create_task(&base, &database, &idp, &input).await;

    let door = MockServer::start().await;
    let direct = MockServer::start().await;
    let provider = session_breg_provider(
        &project,
        &export,
        &direct.uri(),
        &format!("{}/source/", door.uri()),
    );
    let scalar_path = format!("/source/v1/proposals/{proposal}/review-context");
    let status_path = format!("/v1/proposals/{proposal}/review-status");
    let reply = |document: Value| {
        ResponseTemplate::new(200)
            .insert_header(
                "registry-engine-version",
                registry_platform_buildinfo::DISPLAY_VERSION,
            )
            .insert_header(
                "traceparent",
                "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01",
            )
            .insert_header("cache-control", "no-store")
            .insert_header("vary", "authorization, accept")
            .set_body_json(document)
    };
    let metadata = |profile, operation| {
        json!({
            "metadataVersion": "2", "id": "registry", "version": "1",
            "revision": input.subject.digest, "recordTypes": [], "operations": [],
            "proposals": {
                "method": "GET", "path": "/v1/proposals", "accessProfiles": [],
                "get": {"method": "GET", "path": "/v1/proposals/{proposal_id}", "accessProfiles": []},
                "actions": [{
                    "actionId": "correct-address", "accessProfile": profile,
                    "operations": [operation], "readableInputs": []
                }]
            }
        })
    };
    let mut document = json!({
        "id": proposal, "actionId": "correct-address", "actionRevision": input.subject.digest,
        "submissionVersion": 1, "revision": 1, "effectDigest": input.subject.digest,
        "subject": {
            "source": input.subject.source, "subjectType": input.subject.subject_type,
            "id": input.subject.id, "version": input.subject.version, "digest": input.subject.digest
        },
        "context": {
            "reference": "Proposal review", "contract": export.contract,
            "fields": {"summary": "Review the submitted correction"}
        },
        "reviewable": true
    });
    for (route, response) in [
        (
            "/source/v1/registry",
            metadata("reviewer-source", "get-review-context"),
        ),
        (scalar_path.as_str(), document.clone()),
        (
            "/source/v1/proposals/review-context",
            json!({"items": [{"id": proposal, "status": "visible", "context": document}]}),
        ),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(query_param("accessProfile", "reviewer-source"))
            .respond_with(reply(response))
            .mount(&door)
            .await;
    }
    Mock::given(method("POST"))
        .and(path("/token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "access_token": "fixture-service-bearer", "token_type": "Bearer", "expires_in": 300
        })))
        .mount(&direct)
        .await;
    document["context"]
        .as_object_mut()
        .unwrap()
        .remove("fields");
    for (route, response) in [
        (
            "/v1/registry".to_owned(),
            metadata("status-reader", "get-review-status"),
        ),
        (status_path.clone(), document),
    ] {
        Mock::given(method("GET"))
            .and(path(route))
            .and(query_param("accessProfile", "status-reader"))
            .respond_with(reply(response))
            .mount(&direct)
            .await;
    }

    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), [provider])
            .unwrap()
            .with_task_authority_for_test()
            .unwrap(),
        authenticator: Arc::new(session_source_test_authenticator(&idp, &project)),
        project: Arc::new(project),
    });
    let mut caseload_preview = Value::Null;
    let mut clock_preview = Value::Null;
    let mut observed_reads = std::collections::BTreeSet::new();
    let mut observed_count = 0;
    for shape in shapes {
        let operation = shape.operation_id.as_str();
        let (principal, profile) = match operation {
            "applyReviewCaseload"
            | "previewReviewCaseload"
            | "assignReviewTask"
            | "listSupervisoryReviewTasks" => ("supervisor", "supervisor"),
            "applyReviewClockRecompute" | "previewReviewClockRecompute" => {
                ("administrator", "administrator")
            }
            "askApplicant" | "decideReviewTask" | "listOwnReviewDecisions" => {
                ("colleague", "staff")
            }
            _ => ("reviewer", "staff"),
        };
        let reviewer = json!({"issuer": issuer, "subject": "reviewer"});
        let colleague = json!({"issuer": issuer, "subject": "colleague"});
        let body = match operation {
            "previewReviewCaseload" => Some(json!({
                "from": reviewer, "to": colleague, "queue": "review", "reason": "Shift change"
            })),
            "applyReviewCaseload" => Some(json!({"previewId": caseload_preview})),
            "previewReviewClockRecompute" => Some(json!({"taskIds": [task]})),
            "applyReviewClockRecompute" => Some(json!({"previewId": clock_preview})),
            "addReviewNote" => Some(json!({"audience": "reviewers", "note": "Checked"})),
            "saveReviewDecisionDraft" => Some(json!({"body": {"note": "Checked"}})),
            "approveReviewTaskGrant" => {
                Some(json!({"templateId": "summary", "templateVersion": "1"}))
            }
            "assignReviewTask" => Some(json!({"assignee": reviewer})),
            "delegateReviewTask" => Some(json!({"delegate": colleague})),
            "askApplicant" => {
                Some(json!({"text": "Please confirm.", "wants": [{"kind": "answer"}]}))
            }
            "decideReviewTask" => {
                Some(json!({"decision": {"type": "approve", "outcome": "approved"}}))
            }
            "attachReviewTaskFile" => Some(json!({})),
            _ => shape.json_body.then(|| json!({})),
        };
        assert_eq!(
            body.is_some(),
            shape.json_body || operation == "attachReviewTaskFile",
            "{operation}"
        );
        let route = shape
            .path
            .replace("{requestId}", &created.request_id.to_string())
            .replace("{taskId}", &task.to_string());
        let bearer = human_token(&idp, principal, profile).authorization_header_value();
        let mut headers = vec![
            ("authorization", bearer.to_str().unwrap().to_owned()),
            (ACCESS_PROFILE_QUERY_PARAM, profile.to_owned()),
        ];
        if operation == "attachReviewTaskFile" {
            // An HTTP client sends the length itself; this call has no client.
            headers.push(("content-length", "2".into()));
        }
        for header in &shape.headers {
            match header.as_str() {
                "traceparent" => headers.push((
                    "traceparent",
                    "00-0123456789abcdef0123456789abcdef-0123456789abcdef-01".into(),
                )),
                "idempotency-key" => headers.push(("idempotency-key", operation.to_owned())),
                "registry-content-digest" => headers.push((
                    "registry-content-digest",
                    ContentDigest::for_bytes(b"{}").as_str().to_owned(),
                )),
                FILE_FIELD_HEADER => headers.push((FILE_FIELD_HEADER, "report".into())),
                FILE_INDEX_HEADER => headers.push((FILE_INDEX_HEADER, "0".into())),
                FILE_VERSION_HEADER => {
                    headers.push((FILE_VERSION_HEADER, Uuid::new_v4().to_string()))
                }
                "if-match" => {
                    let revision: i64 = database
                        .query_one(
                            "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
                            &[&task],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    headers.push(("if-match", format!("\"{revision}\"")));
                }
                header => panic!("missing fixture for {operation}'s {header}"),
            }
        }
        let (status, response) =
            pair_call(&app, &shape.method, &route, &headers, body.as_ref()).await;
        // The policy has no named file slot. Removing the legacy single
        // file without a selector is still an idempotent no-op.
        match operation {
            "removeReviewTaskFile" => {
                assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
                assert_eq!(response["code"], "review.file-not-accepted");
                headers.retain(|(name, _)| !matches!(*name, FILE_FIELD_HEADER | FILE_INDEX_HEADER));
                let (status, _) = pair_call(&app, &shape.method, &route, &headers, None).await;
                assert!(
                    status.is_success(),
                    "{operation} without selector: {status}"
                );
            }
            "attachReviewTaskFile" => {
                assert_eq!(response["code"], "review.file-not-accepted", "{operation}")
            }
            "getReviewTaskFile" | "openReviewTaskFile" | "openReviewTaskContextFile" => {
                assert_eq!(response["code"], "request.not-found", "{operation}")
            }
            _ => assert!(status.is_success(), "{operation}: {status} {response}"),
        }
        match operation {
            "previewReviewCaseload" => caseload_preview = response["previewId"].clone(),
            "previewReviewClockRecompute" => clock_preview = response["previewId"].clone(),
            _ => {}
        }
        let recorded = door.received_requests().await.unwrap();
        for read in &recorded[observed_count..] {
            assert_eq!(read.method.as_str(), "GET", "{operation}");
            let mut authorization = read.headers.get_all("authorization").iter();
            assert!(
                matches!((authorization.next(), authorization.next()), (Some(value), None) if value == bearer),
                "{operation} must forward exactly one Casework bearer"
            );
            for header in [
                SOURCE_AUTHORIZATION_HEADER,
                SOURCE_PROFILE_HEADER,
                FILE_FIELD_HEADER,
                FILE_INDEX_HEADER,
                FILE_VERSION_HEADER,
                "cookie",
                "registry-call-pass",
            ] {
                assert!(
                    !read.headers.contains_key(header),
                    "{operation} forwarded {header}"
                );
            }
            assert!(
                read.url
                    .query()
                    .is_some_and(|query| query.split('&').all(|pair| pair.contains('='))),
                "{operation} must send key-value query pairs"
            );
            let pairs = read.url.query_pairs().collect::<Vec<_>>();
            let query = pairs
                .iter()
                .map(|(key, value)| (key.as_ref(), value.as_ref()))
                .collect::<std::collections::BTreeSet<_>>();
            assert_eq!(
                query.len(),
                pairs.len(),
                "{operation} sent a duplicate query pair"
            );
            let profile = ("accessProfile", "reviewer-source");
            assert!(
                query.contains(&profile),
                "{operation} must send the configured profile"
            );
            let path = read.url.path();
            match path {
                "/source/v1/registry" => assert_eq!(
                    query.len(),
                    1,
                    "{operation} sent an extra registry query parameter"
                ),
                "/source/v1/proposals/review-context" => assert!(
                    query.len() == 2 && query.contains(&("ids", proposal.as_str())),
                    "{operation} must send only the profile and proposal IDs for a batch"
                ),
                path if path == scalar_path => assert!(
                    query.iter().all(|pair| matches!(
                        pair,
                        ("accessProfile", "reviewer-source") | ("include", "answers" | "messages")
                    )),
                    "{operation} sent an unsupported single-context query parameter"
                ),
                _ => panic!("{operation} requested an unexpected review source path"),
            }
            observed_reads.insert(path.to_owned());
        }
        observed_count = recorded.len();
    }
    assert_eq!(
        observed_reads,
        [
            "/source/v1/registry".into(),
            scalar_path,
            "/source/v1/proposals/review-context".into()
        ]
        .into()
    );
    let direct_requests = direct.received_requests().await.unwrap();
    let (_, assertion_key) = registry_platform_testing::fixtures::ed25519_pair();
    let mut observed_direct = std::collections::BTreeSet::new();
    for request in &direct_requests {
        let method = request.method.as_str();
        let path = request.url.path();
        let mut authorization = request.headers.get_all("authorization").iter();
        match (method, path) {
            ("POST", "/token") => {
                assert!(
                    authorization.next().is_none(),
                    "the token exchange uses a client assertion"
                );
                let body = std::str::from_utf8(&request.body).unwrap();
                let fields = body.split('&').collect::<Vec<_>>();
                assert_eq!(fields.len(), 4);
                assert!(fields.contains(&"grant_type=client_credentials"));
                assert!(fields.contains(&"client_id=status-reader"));
                assert!(fields.contains(
                    &"client_assertion_type=urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer"
                ));
                let assertion = body
                    .split('&')
                    .find_map(|field| field.strip_prefix("client_assertion="))
                    .expect("the status reader sends a client assertion");
                let jws = parse_compact_jws(assertion, &JwsLimits::default())
                    .expect("the token request carries a compact assertion");
                let payload = jws
                    .verify(&assertion_key, &[SigningAlgorithm::EdDsa])
                    .expect("the assertion is signed by the status reader's key");
                let claims: Value = serde_json::from_slice(payload).expect("assertion claims");
                assert!(
                    claims["iss"] == "status-reader"
                        && claims["sub"] == "status-reader"
                        && claims["aud"] == "https://identity.example.test",
                    "the assertion binds the status reader to the token endpoint's audience"
                );
            }
            ("GET", path) if path == "/v1/registry" || path == status_path => {
                assert!(
                    matches!((authorization.next(), authorization.next()), (Some(value), None) if value == "Bearer fixture-service-bearer"),
                    "direct reads must carry exactly one service bearer"
                );
            }
            _ => panic!("unexpected direct BReg request {method} {path}"),
        }
        observed_direct.insert((method, path));
    }
    assert_eq!(
        observed_direct,
        [
            ("POST", "/token"),
            ("GET", "/v1/registry"),
            ("GET", status_path.as_str())
        ]
        .into()
    );
    idp.stop().await;
}

#[tokio::test]
async fn mixed_source_modes_refuse_a_pair_only_for_the_session_target() {
    let idp = MockIdp::start().await;
    let issuer = idp.issuer();
    let mut project = project(&issuer);
    let mut pair_binding = project.context_providers[0].clone();
    pair_binding.id = "paired-registry".into();
    pair_binding.deployment_ref = "paired-registry".into();
    project.context_providers.push(pair_binding);
    let mut pair_policy = project.review_policies[0].clone();
    pair_policy.id = "paired-correction".into();
    pair_policy.context = ReviewContextPolicy::CurrentSource {
        provider: "paired-registry".into(),
        contract: context_contract(),
    };
    project.review_policies.push(pair_policy);
    project.trusted_producers[0]
        .review_policies
        .push("paired-correction".into());
    let (_, service, _, _, _, _, database) = app_with_project(&idp, project.clone()).await;

    let primary = reviewer_token(&idp);
    let source = source_token_value(&idp);
    let session = RecordingSourceProvider {
        id: "registry",
        session_profile: Some("reviewer-source"),
        expected_token: primary.clone(),
        calls: Default::default(),
        tokens_seen: Default::default(),
        answers: Default::default(),
        fields: BTreeMap::from([("summary".into(), json!("Session source"))]),
    };
    let pair = RecordingSourceProvider {
        id: "paired-registry",
        session_profile: None,
        expected_token: source.clone(),
        calls: Default::default(),
        tokens_seen: Default::default(),
        answers: Default::default(),
        fields: BTreeMap::from([("summary".into(), json!("Paired source"))]),
    };
    let providers: [Arc<dyn ReviewContextProvider>; 2] =
        [Arc::new(session.clone()), Arc::new(pair.clone())];
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: CaseworkService::new(service.store().clone(), project.clone(), providers).unwrap(),
        authenticator: Arc::new(
            session_source_test_authenticator(&idp, &project).with_human_source_audiences(
                BTreeMap::from([("paired-registry".into(), TEST_SOURCE_AUDIENCE.into())]),
            ),
        ),
        project: Arc::new(project.clone()),
    });

    let session_input = review_request_for_subject("session-item", "session-item", &issuer);
    let (_, session_task) = create_task(&app, &database, &idp, &session_input).await;
    let mut pair_input = review_request_for_subject("paired-item", "paired-item", &issuer);
    pair_input.policy = project
        .compile_policy("paired-correction")
        .unwrap()
        .binding()
        .into();
    let (_, pair_task) = create_task(&app, &database, &idp, &pair_input).await;

    claim_task_over_http(&app, session_task, &primary, "claim-session").await;
    let decision = decide_task_over_http(
        &app,
        session_task,
        &primary,
        "decide-session",
        &json!({"decision": {"type": "approve", "outcome": "approved"}}),
    )
    .await;
    assert_eq!(decision.status(), StatusCode::NO_CONTENT);

    let session_path = format!("/v1/review-tasks/{session_task}");
    let primary_headers = [
        ("authorization", format!("Bearer {primary}")),
        (ACCESS_PROFILE_QUERY_PARAM, "staff".into()),
    ];
    let (status, body) = pair_call(&app, "GET", &session_path, &primary_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["state"], "decided");

    let mut paired_headers = primary_headers.to_vec();
    paired_headers.push((SOURCE_AUTHORIZATION_HEADER, format!("Bearer {source}")));
    paired_headers.push((SOURCE_PROFILE_HEADER, "reviewer-source".into()));
    let before = session.calls.load(Ordering::SeqCst);
    let (status, body) = pair_call(&app, "GET", &session_path, &paired_headers, None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "request.invalid");
    assert_eq!(session.calls.load(Ordering::SeqCst), before);

    let pair_path = format!("/v1/review-tasks/{pair_task}/context");
    let (status, body) = pair_call(&app, "GET", &pair_path, &paired_headers, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(matches!(pair.tokens_seen.lock().unwrap().as_slice(), [seen] if seen == &source));
    idp.stop().await;
}

#[tokio::test]
async fn current_source_targets_without_source_token_refuse_before_io_in_both_postures() {
    const SOURCE_AUDIENCE: &str = "urn:test:breg-two-token-required";
    const TRACE: &str = "00-11223344556677889900aabbccddeeff-0123456789abcdef-01";
    let idp = MockIdp::start().await;
    let (legacy, service, _, _, _, _, database) = app_with_database(&idp).await;
    // Source-only project so every collection page (even when empty) requires a source token.
    let mut source_only_project = project(&idp.issuer());
    source_only_project
        .review_policies
        .retain(|p| matches!(p.context, ReviewContextPolicy::CurrentSource { .. }));
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tokens_seen = Arc::new(Mutex::new(Vec::new()));
    let staff_primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-staff",
        "client_id": "casework-client",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let staff_source_text = idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "human-staff",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }));
    let staff_source = BearerToken::new(staff_source_text.clone()).unwrap();
    let supervisor_primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-supervisor",
        "client_id": "casework-client",
        "registry_principal": "supervisor",
        "scope": "casework:supervisor",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let admin_primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-admin",
        "client_id": "casework-client",
        "registry_principal": "administrator",
        "scope": "casework:administrator",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let provider = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: None,
        expected_token: staff_source_text,
        calls: calls.clone(),
        tokens_seen: tokens_seen.clone(),
        answers: Arc::new(Mutex::new(BTreeMap::new())),
        fields: BTreeMap::from([("summary".into(), json!("Live source summary"))]),
    });
    let build_app = |posture: Posture, proj: CaseworkProject| {
        let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let authenticator = CaseworkAuthenticator::new(
            &proj,
            vec![CaseworkIssuerVerifier {
                id: "main".to_owned(),
                verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                    .with_allowed_clients(vec!["casework-client".into()]),
                keys,
                declared: DeclaredKinds::None,
                access_profiles: None,
            }],
        )
        .unwrap()
        .with_human_source_audiences(BTreeMap::from([(
            "registry".into(),
            SOURCE_AUDIENCE.into(),
        )]));
        let svc = CaseworkService::new(
            service.store().clone(),
            proj.clone(),
            [provider.clone() as Arc<dyn ReviewContextProvider>],
        )
        .unwrap();
        router(HttpState {
            posture: PostureReport::new(DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            }),
            service: svc,
            authenticator: Arc::new(authenticator),
            project: Arc::new(proj),
        })
    };

    // 1) Empty collections must refuse before I/O in both postures.
    for posture in [Posture::Production, Posture::Development] {
        let app = build_app(posture, source_only_project.clone());
        let collection_routes: Vec<(&str, &str, &BearerToken, &str)> = vec![
            ("GET", "/v1/review-tasks", &staff_primary, "staff"),
            ("GET", "/v1/review-tasks/next", &staff_primary, "staff"),
            ("GET", "/v1/review-tasks/holdings", &staff_primary, "staff"),
            (
                "GET",
                "/v1/review-tasks/own-decisions",
                &staff_primary,
                "staff",
            ),
            (
                "GET",
                "/v1/review-tasks/supervision",
                &supervisor_primary,
                "supervisor",
            ),
            (
                "POST",
                "/v1/directory/clocks/recompute/preview",
                &admin_primary,
                "administrator",
            ),
            (
                "POST",
                "/v1/directory/clocks/recompute/apply",
                &admin_primary,
                "administrator",
            ),
            (
                "POST",
                "/v1/directory/caseload/preview",
                &supervisor_primary,
                "supervisor",
            ),
            (
                "POST",
                "/v1/directory/caseload/apply",
                &supervisor_primary,
                "supervisor",
            ),
        ];
        for (method, path, token, profile) in collection_routes {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .method(method)
                        .uri(with_profile(path, profile))
                        .header("traceparent", TRACE)
                        .header("authorization", token.authorization_header_value())
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{posture:?} empty {method} {path} must refuse with 401"
            );
            assert_eq!(
                response
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer"),
                "{posture:?} {method} {path}"
            );
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 32768).await.unwrap())
                    .unwrap();
            assert_eq!(
                body["code"], "source-authorization.required",
                "{posture:?} {method} {path}: {body}"
            );
            if posture == Posture::Development {
                assert_eq!(
                    body["failedCheck"], "credential-missing",
                    "{method} {path}: {body}"
                );
            } else {
                assert!(body.get("failedCheck").is_none());
            }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 0);
    }

    // 2) Create a current-source task and a submitted-context task, grant staff + supervisor memberships.
    let (created, task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request("all-26-targets", &idp.issuer()),
    )
    .await;
    let (_, submitted_task) =
        create_answer_task(&legacy, &database, &idp, "submitted-no-source-token").await;
    database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) \
             VALUES('review-team',$1,'supervisor','supervisor') ON CONFLICT DO NOTHING",
            &[&idp.issuer()],
        )
        .await
        .unwrap();

    let issuer = idp.issuer();
    type SingleTargetCase<'a> = (
        &'a str,
        String,
        &'a BearerToken,
        &'a str,
        Vec<(&'a str, &'a str)>,
        Option<Value>,
    );
    let single_targets: Vec<SingleTargetCase<'_>> = vec![
        (
            "GET",
            format!("/v1/review-tasks/{task}"),
            &staff_primary,
            "staff",
            vec![],
            None,
        ),
        (
            "GET",
            format!("/v1/review-tasks/{task}/context"),
            &staff_primary,
            "staff",
            vec![],
            None,
        ),
        (
            "GET",
            format!("/v1/review-tasks/{task}/draft"),
            &staff_primary,
            "staff",
            vec![],
            None,
        ),
        (
            "PUT",
            format!("/v1/review-tasks/{task}/draft"),
            &staff_primary,
            "staff",
            vec![
                ("if-match", "\"1\""),
                ("idempotency-key", "no-src-save-draft"),
            ],
            Some(json!({"body": {"note": "draft"}})),
        ),
        (
            "DELETE",
            format!("/v1/review-tasks/{task}/draft"),
            &staff_primary,
            "staff",
            vec![
                ("if-match", "\"1\""),
                ("idempotency-key", "no-src-del-draft"),
            ],
            None,
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/claim"),
            &staff_primary,
            "staff",
            vec![("if-match", "\"1\""), ("idempotency-key", "no-src-claim")],
            None,
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/assign"),
            &supervisor_primary,
            "supervisor",
            vec![("if-match", "\"1\""), ("idempotency-key", "no-src-assign")],
            Some(json!({"assignee": {"issuer": issuer, "subject": "reviewer"}})),
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/delegate"),
            &staff_primary,
            "staff",
            vec![
                ("if-match", "\"1\""),
                ("idempotency-key", "no-src-delegate"),
            ],
            Some(json!({"delegate": {"issuer": issuer, "subject": "reviewer"}})),
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/decisions"),
            &staff_primary,
            "staff",
            vec![("if-match", "\"1\""), ("idempotency-key", "no-src-decide")],
            Some(json!({"decision": {"type": "approve", "outcome": "approved"}})),
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/asks"),
            &staff_primary,
            "staff",
            vec![("if-match", "\"1\""), ("idempotency-key", "no-src-ask")],
            Some(json!({"text": "Clarify", "wants": [{"kind": "answer"}]})),
        ),
        (
            "GET",
            format!("/v1/review-requests/{}/history", created.request_id),
            &staff_primary,
            "staff",
            vec![],
            None,
        ),
        (
            "GET",
            format!("/v1/review-requests/{}/clocks", created.request_id),
            &staff_primary,
            "staff",
            vec![],
            None,
        ),
        (
            "POST",
            format!("/v1/review-requests/{}/notes", created.request_id),
            &staff_primary,
            "staff",
            vec![("idempotency-key", "no-src-note")],
            Some(json!({"note": "note", "audience": "reviewers"})),
        ),
    ];

    for posture in [Posture::Production, Posture::Development] {
        let app = build_app(posture, project(&idp.issuer()));
        for (method, path, token, profile, extra_headers, body) in &single_targets {
            let mut builder = Request::builder()
                .method(*method)
                .uri(with_profile(path.as_str(), profile))
                .header("traceparent", TRACE)
                .header("authorization", token.authorization_header_value());
            for (name, val) in extra_headers {
                builder = builder.header(*name, *val);
            }
            let payload = match body {
                Some(json_body) => {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                    Body::from(serde_json::to_vec(json_body).unwrap())
                }
                None => Body::empty(),
            };
            let response = app
                .clone()
                .oneshot(builder.body(payload).unwrap())
                .await
                .unwrap();
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{posture:?} {method} {path} must refuse with 401 before I/O"
            );
            assert_eq!(
                response
                    .headers()
                    .get("www-authenticate")
                    .and_then(|v| v.to_str().ok()),
                Some("Bearer"),
            );
            let body: Value =
                serde_json::from_slice(&to_bytes(response.into_body(), 32768).await.unwrap())
                    .unwrap();
            assert_eq!(
                body["code"], "source-authorization.required",
                "{posture:?} {method} {path}: {body}"
            );
            if posture == Posture::Development {
                assert_eq!(
                    body["failedCheck"], "credential-missing",
                    "{method} {path}: {body}"
                );
            } else {
                assert!(body.get("failedCheck").is_none());
            }
        }
        // Condition 2: sending Registry-Source-Authorization without Registry-Source-Profile
        // still returns 400 source-profile.required.
        let missing_profile = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile(
                        format!("/v1/review-tasks/{task}/context"),
                        "staff",
                    ))
                    .header("authorization", staff_primary.authorization_header_value())
                    .header(
                        SOURCE_AUTHORIZATION_HEADER,
                        staff_source.authorization_header_value(),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(missing_profile.status(), StatusCode::BAD_REQUEST);
        let missing_profile_body: Value =
            serde_json::from_slice(&to_bytes(missing_profile.into_body(), 32768).await.unwrap())
                .unwrap();
        assert_eq!(missing_profile_body["code"], "source-profile.required");

        // Submitted-context target needs no source token.
        let submitted_ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile(
                        format!("/v1/review-tasks/{submitted_task}/context"),
                        "staff",
                    ))
                    .header("authorization", staff_primary.authorization_header_value())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(submitted_ok.status(), StatusCode::OK);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    idp.stop().await;
}

#[tokio::test]
async fn missing_source_token_conceals_unknown_and_invisible_targets_byte_identically_in_development(
) {
    const SOURCE_AUDIENCE: &str = "urn:test:breg-conceal";
    const TRACE: &str = "00-abcdef0123456789abcdef0123456789-0123456789abcdef-01";
    let idp = MockIdp::start().await;
    let (legacy, service, _, _, _, _, database) = app_with_database(&idp).await;
    let mut proj = project(&idp.issuer());
    proj.access_profiles
        .push(profile("junior-staff", CaseworkActsAs::Staff));
    proj.teams[0].member_profiles.push("junior-staff".into());
    let (created, task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request_for_subject(
            "conceal-missing-source-active",
            "conceal-missing-source",
            &idp.issuer(),
        ),
    )
    .await;
    // Also create a settled current-source task (approved and terminal) to verify
    // supervisor concealment on POST /assign for non-reviewing tasks.
    let (_settled_created, settled_task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request_for_subject(
            "conceal-settled-source-id",
            "conceal-settled-source",
            &idp.issuer(),
        ),
    )
    .await;
    database
        .execute(
            "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) \
             VALUES \
               ('review-team',$1,'junior','staff'), \
               ('review-team',$1,'supervisor','supervisor') \
             ON CONFLICT DO NOTHING",
            &[&idp.issuer()],
        )
        .await
        .unwrap();
    let mint = |sub: &str, principal: &str, scope: &str, aud: &str| {
        BearerToken::new(idp.mint_token(json!({
            "aud": aud,
            "sub": sub,
            "client_id": if aud == AUDIENCE { "casework-client" } else { "source-client" },
            "registry_principal": principal,
            "scope": scope,
            "registry_actor_kind": "human"
        })))
        .unwrap()
    };
    let staff_primary = mint("human-reviewer", "reviewer", "casework:staff", AUDIENCE);
    let staff_source_text = idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "human-reviewer",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }));
    let staff_source = BearerToken::new(staff_source_text.clone()).unwrap();
    let outsider = mint("human-outsider", "outsider", "casework:staff", AUDIENCE);
    let outsider_source = mint("human-outsider", "outsider", "source:read", SOURCE_AUDIENCE);
    let outsider_wrong_aud = mint(
        "human-outsider",
        "outsider",
        "source:read",
        "urn:test:other",
    );
    let outsider_wrong_sub = mint("human-other", "outsider", "source:read", SOURCE_AUDIENCE);
    let junior = mint("human-junior", "junior", "casework:junior-staff", AUDIENCE);
    let junior_source = mint("human-junior", "junior", "source:read", SOURCE_AUDIENCE);
    let supervisor = mint(
        "human-supervisor",
        "supervisor",
        "casework:supervisor",
        AUDIENCE,
    );
    let supervisor_source = mint(
        "human-supervisor",
        "supervisor",
        "source:read",
        SOURCE_AUDIENCE,
    );
    let admin = mint(
        "human-admin",
        "administrator",
        "casework:administrator",
        AUDIENCE,
    );
    let admin_source = mint(
        "human-admin",
        "administrator",
        "source:read",
        SOURCE_AUDIENCE,
    );

    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let provider = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: None,
        expected_token: staff_source_text,
        calls: calls.clone(),
        tokens_seen: Arc::new(Mutex::new(Vec::new())),
        answers: Arc::new(Mutex::new(BTreeMap::new())),
        fields: BTreeMap::from([("summary".into(), json!("Authorized view"))]),
    });
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = CaseworkAuthenticator::new(
        &proj,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_allowed_clients(vec!["casework-client".into()]),
            keys,
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .unwrap()
    .with_human_source_audiences(BTreeMap::from([(
        "registry".into(),
        SOURCE_AUDIENCE.into(),
    )]));
    let svc = CaseworkService::new(
        service.store().clone(),
        proj.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        }),
        service: svc,
        authenticator: Arc::new(authenticator),
        project: Arc::new(proj),
    });

    // Claim and approve `settled_task` so it becomes terminal.
    let claim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{settled_task}/claim"),
                    "staff",
                ))
                .header("authorization", staff_primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    staff_source.authorization_header_value(),
                )
                .header("if-match", "\"1\"")
                .header("idempotency-key", "conceal-settle-claim")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let decide = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{settled_task}/decisions"),
                    "staff",
                ))
                .header("authorization", staff_primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    staff_source.authorization_header_value(),
                )
                .header("if-match", "\"2\"")
                .header("idempotency-key", "conceal-settle-decide")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {"type": "approve", "outcome": "approved"}
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decide.status(), StatusCode::NO_CONTENT);

    let baseline_calls = calls.load(Ordering::SeqCst);
    let issuer = idp.issuer();
    let send = |method: &str,
                path: &str,
                primary: &BearerToken,
                profile: &str,
                source: Option<&BearerToken>,
                extra_headers: &[(&str, &str)],
                body: &Option<Value>| {
        let app = app.clone();
        let method = method.to_owned();
        let path = path.to_owned();
        let primary = primary.authorization_header_value();
        let profile = profile.to_owned();
        let source = source.map(BearerToken::authorization_header_value);
        let extra_headers: Vec<(String, String)> = extra_headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect();
        let body = body.clone();
        async move {
            let mut builder = Request::builder()
                .method(method.as_str())
                .uri(with_profile(path.as_str(), &profile))
                .header("traceparent", TRACE)
                .header("authorization", primary);
            if let Some(source) = source {
                builder = builder
                    .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                    .header(SOURCE_AUTHORIZATION_HEADER, source);
            }
            for (name, val) in &extra_headers {
                builder = builder.header(name.as_str(), val.as_str());
            }
            let payload = match body {
                Some(json_body) => {
                    builder = builder.header(CONTENT_TYPE, "application/json");
                    Body::from(serde_json::to_vec(&json_body).unwrap())
                }
                None => Body::empty(),
            };
            let response = app.oneshot(builder.body(payload).unwrap()).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), 32768).await.unwrap();
            (status, bytes)
        }
    };

    type RoutePairCase<'a> = (
        &'a str,
        String,
        String,
        Vec<(&'a str, &'a str)>,
        Option<Value>,
    );
    let all_16_routes = |target_task: Uuid, target_request: Uuid| -> Vec<RoutePairCase<'_>> {
        vec![
            (
                "GET",
                format!("/v1/review-tasks/{target_task}"),
                format!("/v1/review-tasks/{}", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "GET",
                format!("/v1/review-tasks/{target_task}/context"),
                format!("/v1/review-tasks/{}/context", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "GET",
                format!("/v1/review-tasks/{target_task}/draft"),
                format!("/v1/review-tasks/{}/draft", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "PUT",
                format!("/v1/review-tasks/{target_task}/draft"),
                format!("/v1/review-tasks/{}/draft", Uuid::new_v4()),
                vec![
                    ("if-match", "\"1\""),
                    ("idempotency-key", "conceal-save-draft"),
                ],
                Some(json!({"body": {"note": "draft"}})),
            ),
            (
                "DELETE",
                format!("/v1/review-tasks/{target_task}/draft"),
                format!("/v1/review-tasks/{}/draft", Uuid::new_v4()),
                vec![
                    ("if-match", "\"1\""),
                    ("idempotency-key", "conceal-del-draft"),
                ],
                None,
            ),
            (
                "GET",
                format!("/v1/review-tasks/{target_task}/task-templates"),
                format!("/v1/review-tasks/{}/task-templates", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "GET",
                format!("/v1/review-tasks/{target_task}/task-grants"),
                format!("/v1/review-tasks/{}/task-grants", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/task-grants"),
                format!("/v1/review-tasks/{}/task-grants", Uuid::new_v4()),
                vec![("if-match", "\"1\""), ("idempotency-key", "conceal-grant")],
                Some(json!({"templateId": "missing", "templateVersion": "1"})),
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/claim"),
                format!("/v1/review-tasks/{}/claim", Uuid::new_v4()),
                vec![("if-match", "\"1\""), ("idempotency-key", "conceal-claim")],
                None,
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/assign"),
                format!("/v1/review-tasks/{}/assign", Uuid::new_v4()),
                vec![("if-match", "\"1\""), ("idempotency-key", "conceal-assign")],
                Some(json!({"assignee": {"issuer": issuer, "subject": "reviewer"}})),
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/delegate"),
                format!("/v1/review-tasks/{}/delegate", Uuid::new_v4()),
                vec![
                    ("if-match", "\"1\""),
                    ("idempotency-key", "conceal-delegate"),
                ],
                Some(json!({"delegate": {"issuer": issuer, "subject": "reviewer"}})),
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/decisions"),
                format!("/v1/review-tasks/{}/decisions", Uuid::new_v4()),
                vec![("if-match", "\"1\""), ("idempotency-key", "conceal-decide")],
                Some(json!({"decision": {"type": "approve", "outcome": "approved"}})),
            ),
            (
                "POST",
                format!("/v1/review-tasks/{target_task}/asks"),
                format!("/v1/review-tasks/{}/asks", Uuid::new_v4()),
                vec![("if-match", "\"1\""), ("idempotency-key", "conceal-ask")],
                Some(json!({"text": "Clarify", "wants": [{"kind": "answer"}]})),
            ),
            (
                "GET",
                format!("/v1/review-requests/{target_request}/history"),
                format!("/v1/review-requests/{}/history", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "GET",
                format!("/v1/review-requests/{target_request}/clocks"),
                format!("/v1/review-requests/{}/clocks", Uuid::new_v4()),
                vec![],
                None,
            ),
            (
                "POST",
                format!("/v1/review-requests/{target_request}/notes"),
                format!("/v1/review-requests/{}/notes", Uuid::new_v4()),
                vec![("idempotency-key", "conceal-note")],
                Some(json!({"note": "note", "audience": "reviewers"})),
            ),
        ]
    };

    // 1) Non-member outsider Staff, queue-member junior-staff (excluded by decidingProfiles),
    //    and Administrator across all 16 single-target routes, without source header,
    //    with valid source header, and (for outsider) with invalid aud/sub source headers.
    for (label, primary, profile, sources) in [
        (
            "outsider",
            &outsider,
            "staff",
            vec![
                ("none", None),
                ("valid", Some(&outsider_source)),
                ("wrong-aud", Some(&outsider_wrong_aud)),
                ("wrong-sub", Some(&outsider_wrong_sub)),
            ],
        ),
        (
            "junior-staff",
            &junior,
            "junior-staff",
            vec![("none", None), ("valid", Some(&junior_source))],
        ),
        (
            "administrator",
            &admin,
            "administrator",
            vec![("none", None), ("valid", Some(&admin_source))],
        ),
    ] {
        for (src_label, src_token) in sources {
            for (method, existing, unknown, extra_headers, body) in
                all_16_routes(task, created.request_id)
            {
                let got_existing = send(
                    method,
                    &existing,
                    primary,
                    profile,
                    src_token,
                    &extra_headers,
                    &body,
                )
                .await;
                let got_unknown = send(
                    method,
                    &unknown,
                    primary,
                    profile,
                    src_token,
                    &extra_headers,
                    &body,
                )
                .await;
                assert_eq!(
                    got_existing, got_unknown,
                    "caller={label} source={src_label} must conceal invisible vs unknown byte-identically in dev posture ({method} {existing})"
                );
                if got_existing.0 == StatusCode::NOT_FOUND {
                    let parsed: Value = serde_json::from_slice(&got_existing.1).unwrap();
                    assert_eq!(parsed["code"], "request.not-found");
                    assert_eq!(
                        parsed["failedCheck"], "visibility",
                        "dev failedCheck must not disclose existence (caller={label} source={src_label} {method} {existing})"
                    );
                }
            }
        }
    }

    // 2) Supervisor (not in decidingProfiles):
    //    - Active task is invisible on non-assign routes.
    //    - Settled task is invisible on POST /assign as well.
    for (src_label, src_token) in [("none", None), ("valid", Some(&supervisor_source))] {
        for (method, existing, unknown, extra_headers, body) in
            all_16_routes(task, created.request_id)
        {
            if existing.ends_with("/assign") {
                continue;
            }
            let got_existing = send(
                method,
                &existing,
                &supervisor,
                "supervisor",
                src_token,
                &extra_headers,
                &body,
            )
            .await;
            let got_unknown = send(
                method,
                &unknown,
                &supervisor,
                "supervisor",
                src_token,
                &extra_headers,
                &body,
            )
            .await;
            assert_eq!(
                got_existing, got_unknown,
                "supervisor source={src_label} must conceal non-deciding active task ({method} {existing})"
            );
        }
        let assign_body = Some(json!({"assignee": {"issuer": issuer, "subject": "reviewer"}}));
        let assign_headers = [
            ("if-match", "\"1\""),
            ("idempotency-key", "conceal-settled-assign"),
        ];
        let got_settled = send(
            "POST",
            &format!("/v1/review-tasks/{settled_task}/assign"),
            &supervisor,
            "supervisor",
            src_token,
            &assign_headers,
            &assign_body,
        )
        .await;
        let got_unknown = send(
            "POST",
            &format!("/v1/review-tasks/{}/assign", Uuid::new_v4()),
            &supervisor,
            "supervisor",
            src_token,
            &assign_headers,
            &assign_body,
        )
        .await;
        assert_eq!(got_settled.0, StatusCode::NOT_FOUND);
        assert_eq!(
            got_settled, got_unknown,
            "supervisor source={src_label} must conceal settled task on POST /assign"
        );
    }

    // 3) Mutations sent with valid two-token headers and NO If-Match/Idempotency-Key must
    //    answer identically for unknown and existing-invisible tasks (never 404 vs 428/400).
    for (method, existing, unknown, body) in [
        (
            "POST",
            format!("/v1/review-tasks/{task}/claim"),
            format!("/v1/review-tasks/{}/claim", Uuid::new_v4()),
            None,
        ),
        (
            "POST",
            format!("/v1/review-tasks/{task}/decisions"),
            format!("/v1/review-tasks/{}/decisions", Uuid::new_v4()),
            Some(json!({"decision": {"type": "approve", "outcome": "approved"}})),
        ),
        (
            "PUT",
            format!("/v1/review-tasks/{task}/draft"),
            format!("/v1/review-tasks/{}/draft", Uuid::new_v4()),
            Some(json!({"body": {"note": "draft"}})),
        ),
        (
            "DELETE",
            format!("/v1/review-tasks/{task}/draft"),
            format!("/v1/review-tasks/{}/draft", Uuid::new_v4()),
            None,
        ),
        (
            "POST",
            format!("/v1/review-requests/{}/notes", created.request_id),
            format!("/v1/review-requests/{}/notes", Uuid::new_v4()),
            Some(json!({"note": "note", "audience": "reviewers"})),
        ),
    ] {
        let got_existing = send(
            method,
            &existing,
            &outsider,
            "staff",
            Some(&outsider_source),
            &[],
            &body,
        )
        .await;
        let got_unknown = send(
            method,
            &unknown,
            &outsider,
            "staff",
            Some(&outsider_source),
            &[],
            &body,
        )
        .await;
        assert_eq!(
            got_existing, got_unknown,
            "missing preconditions with valid two-token headers must not leak existence ({method} {existing})"
        );
    }

    assert_eq!(calls.load(Ordering::SeqCst), baseline_calls);
    idp.stop().await;
}

#[tokio::test]
async fn mixed_project_staffing_pages_and_clocks_preview_enforce_visibility_before_source_challenge(
) {
    const SOURCE_AUDIENCE: &str = "urn:test:breg-mixed-ordering";
    const TRACE: &str = "00-1234567890abcdef1234567890abcdef-0123456789abcdef-01";
    let idp = MockIdp::start().await;
    let (legacy, service, _, _, _, _, database) = app_with_database(&idp).await;
    let proj = project(&idp.issuer());
    let (_open_created, _open_task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request_for_subject("mixed-open-id", "mixed-open", &idp.issuer()),
    )
    .await;
    let (_created, active_task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request_for_subject("mixed-active-id", "mixed-active", &idp.issuer()),
    )
    .await;
    let (_settled_created, settled_task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request_for_subject("mixed-settled-id", "mixed-settled", &idp.issuer()),
    )
    .await;
    let staff_primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-reviewer",
        "client_id": "casework-client",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let staff_source_text = idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "human-reviewer",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }));
    let staff_source = BearerToken::new(staff_source_text.clone()).unwrap();
    let admin_primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-admin",
        "client_id": "casework-client",
        "registry_principal": "administrator",
        "scope": "casework:administrator",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let provider = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: None,
        expected_token: staff_source_text,
        calls: calls.clone(),
        tokens_seen: Arc::new(Mutex::new(Vec::new())),
        answers: Arc::new(Mutex::new(BTreeMap::new())),
        fields: BTreeMap::from([("summary".into(), json!("Mixed summary"))]),
    });
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = CaseworkAuthenticator::new(
        &proj,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_allowed_clients(vec!["casework-client".into()]),
            keys,
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .unwrap()
    .with_human_source_audiences(BTreeMap::from([(
        "registry".into(),
        SOURCE_AUDIENCE.into(),
    )]));
    let svc = CaseworkService::new(
        service.store().clone(),
        proj.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        }),
        service: svc,
        authenticator: Arc::new(authenticator),
        project: Arc::new(proj),
    });

    // Claim `active_task` so /holdings also has a current-source candidate,
    // and settle `settled_task` so it is no longer active.
    for (path, key, revision, body) in [
        (
            format!("/v1/review-tasks/{active_task}/claim"),
            "mixed-claim-active",
            "\"1\"",
            None,
        ),
        (
            format!("/v1/review-tasks/{settled_task}/claim"),
            "mixed-claim-settled",
            "\"1\"",
            None,
        ),
        (
            format!("/v1/review-tasks/{settled_task}/decisions"),
            "mixed-decide-settled",
            "\"2\"",
            Some(json!({"decision": {"type": "approve", "outcome": "approved"}})),
        ),
    ] {
        let mut req = Request::builder()
            .method("POST")
            .uri(with_profile(path.as_str(), "staff"))
            .header("authorization", staff_primary.authorization_header_value())
            .header(SOURCE_PROFILE_HEADER, "reviewer-source")
            .header(
                SOURCE_AUTHORIZATION_HEADER,
                staff_source.authorization_header_value(),
            )
            .header("if-match", revision)
            .header("idempotency-key", key);
        let payload = match body {
            Some(b) => {
                req = req.header(CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&b).unwrap())
            }
            None => Body::empty(),
        };
        let resp = app
            .clone()
            .oneshot(req.body(payload).unwrap())
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{path}: {}", resp.status());
    }
    let baseline_calls = calls.load(Ordering::SeqCst);

    // 1) Mixed project with only current-source candidates: omitting both source headers on
    //    /v1/review-tasks, /next, and /holdings returns 401 source-authorization.required.
    for path in [
        "/v1/review-tasks",
        "/v1/review-tasks/next",
        "/v1/review-tasks/holdings",
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile(path, "staff"))
                    .header("traceparent", TRACE)
                    .header("authorization", staff_primary.authorization_header_value())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::UNAUTHORIZED,
            "mixed project {path} with skipped current-source candidates must refuse with 401"
        );
        assert_eq!(
            resp.headers()
                .get("www-authenticate")
                .and_then(|v| v.to_str().ok()),
            Some("Bearer")
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), 32768).await.unwrap()).unwrap();
        assert_eq!(body["code"], "source-authorization.required");
    }

    // 2) Without taskAuthority configured, GET /task-templates returns 200 empty and
    //    GET /task-grants returns 404 visibility (identically to an unknown task), never 401.
    let templates_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(with_profile(
                    format!("/v1/review-tasks/{active_task}/task-templates"),
                    "staff",
                ))
                .header("traceparent", TRACE)
                .header("authorization", staff_primary.authorization_header_value())
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(templates_resp.status(), StatusCode::OK);
    let templates_body: Value =
        serde_json::from_slice(&to_bytes(templates_resp.into_body(), 32768).await.unwrap())
            .unwrap();
    assert_eq!(templates_body, json!({"taskRevision": 0, "templates": []}));

    let mut grant_replies = Vec::new();
    for id in [active_task, Uuid::new_v4()] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile(
                        format!("/v1/review-tasks/{id}/task-grants"),
                        "staff",
                    ))
                    .header("traceparent", TRACE)
                    .header("authorization", staff_primary.authorization_header_value())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 32768).await.unwrap();
        grant_replies.push((status, bytes));
    }
    assert_eq!(grant_replies[0].0, StatusCode::NOT_FOUND);
    assert_eq!(grant_replies[0], grant_replies[1]);

    // 3) POST /v1/directory/clocks/recompute/preview in a mixed project without source headers
    //    must answer a settled current-source task identically to an unknown task (404), not 401.
    let mut clock_replies = Vec::new();
    for id in [settled_task, Uuid::new_v4()] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(with_profile(
                        "/v1/directory/clocks/recompute/preview",
                        "administrator",
                    ))
                    .header("traceparent", TRACE)
                    .header("authorization", admin_primary.authorization_header_value())
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::from(
                        serde_json::to_vec(&json!({"taskIds": [id]})).unwrap(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), 32768).await.unwrap();
        clock_replies.push((status, bytes));
    }
    assert_eq!(clock_replies[0].0, StatusCode::NOT_FOUND);
    assert_eq!(clock_replies[0], clock_replies[1]);

    assert_eq!(calls.load(Ordering::SeqCst), baseline_calls);
    idp.stop().await;
}

#[tokio::test]
async fn decided_task_and_terminal_history_read_retained_state_without_source_token_while_context_still_requires_it(
) {
    const SOURCE_AUDIENCE: &str = "urn:test:breg-decided-state";
    let idp = MockIdp::start().await;
    let (legacy, service, _, _, _, _, database) = app_with_database(&idp).await;
    let proj = project(&idp.issuer());
    let (created, task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request("decided-retained-read", &idp.issuer()),
    )
    .await;
    let primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-decider",
        "client_id": "casework-client",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let source_text = idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "human-decider",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }));
    let source = BearerToken::new(source_text.clone()).unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let provider = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: None,
        expected_token: source_text,
        calls: calls.clone(),
        tokens_seen: Arc::new(Mutex::new(Vec::new())),
        answers: Arc::new(Mutex::new(BTreeMap::new())),
        fields: BTreeMap::from([("summary".into(), json!("Authorized live view"))]),
    });
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = CaseworkAuthenticator::new(
        &proj,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_allowed_clients(vec!["casework-client".into()]),
            keys,
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .unwrap()
    .with_human_source_audiences(BTreeMap::from([(
        "registry".into(),
        SOURCE_AUDIENCE.into(),
    )]));
    let svc = CaseworkService::new(
        service.store().clone(),
        proj.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        }),
        service: svc,
        authenticator: Arc::new(authenticator),
        project: Arc::new(proj),
    });

    // Claim and decide using both tokens.
    let claim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/claim"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .header("idempotency-key", "decided-claim")
                .header("if-match", "\"1\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let decide = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/decisions"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .header("idempotency-key", "decided-approve")
                .header("if-match", "\"2\"")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "decision": {"type": "approve", "outcome": "approved"}
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(decide.status(), StatusCode::NO_CONTENT);

    let before = calls.load(Ordering::SeqCst);
    // Decided task read and terminal history read succeed without Registry-Source-Authorization and make 0 BReg calls.
    for path in [
        format!("/v1/review-tasks/{task}"),
        format!("/v1/review-requests/{}/history", created.request_id),
    ] {
        let ok = app
            .clone()
            .oneshot(
                Request::builder()
                    .method("GET")
                    .uri(with_profile(path.as_str(), "staff"))
                    .header("authorization", primary.authorization_header_value())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(ok.status(), StatusCode::OK, "{path}");
    }
    assert_eq!(calls.load(Ordering::SeqCst), before);

    // Context (even on decided task), clocks, and notes still read live source and require Registry-Source-Authorization.
    for (method, path, extra_headers, body) in [
        (
            "GET",
            format!("/v1/review-tasks/{task}/context"),
            vec![],
            None,
        ),
        (
            "GET",
            format!("/v1/review-requests/{}/clocks", created.request_id),
            vec![],
            None,
        ),
        (
            "POST",
            format!("/v1/review-requests/{}/notes", created.request_id),
            vec![("idempotency-key", "decided-note-missing-source")],
            Some(json!({"note": "follow-up", "audience": "reviewers"})),
        ),
    ] {
        let mut builder = Request::builder()
            .method(method)
            .uri(with_profile(path.as_str(), "staff"))
            .header("authorization", primary.authorization_header_value());
        for (name, val) in extra_headers {
            builder = builder.header(name, val);
        }
        let payload = match body {
            Some(b) => {
                builder = builder.header(CONTENT_TYPE, "application/json");
                Body::from(serde_json::to_vec(&b).unwrap())
            }
            None => Body::empty(),
        };
        let refused = app
            .clone()
            .oneshot(builder.body(payload).unwrap())
            .await
            .unwrap();
        assert_eq!(
            refused.status(),
            StatusCode::UNAUTHORIZED,
            "{method} {path}"
        );
        let body: Value =
            serde_json::from_slice(&to_bytes(refused.into_body(), 32768).await.unwrap()).unwrap();
        assert_eq!(body["code"], "source-authorization.required");
    }
    assert_eq!(calls.load(Ordering::SeqCst), before);
    idp.stop().await;
}

#[tokio::test]
async fn human_source_disclosure_matches_breg_release_refuses_other_subject_and_stores_nothing() {
    const SOURCE_AUDIENCE: &str = "urn:test:breg-disclosure";
    let idp = MockIdp::start().await;
    let mut proj = asks_http_project(&idp);
    proj.review_policies[0].context = ReviewContextPolicy::CurrentSource {
        provider: "registry".into(),
        contract: context_contract(),
    };
    let (legacy, service, _, _, _, _, database) = app_with_project(&idp, proj.clone()).await;
    let (_, task) = create_task(
        &legacy,
        &database,
        &idp,
        &review_request("disclosure-check", &idp.issuer()),
    )
    .await;
    let primary = BearerToken::new(idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "human-reviewer",
        "client_id": "casework-client",
        "registry_principal": "reviewer",
        "scope": "casework:staff",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let source_text = idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "human-reviewer",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    }));
    let source = BearerToken::new(source_text.clone()).unwrap();
    let other_subject_source = BearerToken::new(idp.mint_token(json!({
        "aud": SOURCE_AUDIENCE,
        "sub": "another-human",
        "client_id": "source-client",
        "registry_principal": "reviewer",
        "scope": "source:read",
        "registry_actor_kind": "human"
    })))
    .unwrap();
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let tokens_seen = Arc::new(Mutex::new(Vec::new()));
    let answers = Arc::new(Mutex::new(BTreeMap::new()));
    let field_sentinel = "SENSITIVE-LIVE-SOURCE-FIELD-991";
    let answer_sentinel = "SENSITIVE-LIVE-APPLICANT-ANSWER-992";
    let provider = Arc::new(RecordingSourceProvider {
        id: "registry",
        session_profile: None,
        expected_token: source_text.clone(),
        calls: calls.clone(),
        tokens_seen: tokens_seen.clone(),
        answers: answers.clone(),
        fields: BTreeMap::from([("summary".into(), json!(field_sentinel))]),
    });
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = CaseworkAuthenticator::new(
        &proj,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.into()])
                .with_allowed_clients(vec!["casework-client".into()]),
            keys,
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .unwrap()
    .with_human_source_audiences(BTreeMap::from([(
        "registry".into(),
        SOURCE_AUDIENCE.into(),
    )]));
    let svc = CaseworkService::new(
        service.store().clone(),
        proj.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let app = router(HttpState {
        posture: PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        }),
        service: svc,
        authenticator: Arc::new(authenticator),
        project: Arc::new(proj),
    });

    // Claim and create an ask so we also test answer disclosure.
    let claim = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/claim"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .header("idempotency-key", "disclosure-claim")
                .header("if-match", "\"1\"")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::OK);
    let ask_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/asks"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .header("idempotency-key", "disclosure-ask")
                .header("if-match", "\"2\"")
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(
                    serde_json::to_vec(&json!({
                        "text": "Provide proof",
                        "wants": [{"kind": "answer"}]
                    }))
                    .unwrap(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ask_resp.status(), StatusCode::OK);
    let ask_body: Value =
        serde_json::from_slice(&to_bytes(ask_resp.into_body(), 32768).await.unwrap()).unwrap();
    let ask_id = Uuid::parse_str(ask_body["ask"]["askId"].as_str().unwrap()).unwrap();
    let asked_at =
        chrono::DateTime::parse_from_rfc3339(ask_body["ask"]["askedAt"].as_str().unwrap())
            .unwrap()
            .with_timezone(&chrono::Utc);
    answers.lock().unwrap().insert(
        ask_id,
        ReviewContextAnswer {
            form_entries: Vec::new(),
            text: Some(answer_sentinel.into()),
            documents: vec![],
            answered_at: asked_at,
        },
    );

    // Other-subject source token is refused before I/O.
    let before = calls.load(Ordering::SeqCst);
    let refused = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/context"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    other_subject_source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(refused.status(), StatusCode::NOT_FOUND);
    assert_eq!(calls.load(Ordering::SeqCst), before);

    // Valid source token returns exact fields + answers and sends ONLY source_text to provider.
    let ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method("GET")
                .uri(with_profile(
                    format!("/v1/review-tasks/{task}/context"),
                    "staff",
                ))
                .header("authorization", primary.authorization_header_value())
                .header(SOURCE_PROFILE_HEADER, "reviewer-source")
                .header(
                    SOURCE_AUTHORIZATION_HEADER,
                    source.authorization_header_value(),
                )
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);
    let body: Value =
        serde_json::from_slice(&to_bytes(ok.into_body(), 32768).await.unwrap()).unwrap();
    assert_eq!(
        body["context"]["projection"]["display"]["summary"],
        field_sentinel
    );
    assert_eq!(body["asks"][0]["answer"]["text"], answer_sentinel);
    assert!(
        tokens_seen
            .lock()
            .unwrap()
            .iter()
            .all(|seen| seen == &source_text),
        "only the source token may reach the context provider"
    );

    // Store holds neither the source fields nor the applicant's answer.
    let tables = database
        .query(
            "SELECT tablename FROM pg_tables WHERE schemaname = current_schema()",
            &[],
        )
        .await
        .unwrap();
    let table_names: Vec<String> = tables.iter().map(|row| row.get(0)).collect();
    assert!(
        table_names
            .iter()
            .any(|name| name == "casework_review_requests")
            && table_names
                .iter()
                .any(|name| name == "casework_review_tasks"),
        "expected isolated schema Casework tables to be enumerated, found: {table_names:?}"
    );
    for table in table_names {
        let query = format!(
            "SELECT count(*) FROM \"{table}\" WHERE row_to_json(\"{table}\")::text LIKE $1 OR row_to_json(\"{table}\")::text LIKE $2"
        );
        let count: i64 = database
            .query_one(
                &query,
                &[
                    &format!("%{field_sentinel}%"),
                    &format!("%{answer_sentinel}%"),
                ],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            count, 0,
            "table {table} must never store source fields or live answers"
        );
    }
    idp.stop().await;
}

#[tokio::test]
async fn the_ambiguity_answer_is_the_same_for_a_persisted_existing_and_a_missing_task() {
    let idp = MockIdp::start().await;
    let (app, _, _, _, _, _, database) = app_with_database(&idp).await;
    let (_, existing_task) = create_answer_task(&app, &database, &idp, "ambiguity-task").await;
    let missing_task = Uuid::new_v4();
    let multi_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_principal": "reviewer",
        "scope": "casework:staff casework:supervisor",
        "registry_actor_kind": "human",
    }));

    // Prove the seeded task really exists (200) and the missing task really does not (404)
    // when the caller supplies an explicit profile selector.
    let existing_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/review-tasks/{existing_task}?accessProfile=staff"
                ))
                .header("authorization", format!("Bearer {multi_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(existing_ok.status(), StatusCode::OK);
    let missing_not_found = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/v1/review-tasks/{missing_task}?accessProfile=staff"
                ))
                .header("authorization", format!("Bearer {multi_token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(missing_not_found.status(), StatusCode::NOT_FOUND);

    // Without accessProfile, both return the identical 400 ambiguity answer before any store read.
    let mut responses = Vec::new();
    for task_id in [existing_task, missing_task] {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/v1/review-tasks/{task_id}"))
                    .header("authorization", format!("Bearer {multi_token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            response
                .headers()
                .get(axum::http::header::CACHE_CONTROL)
                .and_then(|v| v.to_str().ok()),
            Some("no-store")
        );
        let bytes = to_bytes(response.into_body(), 32768).await.unwrap();
        let mut body: Value = serde_json::from_slice(&bytes).unwrap();
        body.as_object_mut().unwrap().remove("traceId");
        responses.push(body);
    }
    assert_eq!(responses[0], responses[1]);
    assert_eq!(responses[0]["code"], "access-profile.ambiguous");
    assert_eq!(
        responses[0]["accessProfiles"],
        json!(["staff", "supervisor"])
    );
    idp.stop().await;
}

#[path = "support/operator_http.rs"]
mod operator_http;
