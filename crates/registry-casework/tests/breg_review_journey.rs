// SPDX-License-Identifier: Apache-2.0
//! Native BReg Proposal to Casework review over both public HTTP contracts.
#![cfg(feature = "postgres-test")]
#[path = "../../registry-breg/tests/support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "support/compared_submission.rs"]
mod compared_submission;
#[path = "support/joined_document.rs"]
mod joined_document;
#[path = "../../registry-breg/tests/support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;
#[path = "support/provider_add_sealed_package.rs"]
mod provider_add_sealed_package;
#[path = "support/registration_review.rs"]
mod registration_review;
#[path = "support/schema_backup.rs"]
mod schema_backup;

use axum::{response::IntoResponse, Router};
use registry_breg::{
    api::{authenticated_router, VerifiedClaimValue, VerifiedRequestClaims},
    attachment_verification::AttachmentVerification,
    auth::{AuthorityClaimConfig, RegistryAuthenticator},
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource},
    mutation::MutationError,
    review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry, ReviewResultSource},
};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegProposal, BRegProposalState, BRegRecordFormat, BaseRegistryClient,
    BaseRegistryClientConfig, BearerToken,
};
use registry_casework::{
    router as casework_router, CaseworkAuthenticator, CaseworkIssuerVerifier, CaseworkService,
    DatabaseConfig, HttpState, PostgresStore,
};
use registry_casework_breg::{
    BregContextExport, BregContextProvider, DESCRIPTION_API_VERSION, DESCRIPTION_KIND,
};
use registry_casework_core::{
    CaseworkProject, ContentDigest, ReviewContextContract, ReviewContextProvider,
};
use registry_platform_config::{DatabaseTransport, Gated, SecretProvider, SecretResolver};
use registry_platform_httputil::{
    BearerToken as HttpBearerToken, StaticToken, TokenError, TokenProvider,
};
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use registry_review_client::{ReviewAuth, ReviewClient, ReviewResultResponse, ReviewResultStatus};
use reqwest::{StatusCode, Url};
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering},
        Arc, OnceLock,
    },
};
use tokio::net::TcpListener;
use tracing::instrument::WithSubscriber;
use uuid::Uuid;

#[derive(Clone, Default)]
struct ReviewLogs(Arc<std::sync::Mutex<Vec<u8>>>);
impl std::io::Write for ReviewLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for ReviewLogs {
    type Writer = Self;
    fn make_writer(&'a self) -> Self {
        self.clone()
    }
}

const BREG_AUDIENCE: &str = "urn:casework:facility-breg";
const CASEWORK_AUDIENCE: &str = "urn:casework:facility-review";
const SOURCE: &str = "facility-registry";

#[allow(
    clippy::disallowed_methods,
    reason = "This maintained fixture is mutated before it enters the owning BReg parser."
)]
fn canonical_source() -> Value {
    serde_norway::from_str(include_str!(
        "../../../products/breg/examples/facility/registry.yaml"
    ))
    .unwrap()
}
fn compile(source: &Value) -> registry_breg::CompiledRegistry {
    let yaml = serde_norway::to_string(source).unwrap();
    let mut authored = parse_project_yaml(yaml.as_bytes()).unwrap();
    authored.access_profiles.push(serde_json::from_value(json!({
        "id":"fixture-seeder","principalClaim":"registry_principal","requiredScopes":["fixture:seed"],
        "requiredPurposes":["facility-administration"],"permissions":{"records":[{
            "recordType":"operator","operations":["create","get"],
            "readableFields":["operator-code","status","jurisdiction"],
            "writableFields":["operator-code","status","jurisdiction"],
            "rowBoundaries":[{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}]
        }]}
    })).unwrap());
    compile_project_with_assets(
        &authored,
        &[],
        &[ModuleAssetSource {
            module: None,
            path: "plans/correct-address.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/examples/facility/plans/correct-address.rhai"
            )
            .to_vec(),
        }],
        CompileProfile::Authoring,
    )
    .unwrap()
}
fn export(registry: &registry_breg::CompiledRegistry) -> BregContextExport {
    export_action(registry, "correct-address")
}
fn export_action(registry: &registry_breg::CompiledRegistry, action: &str) -> BregContextExport {
    let artifacts = registry.artifacts();
    let index: Value = serde_json::from_slice(
        &artifacts
            .get("generated/review-context-schemas/index.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let entry = &index[action];
    let path = entry["path"].as_str().unwrap();
    let schema_bytes = String::from_utf8(artifacts.get(path).unwrap().bytes.clone()).unwrap();
    let schema: Value = serde_json::from_str(&schema_bytes).unwrap();
    let result = BregContextExport {
        api_version: DESCRIPTION_API_VERSION.into(),
        kind: DESCRIPTION_KIND.into(),
        source_namespace: SOURCE.into(),
        action_id: action.into(),
        context_id: schema["x-registry-review-context"]["contextId"]
            .as_str()
            .unwrap()
            .into(),
        contract: ReviewContextContract {
            id: entry["id"].as_str().unwrap().into(),
            revision: ContentDigest::parse(entry["revision"].as_str().unwrap()).unwrap(),
            schema_digest: ContentDigest::parse(entry["digest"].as_str().unwrap()).unwrap(),
        },
        schema,
        schema_bytes,
    };
    result.check().unwrap();
    result
}
fn project(root: &std::path::Path, idp: &MockIdp, context: &BregContextExport) -> CaseworkProject {
    fs::create_dir(root.join("schemas")).unwrap();
    fs::write(
        root.join("schemas/address.schema.json"),
        &context.schema_bytes,
    )
    .unwrap();
    let policy = json!({
        "apiVersion":"id.registrystack.org/formats/casework/project/v1","kind":"CaseworkProject",
        "project":{"id":"facility-review-journey","version":"1"},
        "accessProfiles":{
            "staff":{"principalClaim":"registry_principal","requiredScopes":["casework:staff"],"actsAs":"staff"},
            "supervisor":{"principalClaim":"registry_principal","requiredScopes":["casework:supervisor"],"actsAs":"supervisor"},
            "administrator":{"principalClaim":"registry_principal","requiredScopes":["casework:admin"],"actsAs":"administrator"},
            "requester":{"principalClaim":"registry_principal","requiredScopes":["casework:reviews:request"],"actsAs":"requester"}
        },
        "queues":{"review":{"label":"Facility reviews"}},
        "teams":{"reviewers":{"label":"Reviewers","serves":["review"],"memberProfiles":["staff"],"supervisorProfiles":["supervisor"]}},
        "contextProviders":{"facility":{"deploymentRef":"facility","sourceNamespace":SOURCE,
            "capabilities":["human-display","service-status"],"serviceProfiles":{"service-status":"casework-review-status"}}},
        "reviewPolicies":{"facility-address-review":{"version":"1","purpose":"approval",
            "context":{"mode":"current-source","provider":"facility","contract":context.contract},
            "stages":[
                {"id":"review","publicProgressCode":"initial-verification","queue":"review","decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true},
                {"id":"approval","publicProgressCode":"final-validation","queue":"review","decidingProfiles":["supervisor"],"requiredApprovals":1,"excludePreviousStageReviewers":true}
            ],
            "retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":90},
            "displaySchema":{"$ref":"schemas/address.schema.json"},"outcomes":{"approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"},
                "rejected":{"label":"Reject","settlement":"rejected","reasonRequired":true,"publicReason":"required"},
                "changes-requested":{"label":"Request changes","settlement":"changes-requested","reasonRequired":true,"publicReason":"optional"}}}},
        "trustedProducers":{"facility-registry":{"profile":"requester","issuer":idp.issuer(),
            "subject":"facility-review-producer","trustedInitiatorIssuer":idp.issuer(),"trustedInitiatorPrincipalClaim":"registry_principal",
            "sourceNamespaces":[SOURCE],"reviewPolicies":["facility-address-review"],"retention":{"receiptRetentionDays":7}}}
    });
    fs::write(
        root.join("casework.yaml"),
        serde_norway::to_string(&policy).unwrap(),
    )
    .unwrap();
    let project = CaseworkProject::load(root.join("casework.yaml")).unwrap();
    project.check().unwrap();
    project
}

#[derive(Clone, Copy, Debug)]
enum ApprovalPattern {
    SingleReviewer,
    TwoPeer,
    TechnicalThenAuthorization,
}

impl ApprovalPattern {
    fn id(self) -> &'static str {
        match self {
            Self::SingleReviewer => "single-reviewer-approval",
            Self::TwoPeer => "two-peer-approval",
            Self::TechnicalThenAuthorization => "technical-check-then-authorization",
        }
    }

    fn first_profile(self) -> &'static str {
        match self {
            Self::SingleReviewer | Self::TwoPeer => "staff",
            Self::TechnicalThenAuthorization => "technical-reviewer",
        }
    }

    fn first_queue(self) -> &'static str {
        match self {
            Self::SingleReviewer | Self::TwoPeer => "reviews",
            Self::TechnicalThenAuthorization => "technical-checks",
        }
    }
}

fn approval_pattern_project(
    root: &std::path::Path,
    idp: &MockIdp,
    context: &BregContextExport,
    pattern: ApprovalPattern,
) -> CaseworkProject {
    fs::create_dir(root.join("schemas")).unwrap();
    fs::write(
        root.join("schemas/address.schema.json"),
        &context.schema_bytes,
    )
    .unwrap();
    let (profiles, queues, stages, team_profiles) = match pattern {
        ApprovalPattern::SingleReviewer => (
            json!({"staff":{"principalClaim":"registry_principal","requiredScopes":["casework:staff"],"actsAs":"staff"}}),
            json!({"reviews":{"label":"Reviews awaiting approval"}}),
            json!([{"id":"review","queue":"reviews","decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true}]),
            json!(["staff"]),
        ),
        ApprovalPattern::TwoPeer => (
            json!({"staff":{"principalClaim":"registry_principal","requiredScopes":["casework:staff"],"actsAs":"staff"}}),
            json!({"reviews":{"label":"Reviews awaiting approval"}}),
            json!([{"id":"review","queue":"reviews","decidingProfiles":["staff"],"requiredApprovals":2,"excludeInitiator":true}]),
            json!(["staff"]),
        ),
        ApprovalPattern::TechnicalThenAuthorization => (
            json!({
                "technical-reviewer":{"principalClaim":"registry_principal","requiredScopes":["casework:technical-reviewer"],"actsAs":"staff"},
                "authorizer":{"principalClaim":"registry_principal","requiredScopes":["casework:authorizer"],"actsAs":"staff"}
            }),
            json!({
                "technical-checks":{"label":"Technical checks"},
                "authorizations":{"label":"Reviews awaiting authorization"}
            }),
            json!([
                {"id":"technical-check","queue":"technical-checks","decidingProfiles":["technical-reviewer"],"requiredApprovals":1,"excludeInitiator":true,"negativeDecisions":"advise"},
                {"id":"authorization","queue":"authorizations","decidingProfiles":["authorizer"],"requiredApprovals":1,"excludeInitiator":true,"excludePreviousStageReviewers":true}
            ]),
            json!(["technical-reviewer", "authorizer"]),
        ),
    };
    let mut access_profiles = profiles.as_object().unwrap().clone();
    access_profiles.extend(
        json!({
            "requester":{"principalClaim":"registry_principal","requiredScopes":["casework:reviews:request"],"actsAs":"requester"},
            "supervisor":{"principalClaim":"registry_principal","requiredScopes":["casework:supervisor"],"actsAs":"supervisor"},
            "administrator":{"principalClaim":"registry_principal","requiredScopes":["casework:admin"],"actsAs":"administrator"}
        })
        .as_object()
        .unwrap()
        .clone(),
    );
    let queue_ids = queues
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    let mut policy = json!({
        "apiVersion":"id.registrystack.org/formats/casework/project/v1","kind":"CaseworkProject",
        "project":{"id":pattern.id(),"version":"1"},
        "accessProfiles":access_profiles,
        "queues":queues,
        "teams":{"reviewers":{"label":"Reviewers","serves":queue_ids,"memberProfiles":team_profiles,"supervisorProfiles":["supervisor"]}},
        "contextProviders":{"facility":{"deploymentRef":"facility","sourceNamespace":SOURCE,
            "capabilities":["human-display","service-status"],"serviceProfiles":{"service-status":"casework-review-status"}}},
        "reviewPolicies":{(pattern.id()):{"version":"1","purpose":"approval",
            "context":{"mode":"current-source","provider":"facility","contract":context.contract},
            "stages":stages,
            "retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":365},
            "displaySchema":{"$ref":"schemas/address.schema.json"},
            "outcomes":{
                "approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"},
                "rejected":{"label":"Reject","settlement":"rejected","reasonRequired":true,"publicReason":"optional"},
                "changes-requested":{"label":"Request changes","settlement":"changes-requested","reasonRequired":true,"publicReason":"optional"}
            }}},
        "trustedProducers":{"facility-registry":{"profile":"requester","issuer":idp.issuer(),
            "subject":"facility-review-producer","trustedInitiatorIssuer":idp.issuer(),"trustedInitiatorPrincipalClaim":"registry_principal",
            "sourceNamespaces":[SOURCE],"reviewPolicies":[pattern.id()],"retention":{"receiptRetentionDays":7}}}
    });
    if matches!(pattern, ApprovalPattern::TechnicalThenAuthorization) {
        let review = &mut policy["reviewPolicies"][pattern.id()];
        review["resubmission"] = json!("resume-at-returning-stage");
        review["correctable"] = json!(["address-line"]);
    }
    fs::write(
        root.join("casework.yaml"),
        serde_norway::to_string(&policy).unwrap(),
    )
    .unwrap();
    let project = CaseworkProject::load(root.join("casework.yaml")).unwrap();
    project.check().unwrap();
    project
}
fn claims(scope: &str, purpose: &str) -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "facility-author",
        BTreeSet::from([scope.into()]),
        Some(purpose.into()),
        BTreeMap::from([(
            "jurisdiction".into(),
            VerifiedClaimValue::direct_string("zone-a").unwrap(),
        )]),
    )
    .unwrap()
}
fn map(value: Value) -> Map<String, Value> {
    value.as_object().unwrap().clone()
}
fn key(value: &str) -> BRegIdempotencyKey {
    BRegIdempotencyKey::parse(value).unwrap()
}
struct NoToken;
#[async_trait::async_trait]
impl TokenProvider for NoToken {
    async fn bearer_token(&self) -> Result<HttpBearerToken, TokenError> {
        Err(TokenError::Unavailable)
    }
}
#[derive(Default)]
struct LiveApproval {
    casework: OnceLock<(ReviewClient, HttpBearerToken)>,
    expire_next_approval: AtomicBool,
}
#[async_trait::async_trait]
impl ReviewResultSource for LiveApproval {
    async fn approved_evidence(
        &self,
        authority: &str,
        accepted: &registry_review_client::ReviewRequestAccepted,
    ) -> Result<registry_breg::review_integration::AcceptedReviewEvidence, MutationError> {
        let (client, token) = self.casework.get().ok_or(MutationError::Unavailable)?;
        let ReviewResultResponse::Available(mut result) = client
            .result(ReviewAuth::new(token, "requester"), accepted)
            .await
            .map_err(|_| MutationError::Unavailable)?
        else {
            return Err(MutationError::PreconditionFailed);
        };
        // Simulate a lapsed availability window on one fresh HTTP response.
        // The stored Casework result and its exact subject binding stay intact.
        if self.expire_next_approval.swap(false, Ordering::SeqCst) {
            assert_eq!(result.value.status, ReviewResultStatus::Approved);
            let now = chrono::Utc::now();
            result.value.completed_at = now - chrono::Duration::seconds(2);
            result.value.available_until = now - chrono::Duration::seconds(1);
        }
        registry_breg::review_integration::AcceptedReviewEvidence::from_protocol(
            authority,
            accepted,
            &result.value,
        )
        .map_err(|_| MutationError::PreconditionFailed)
    }
}
fn review_binding_for_policy(producer_id: &str, policy_id: &str) -> Arc<ReviewAuthorityRegistry> {
    let client = ReviewClient::new(
        registry_review_client::ReviewClientConfig::new_without_peer_policy(
            "http://127.0.0.1:9/".parse().unwrap(),
        ),
    )
    .unwrap();
    let authority = Arc::new(
        ReviewAuthorityClient::new(
            "casework".into(),
            client,
            Arc::new(NoToken),
            policy_id.into(),
            producer_id.into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([("casework".into(), authority)])).unwrap(),
    )
}
async fn serve(app: Router) -> (Url, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, task)
}
async fn casework_store() -> (PostgresStore, tokio_postgres::Client, String) {
    let base =
        std::env::var("CASEWORK_REVIEW_TEST_DATABASE_URL").expect("disposable Casework database");
    let schema = format!("breg_casework_{}", Uuid::new_v4().simple());
    let (admin, task) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { task.await.unwrap() });
    admin
        .batch_execute(&format!(
            "CREATE SCHEMA {schema}; SET search_path TO {schema}"
        ))
        .await
        .unwrap();
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let name = format!("CASEWORK_BREG_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&name, url);
    let secrets = SecretResolver::new([SecretProvider::Environment], "/private/tmp").unwrap();
    let config = DatabaseConfig {
        runtime_url_ref: format!("secret:env/{name}"),
        migration_url_ref: format!("secret:env/{name}"),
        ca_bundle_ref: None,
        transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
    };
    let store = PostgresStore::connect_migration(&config, &secrets, None)
        .unwrap()
        .with_audit(registry_casework::CaseworkAudit::capture().0);
    store.migrate().await.unwrap();
    std::env::remove_var(name);
    (store, admin, schema)
}
async fn seed_operator(fixture: &client_http::ClientFixture, index: u8) -> String {
    let seed = fixture
        .http
        .client
        .registry_contract(Some("fixture-seeder"))
        .await
        .unwrap()
        .value;
    let BRegDirectWrite::Create(create) = seed
        .select_direct_write("records.operator.create", "fixture-seeder")
        .unwrap()
    else {
        panic!("operator create")
    };
    fixture
        .http
        .client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(
                json!({"operatorCode":format!("OP-JOURNEY-{index}"),"status":"active","jurisdiction":"zone-a"}),
            ))
            .unwrap(),
            &key(&format!("journey-operator-{index}")),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id
}

/// Register a facility and start the author's address correction of it.
async fn start_draft(
    fixture: &client_http::ClientFixture,
    breg_url: &Url,
    idp: &MockIdp,
    index: u8,
) -> (String, BRegProposal) {
    let operator = seed_operator(fixture, index).await;
    let registrar = BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
        breg_url.clone(),
    ))
    .unwrap()
    .with_bearer_token(
        BearerToken::new(minted(
            idp,
            json!(BREG_AUDIENCE),
            "facility-registrar",
            "registrar-client",
            "registry:facility:register",
            "human",
            Some("facility-administration"),
        ))
        .unwrap(),
    );
    let action = registrar
        .registry_contract(Some("facility-registrar"))
        .await
        .unwrap()
        .value
        .select_action("register-facility", "facility-registrar")
        .unwrap();
    let registration = BRegActionInvocationRequest::new(
        &action,
        map(json!({
        "facilityCode":format!("JOURNEY-{index}"),"name":"Civic clinic","addressLine":"1 Main Road",
        "city":"Bangkok","postalCode":"10200","operatorId":operator,"jurisdiction":"zone-a"})),
        None,
    )
    .unwrap();
    let registered = registrar
        .invoke_action(
            &action,
            &registration,
            &key(&format!("journey-register-{index}")),
        )
        .await
        .unwrap()
        .value;
    let facility = registered.results()["facility"]
        .record_identifier()
        .to_string();
    let author = author_client(breg_url, idp);
    let action = author
        .registry_contract(Some("facility-correction-author"))
        .await
        .unwrap()
        .value
        .select_action("correct-address", "facility-correction-author")
        .unwrap();
    let input = BRegActionInvocationRequest::new(
        &action,
        map(json!({"facilityId":facility,
        "addressLine":"3 Civic Road","city":"Chiang Mai","postalCode":"50000"})),
        None,
    )
    .unwrap();
    let draft = author
        .start_proposal(&action, &input, &key(&format!("journey-start-{index}")))
        .await
        .unwrap()
        .value;
    (facility, draft)
}

async fn start_proposal(
    fixture: &client_http::ClientFixture,
    breg_url: &Url,
    idp: &MockIdp,
    index: u8,
) -> (String, BRegProposal) {
    let (facility, draft) = start_draft(fixture, breg_url, idp, index).await;
    let author = author_client(breg_url, idp);
    let submit = author
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &key(&format!("journey-submit-{index}")),
        )
        .unwrap();
    let submitted = author.execute_proposal(&submit).await.unwrap().value;
    (facility, submitted)
}

fn author_token(idp: &MockIdp, subject: &str) -> String {
    minted(
        idp,
        json!(BREG_AUDIENCE),
        subject,
        "author-client",
        "registry:facility:correction:submit",
        "human",
        Some("facility-administration"),
    )
}

fn author_client(url: &Url, idp: &MockIdp) -> BaseRegistryClient {
    BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
        url.clone(),
    ))
    .unwrap()
    .with_bearer_token(BearerToken::new(author_token(idp, "facility-author")).unwrap())
}

async fn progress_status(author: &BaseRegistryClient, proposal: &BRegProposal) -> Value {
    let observed = author
        .read_proposal_review_status_with_progress(proposal)
        .await
        .unwrap()
        .value;
    serde_json::to_value(observed).unwrap()
}
fn minted(
    idp: &MockIdp,
    audience: Value,
    subject: &str,
    client: &str,
    scope: &str,
    kind: &str,
    purpose: Option<&str>,
) -> String {
    let mut claims = json!({"aud":audience,"sub":subject,"azp":client,"registry_principal":subject,
        "scope":scope,"registry_actor_kind":kind,"jurisdiction":"zone-a"});
    if let Some(purpose) = purpose {
        claims["registry_purpose"] = json!(purpose);
    }
    idp.mint_token(claims)
}
async fn post_review(url: &Url, token: &str, body: &Value, key: &str) -> (StatusCode, Value) {
    let response = registry_platform_httputil::reqwest_client()
        .post(url.join("v1/review-requests").unwrap())
        .bearer_auth(token)
        .query(&[("accessProfile", "requester")])
        .header("idempotency-key", key)
        .json(body)
        .send()
        .await
        .unwrap();
    let status = response.status();
    (status, response.json().await.unwrap())
}

async fn pattern_tasks(
    url: &Url,
    tokens: &(String, String),
    profile: &str,
    queue: &str,
) -> Vec<Value> {
    let response = registry_platform_httputil::reqwest_client()
        .get(
            url.join(&format!("v1/review-tasks?queue={queue}&limit=25"))
                .unwrap(),
        )
        .bearer_auth(&tokens.0)
        .query(&[("accessProfile", profile)])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", tokens.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let status = response.status();
    let page: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{page}");
    page["items"].as_array().unwrap().clone()
}

async fn pattern_decide(
    url: &Url,
    tokens: &(String, String),
    profile: &str,
    task: &Value,
    key_prefix: &str,
    decision: Value,
) {
    let task_id = task["taskId"].as_str().unwrap();
    let claimed = registry_platform_httputil::reqwest_client()
        .post(
            url.join(&format!("v1/review-tasks/{task_id}/claim"))
                .unwrap(),
        )
        .bearer_auth(&tokens.0)
        .query(&[("accessProfile", profile)])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", tokens.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", task["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", format!("{key_prefix}-claim"))
        .send()
        .await
        .unwrap();
    let status = claimed.status();
    let claimed: Value = claimed.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{claimed}");
    let decided = registry_platform_httputil::reqwest_client()
        .post(
            url.join(&format!("v1/review-tasks/{task_id}/decisions"))
                .unwrap(),
        )
        .bearer_auth(&tokens.0)
        .query(&[("accessProfile", profile)])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", tokens.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", claimed["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", format!("{key_prefix}-decision"))
        .json(&json!({"decision":decision}))
        .send()
        .await
        .unwrap();
    assert_eq!(decided.status(), StatusCode::NO_CONTENT);
}

async fn pattern_claim_refused(
    url: &Url,
    tokens: &(String, String),
    profile: &str,
    task: &Value,
    key: &str,
    code: &str,
) {
    let task_id = task["taskId"].as_str().unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .post(
            url.join(&format!("v1/review-tasks/{task_id}/claim"))
                .unwrap(),
        )
        .bearer_auth(&tokens.0)
        .query(&[("accessProfile", profile)])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", tokens.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", task["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", key)
        .send()
        .await
        .unwrap();
    let status = response.status();
    let problem: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::FORBIDDEN, "{problem}");
    assert_eq!(problem["code"], code, "{problem}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_current_source_approval_patterns_preserve_independence_and_breg_authority() {
    for (index, pattern) in [
        ApprovalPattern::SingleReviewer,
        ApprovalPattern::TwoPeer,
        ApprovalPattern::TechnicalThenAuthorization,
    ]
    .into_iter()
    .enumerate()
    {
        native_current_source_approval_pattern(pattern, index as u8 + 20, None).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_submit_with_an_empty_action_label_omits_the_review_title() {
    native_current_source_approval_pattern(ApprovalPattern::SingleReviewer, 23, Some("")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_exchanged_source_token_reads_context_only_where_breg_admits_its_authority() {
    const AUTHORITY: &str = "https://people.example.test";
    for (index, breg_authorities, admitted) in [
        (24, BTreeMap::new(), false),
        (
            25,
            BTreeMap::from([(
                "casework-human".to_owned(),
                vec!["https://other.example.test".to_owned()],
            )]),
            false,
        ),
        (
            26,
            BTreeMap::from([("casework-human".to_owned(), vec![AUTHORITY.to_owned()])]),
            true,
        ),
    ] {
        exchanged_source_token_journey(index, breg_authorities, AUTHORITY, admitted).await;
    }
}

async fn exchanged_source_token_journey(
    index: u8,
    breg_authorities: BTreeMap<String, Vec<String>>,
    authority: &str,
    admitted: bool,
) {
    let mut source = canonical_source();
    source["actions"]["correct-address"]["execution"]["proposal"]["reviewContext"]["fields"] =
        json!({"currentAddressLine":{"type":"record","input":"facility","field":"address-line"}});
    let reviewer = &mut source["accessProfiles"]["proposal-reviewer"];
    reviewer["permissions"]["proposals"][0]["readableContextFields"] =
        json!(["currentAddressLine"]);
    reviewer["permissions"]["records"][0]["readableFields"] = json!(["address-line"]);
    let journey = start_current_source_with(
        source,
        "correct-address",
        ApprovalPattern::SingleReviewer,
        breg_authorities,
        AttachmentVerification::Disabled,
    )
    .await;
    let (_, proposal) =
        start_proposal(&journey.fixture, &journey.breg_url, &journey.idp, index).await;
    assert!(
        registry_breg::review_store::run_review_authority_once_for_test(
            &journey.fixture.pool,
            &journey.authorities,
            &journey.fixture.mutations,
        )
        .await
        .unwrap()
    );
    let direct = journey.human("reviewer-one", "casework:staff");
    let exchanged = journey.idp.mint_token(json!({
        "aud": BREG_AUDIENCE, "sub": "reviewer-one", "azp": "casework-human",
        "registry_principal": "reviewer-one", "scope": "registry:proposal:review",
        "registry_actor_kind": "human", "jurisdiction": "zone-a",
        "registry_purpose": "facility-review", "registry_assertion_issuer": authority,
    }));
    let tasks = pattern_tasks(&journey.casework_url, &direct, "staff", "reviews").await;
    assert_eq!(tasks.len(), 1);
    let http = registry_platform_httputil::reqwest_client();
    let breg_context = journey
        .breg_url
        .join(&format!("v1/proposals/{}/review-context", proposal.id()))
        .unwrap();
    let casework_context = journey
        .casework_url
        .join(&format!(
            "v1/review-tasks/{}/context",
            tasks[0]["taskId"].as_str().unwrap()
        ))
        .unwrap();
    let read_breg = |token: &str| {
        http.get(breg_context.clone())
            .bearer_auth(token)
            .query(&[("accessProfile", "proposal-reviewer")])
    };
    let read_casework = |source_token: &str| {
        http.get(casework_context.clone())
            .bearer_auth(&direct.0)
            .query(&[("accessProfile", "staff")])
            .header(
                "registry-source-authorization",
                format!("Bearer {source_token}"),
            )
            .header("registry-source-profile", "proposal-reviewer")
    };

    // The same person's direct token reads both, so only the assertion
    // authority separates it from the exchanged token.
    for request in [read_breg(&direct.1), read_casework(&direct.1)] {
        let visible = request.send().await.unwrap();
        assert_eq!(visible.status(), StatusCode::OK);
        assert!(visible.text().await.unwrap().contains("1 Main Road"));
    }

    let breg = read_breg(&exchanged).send().await.unwrap();
    let breg_status = breg.status();
    let breg_body = breg.text().await.unwrap();
    let casework = read_casework(&exchanged).send().await.unwrap();
    let casework_status = casework.status();
    let casework_body = casework.text().await.unwrap();
    if admitted {
        assert_eq!(breg_status, StatusCode::OK, "{breg_body}");
        assert_eq!(casework_status, StatusCode::OK, "{casework_body}");
        let context: Value = serde_json::from_str(&casework_body).unwrap();
        assert_eq!(
            context["context"]["projection"]["display"],
            json!({"currentAddressLine":"1 Main Road"}),
        );
    } else {
        assert_eq!(breg_status, StatusCode::UNAUTHORIZED, "{breg_body}");
        assert_eq!(casework_status, StatusCode::NOT_FOUND, "{casework_body}");
        for body in [&breg_body, &casework_body] {
            for withheld in ["1 Main Road", "currentAddressLine", authority] {
                assert!(!body.contains(withheld), "{body}");
            }
        }
    }
    journey.finish().await;
}

struct CurrentSourceJourney {
    idp: MockIdp,
    fixture: client_http::ClientFixture,
    breg_url: Url,
    casework_url: Url,
    breg_server: tokio::task::JoinHandle<()>,
    casework_server: tokio::task::JoinHandle<()>,
    admin: tokio_postgres::Client,
    schema: String,
    binding: registry_review_client::PolicyBinding,
    authorities: ReviewAuthorityRegistry,
    live_approval: Arc<LiveApproval>,
    _scratch: tempfile::TempDir,
}

async fn start_current_source(
    source: Value,
    action_id: &str,
    pattern: ApprovalPattern,
) -> CurrentSourceJourney {
    start_current_source_with(
        source,
        action_id,
        pattern,
        BTreeMap::new(),
        AttachmentVerification::Disabled,
    )
    .await
}

/// Start both services with BReg's `assertionIssuers` and its content check of
/// uploaded files. Casework never lists an authority of its own.
async fn start_current_source_with(
    mut source: Value,
    action_id: &str,
    pattern: ApprovalPattern,
    breg_assertion_issuers: BTreeMap<String, Vec<String>>,
    verification: AttachmentVerification,
) -> CurrentSourceJourney {
    let idp = MockIdp::start().await;
    let scratch = tempfile::tempdir().unwrap();
    let initial = compile(&source);
    let exported = export_action(&initial, action_id);
    let project = approval_pattern_project(scratch.path(), &idp, &exported, pattern);
    let binding = project.compile_policy(pattern.id()).unwrap().binding();
    source["actions"][action_id]["execution"]["proposal"]["review"]["policy"] =
        serde_json::to_value(&binding).unwrap();
    let registry = compile(&source);
    let native = export_action(&registry, action_id);
    let live_approval = Arc::new(LiveApproval::default());
    let approval_for_fixture = Arc::clone(&live_approval);
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry,
        claims("fixture:seed", "facility-administration"),
        move |service| {
            service
                .with_proposal_review_substitute_for_test(
                    review_binding_for_policy("facility-registry", pattern.id()),
                    approval_for_fixture,
                )
                .with_attachment_verification(verification)
        },
    )
    .await;
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![BREG_AUDIENCE.into()]);
    verifier.allowed_clients = vec![
        "casework-service".into(),
        "casework-human".into(),
        "registrar-client".into(),
        "author-client".into(),
    ];
    verifier.assertion_issuers = breg_assertion_issuers;
    let authenticator = RegistryAuthenticator::new(
        &fixture.registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap();
    let (breg_url, breg_server) = serve(authenticated_router(
        fixture.service(),
        Arc::new(authenticator),
    ))
    .await;
    let status_token = minted(
        &idp,
        json!(BREG_AUDIENCE),
        "casework-service",
        "casework-service",
        "registry:proposal:review-status",
        "service",
        Some("facility-review"),
    );
    let provider = Arc::new(
        BregContextProvider::new(
            "facility".into(),
            native,
            BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
                breg_url.clone(),
            ))
            .unwrap()
            .with_bearer_token(BearerToken::new(status_token).unwrap()),
            "casework-review-status".into(),
        )
        .unwrap(),
    );
    let (store, admin, schema) = casework_store().await;
    admin
        .execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('reviewers',1)",
            &[],
        )
        .await
        .unwrap();
    for queue in project.queues.iter().map(|queue| queue.id.as_str()) {
        admin.execute("INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES($1,'reviewers',1)", &[&queue]).await.unwrap();
    }
    for subject in [
        "facility-author",
        "reviewer-one",
        "reviewer-two",
        "authorizer-one",
    ] {
        admin.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('reviewers',$1,$2,'staff')", &[&idp.issuer(), &subject]).await.unwrap();
    }
    let service = CaseworkService::new(
        store,
        project.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![CASEWORK_AUDIENCE.into()]);
    verifier.allowed_clients = vec!["facility-registry".into(), "casework-human".into()];
    let casework_auth = CaseworkAuthenticator::new(
        &project,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier,
            keys: Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
            )),
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .expect("one issuer entry")
    .with_human_source_audiences(BTreeMap::from([("facility".into(), BREG_AUDIENCE.into())]));
    let (casework_url, casework_server) = serve(casework_router(HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        ),
        service,
        authenticator: Arc::new(casework_auth),
        project: Arc::new(project),
    }))
    .await;
    let producer = minted(
        &idp,
        json!(CASEWORK_AUDIENCE),
        "facility-review-producer",
        "facility-registry",
        "casework:reviews:request",
        "service",
        None,
    );
    live_approval
        .casework
        .set((
            ReviewClient::new(
                registry_review_client::ReviewClientConfig::new_without_peer_policy(
                    casework_url.clone(),
                ),
            )
            .unwrap(),
            HttpBearerToken::new(producer.clone()).unwrap(),
        ))
        .unwrap();
    let authority = Arc::new(
        ReviewAuthorityClient::new(
            "casework".into(),
            ReviewClient::new(
                registry_review_client::ReviewClientConfig::new_without_peer_policy(
                    casework_url.clone(),
                ),
            )
            .unwrap(),
            Arc::new(StaticToken::new(producer).unwrap()),
            "requester".into(),
            "facility-registry".into(),
            7,
            None,
            None,
        )
        .unwrap(),
    );
    let authorities =
        ReviewAuthorityRegistry::new(BTreeMap::from([("casework".into(), authority)])).unwrap();
    CurrentSourceJourney {
        idp,
        fixture,
        breg_url,
        casework_url,
        breg_server,
        casework_server,
        admin,
        schema,
        binding,
        authorities,
        live_approval,
        _scratch: scratch,
    }
}

impl CurrentSourceJourney {
    fn human(&self, subject: &str, scopes: &str) -> (String, String) {
        (
            minted(
                &self.idp,
                json!(CASEWORK_AUDIENCE),
                subject,
                "casework-human",
                scopes,
                "human",
                Some("facility-review"),
            ),
            minted(
                &self.idp,
                json!(BREG_AUDIENCE),
                subject,
                "casework-human",
                "registry:proposal:review",
                "human",
                Some("facility-review"),
            ),
        )
    }

    async fn finish(self) {
        self.casework_server.abort();
        self.breg_server.abort();
        self.admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.schema))
            .await
            .unwrap();
        self.fixture.finish().await;
    }
}

async fn native_current_source_approval_pattern(
    pattern: ApprovalPattern,
    index: u8,
    label: Option<&str>,
) {
    let mut source = canonical_source();
    if matches!(pattern, ApprovalPattern::SingleReviewer) {
        source["actions"]["correct-address"]["execution"]["proposal"]["reviewContext"]["fields"] = json!({"currentAddressLine":{"type":"record","input":"facility","field":"address-line"}});
        let reviewer = &mut source["accessProfiles"]["proposal-reviewer"];
        reviewer["permissions"]["proposals"][0]["readableContextFields"] =
            json!(["currentAddressLine"]);
        reviewer["permissions"]["records"][0]["readableFields"] = json!(["address-line"]);
        let mut context_only = reviewer.clone();
        context_only["permissions"]
            .as_object_mut()
            .unwrap()
            .remove("records")
            .expect("the reviewer has a Record Get grant");
        source["accessProfiles"]["proposal-reviewer-context-only"] = context_only;
    }
    let action = source["actions"]["correct-address"]
        .as_object_mut()
        .unwrap();
    if let Some(label) = label {
        action.insert("label".to_owned(), json!(label));
    } else {
        action
            .remove("label")
            .expect("the maintained Action authors a label");
    }
    let journey = start_current_source(source, "correct-address", pattern).await;
    let CurrentSourceJourney {
        fixture,
        idp,
        breg_url,
        casework_url,
        admin,
        binding,
        authorities,
        live_approval,
        ..
    } = &journey;
    let (_, proposal) = start_proposal(fixture, breg_url, idp, index).await;
    assert_eq!(proposal.title(), label);
    let proposal_id = Uuid::parse_str(proposal.id()).unwrap();
    assert!(
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            authorities,
            &fixture.mutations,
        )
        .await
        .unwrap()
    );
    let row = fixture.database.admin.query_one("SELECT state,accepted_binding,create_request FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "accepted", "{:?}", pattern);
    let accepted: registry_review_client::ReviewRequestAccepted =
        serde_json::from_value(row.get(1)).unwrap();
    let create_request: Value = row.get(2);
    assert!(create_request.get("title").is_none());
    let initiator_subject = create_request["initiator"]["subject"]
        .as_str()
        .expect("BReg submits the verified Proposal initiator");
    admin.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('reviewers',$1,$2,'staff') ON CONFLICT DO NOTHING", &[&idp.issuer(), &initiator_subject]).await.unwrap();
    assert_eq!(&accepted.policy, binding);
    assert!(
        !fixture
            .mutations
            .run_automatic_proposal_once_for_test()
            .await
            .unwrap(),
        "pending {:?} review must not mutate BReg",
        pattern
    );

    let human = |subject: &str, scopes: &str| journey.human(subject, scopes);
    let initiator = human(
        initiator_subject,
        &format!("casework:{}", pattern.first_profile()),
    );
    let initiator_tasks = pattern_tasks(
        casework_url,
        &initiator,
        pattern.first_profile(),
        pattern.first_queue(),
    )
    .await;
    assert!(!initiator_tasks.is_empty());
    pattern_claim_refused(
        casework_url,
        &initiator,
        pattern.first_profile(),
        &initiator_tasks[0],
        "pattern-initiator-claim",
        "review.initiator-excluded",
    )
    .await;

    match pattern {
        ApprovalPattern::SingleReviewer => {
            let reviewer = human("reviewer-one", "casework:staff");
            let tasks = pattern_tasks(casework_url, &reviewer, "staff", "reviews").await;
            assert_eq!(tasks.len(), 1);
            let context_only_profile = "proposal-reviewer-context-only";
            let metadata = BaseRegistryClient::new(
                BaseRegistryClientConfig::new_without_peer_policy(breg_url.clone()),
            )
            .unwrap()
            .with_bearer_token(BearerToken::new(reviewer.1.clone()).unwrap())
            .registry_contract(Some(context_only_profile))
            .await
            .unwrap()
            .value;
            metadata
                .select_proposal_review_context(context_only_profile, "correct-address")
                .expect("the context-only profile advertises the Proposal context grant");
            let task_id = tasks[0]["taskId"].as_str().unwrap();
            let context_url = casework_url
                .join(&format!("v1/review-tasks/{task_id}/context"))
                .unwrap();
            let http = registry_platform_httputil::reqwest_client();
            let read_context = |profile| {
                http.get(context_url.clone())
                    .bearer_auth(&reviewer.0)
                    .query(&[("accessProfile", "staff")])
                    .header(
                        "registry-source-authorization",
                        format!("Bearer {}", reviewer.1),
                    )
                    .header("registry-source-profile", profile)
            };
            let concealed = read_context(context_only_profile).send().await.unwrap();
            assert_eq!(concealed.status(), StatusCode::NOT_FOUND);
            assert!(!concealed.text().await.unwrap().contains("1 Main Road"));
            let visible = read_context("proposal-reviewer").send().await.unwrap();
            assert_eq!(visible.status(), StatusCode::OK);
            let context: Value = visible.json().await.unwrap();
            assert_eq!(
                context["context"]["projection"]["display"],
                json!({"currentAddressLine":"1 Main Road"}),
            );
            pattern_decide(
                casework_url,
                &reviewer,
                "staff",
                &tasks[0],
                "single-reviewer",
                json!({"type":"approve","outcome":"approved"}),
            )
            .await;
        }
        ApprovalPattern::TwoPeer => {
            let first = human("reviewer-one", "casework:staff");
            let tasks = pattern_tasks(casework_url, &first, "staff", "reviews").await;
            assert_eq!(tasks.len(), 2);
            pattern_decide(
                casework_url,
                &first,
                "staff",
                &tasks[0],
                "two-peer-first",
                json!({"type":"approve","outcome":"approved"}),
            )
            .await;
            assert!(!fixture
                .mutations
                .run_automatic_proposal_once_for_test()
                .await
                .unwrap());
            let repeated_reviewer_tasks =
                pattern_tasks(casework_url, &first, "staff", "reviews").await;
            assert_eq!(repeated_reviewer_tasks.len(), 1);
            pattern_claim_refused(
                casework_url,
                &first,
                "staff",
                &repeated_reviewer_tasks[0],
                "two-peer-repeat-claim",
                "review.distinct-approver-required",
            )
            .await;
            let second = human("reviewer-two", "casework:staff");
            let tasks = pattern_tasks(casework_url, &second, "staff", "reviews").await;
            assert_eq!(tasks.len(), 1);
            pattern_decide(
                casework_url,
                &second,
                "staff",
                &tasks[0],
                "two-peer-second",
                json!({"type":"approve","outcome":"approved"}),
            )
            .await;
        }
        ApprovalPattern::TechnicalThenAuthorization => {
            let technical = human(
                "reviewer-one",
                "casework:technical-reviewer casework:authorizer",
            );
            let tasks = pattern_tasks(
                casework_url,
                &technical,
                "technical-reviewer",
                "technical-checks",
            )
            .await;
            assert_eq!(tasks.len(), 1);
            pattern_decide(
                casework_url,
                &technical,
                "technical-reviewer",
                &tasks[0],
                "technical-advice",
                json!({"type":"reject","outcome":"rejected","reason":"the technical check found a discrepancy"}),
            )
            .await;
            assert!(
                !fixture
                    .mutations
                    .run_automatic_proposal_once_for_test()
                    .await
                    .unwrap(),
                "advisory rejection is not BReg mutation authority"
            );
            let repeated_reviewer_tasks =
                pattern_tasks(casework_url, &technical, "authorizer", "authorizations").await;
            assert_eq!(repeated_reviewer_tasks.len(), 1);
            pattern_claim_refused(
                casework_url,
                &technical,
                "authorizer",
                &repeated_reviewer_tasks[0],
                "technical-repeat-claim",
                "operation.not-authorized",
            )
            .await;
            let authorizer = human("authorizer-one", "casework:authorizer");
            let tasks =
                pattern_tasks(casework_url, &authorizer, "authorizer", "authorizations").await;
            assert_eq!(tasks.len(), 1);
            pattern_decide(
                casework_url,
                &authorizer,
                "authorizer",
                &tasks[0],
                "technical-authorization",
                json!({"type":"approve","outcome":"approved"}),
            )
            .await;
        }
    }

    let (review_client, token) = live_approval.casework.get().unwrap();
    let ReviewResultResponse::Available(result) = review_client
        .result(ReviewAuth::new(token, "requester"), &accepted)
        .await
        .unwrap()
    else {
        panic!("{:?} must produce a terminal result", pattern);
    };
    assert_eq!(result.value.status, ReviewResultStatus::Approved);
    for _ in 0..8 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        let count = fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_results WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
        if count.get::<_, i64>(0) == 1 {
            break;
        }
    }
    assert!(
        fixture
            .mutations
            .run_automatic_proposal_once_for_test()
            .await
            .unwrap(),
        "approved {:?} review releases the independently authorized BReg application",
        pattern
    );
    let author = author_client(breg_url, idp);
    assert_eq!(
        author.read_proposal(&proposal).await.unwrap().value.state(),
        BRegProposalState::Applied,
        "{:?}",
        pattern
    );
    journey.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_proposal_requires_pinned_casework_approval_before_breg_apply() {
    Box::pin(native_proposal_journey("facility-registry")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_pairing_reports_explicit_producer_identity_mismatch() {
    Box::pin(native_proposal_journey("configured-breg-producer")).await;
}

async fn native_proposal_journey(producer_id: &'static str) {
    const TITLE: &str = " Review a facility address correction ";
    let idp = MockIdp::start().await;
    let scratch = tempfile::tempdir().unwrap();
    let initial = compile(&canonical_source());
    let exported = export(&initial);
    let project = project(scratch.path(), &idp, &exported);
    let binding = project
        .compile_policy("facility-address-review")
        .unwrap()
        .binding();
    let mut source = canonical_source();
    let correction = &mut source["actions"]["correct-address"];
    correction["label"] = json!(TITLE);
    correction["execution"]["proposal"]["review"]["policy"] =
        serde_json::to_value(&binding).unwrap();
    let author_profile = &mut source["accessProfiles"]["facility-correction-author"];
    let status_grant = author_profile["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .iter_mut()
        .find(|grant| grant["action"] == "correct-address")
        .unwrap();
    status_grant["readableReviewProgress"] = json!(true);
    let registry = compile(&source);
    let native = export(&registry);
    assert_eq!(
        native.contract, exported.contract,
        "the source schema does not depend on the Casework pin"
    );
    let live_approval = Arc::new(LiveApproval::default());
    let approval_for_fixture = Arc::clone(&live_approval);
    let casework_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let casework_url = Url::parse(&format!(
        "http://{}/",
        casework_listener.local_addr().unwrap()
    ))
    .unwrap();
    let producer = minted(
        &idp,
        json!(CASEWORK_AUDIENCE),
        "facility-review-producer",
        "facility-registry",
        "casework:reviews:request",
        "service",
        None,
    );
    let authority = ReviewAuthorityClient::new(
        "casework".into(),
        ReviewClient::new(
            registry_review_client::ReviewClientConfig::new_without_peer_policy(
                casework_url.clone(),
            ),
        )
        .unwrap(),
        Arc::new(StaticToken::new(producer.clone()).unwrap()),
        "requester".into(),
        producer_id.into(),
        7,
        None,
        None,
    )
    .unwrap();
    let authorities = Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([("casework".into(), Arc::new(authority))]))
            .unwrap(),
    );
    let authorities_for_fixture = Arc::clone(&authorities);
    let fixture = client_http::ClientFixture::start_with_mutations(
        registry,
        claims("fixture:seed", "facility-administration"),
        move |service| {
            service.with_proposal_review_substitute_for_test(
                authorities_for_fixture,
                approval_for_fixture,
            )
        },
    )
    .await;
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![BREG_AUDIENCE.into()]);
    verifier.allowed_clients = vec![
        "casework-service".into(),
        "casework-human".into(),
        "other-service".into(),
        "registrar-client".into(),
        "author-client".into(),
    ];
    let authenticator = RegistryAuthenticator::new(
        &fixture.registry,
        verifier,
        Arc::new(JwksFetcher::new_with_fetch_url_policy(
            idp.jwks_uri(),
            JwksFetcherConfig::defaults(),
            registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
        )),
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".into())),
    )
    .unwrap();
    let batch_reads = Arc::new(AtomicUsize::new(0));
    let scalar_reads = Arc::new(AtomicUsize::new(0));
    let source_unavailable = Arc::new(AtomicBool::new(false));
    let source_outage = source_unavailable.clone();
    let batch_counter = batch_reads.clone();
    let scalar_counter = scalar_reads.clone();
    let (breg_url, breg_server) = serve(
        authenticated_router(fixture.service(), Arc::new(authenticator)).layer(
            axum::middleware::from_fn(
                move |request: axum::extract::Request, next: axum::middleware::Next| {
                    let batch = batch_counter.clone();
                    let scalar = scalar_counter.clone();
                    let unavailable = source_outage.clone();
                    async move {
                        if request.uri().path() == "/v1/proposals/review-context" {
                            batch.fetch_add(1, Ordering::SeqCst);
                        } else if request.uri().path().ends_with("/review-context") {
                            scalar.fetch_add(1, Ordering::SeqCst);
                        }
                        if unavailable.load(Ordering::SeqCst) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                        next.run(request).await
                    }
                },
            ),
        ),
    )
    .await;
    let (facility, proposal) = start_proposal(&fixture, &breg_url, &idp, 1).await;
    let author = author_client(&breg_url, &idp);
    let pending = progress_status(&author, &proposal).await;
    assert_eq!(pending["handoff"]["state"], "pending");
    assert!(pending.get("progressCode").is_none());
    let status_token = minted(
        &idp,
        json!(BREG_AUDIENCE),
        "casework-service",
        "casework-service",
        "registry:proposal:review-status",
        "service",
        Some("facility-review"),
    );
    let breg_client = BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
        breg_url.clone(),
    ))
    .unwrap()
    .with_bearer_token(BearerToken::new(status_token).unwrap());
    let provider = Arc::new(
        BregContextProvider::new(
            "facility".into(),
            native,
            breg_client,
            "casework-review-status".into(),
        )
        .unwrap(),
    );
    let (store, admin, schema) = casework_store().await;
    admin
        .execute(
            "INSERT INTO casework_teams(team_id,revision) VALUES('reviewers',1)",
            &[],
        )
        .await
        .unwrap();
    admin.execute("INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('review','reviewers',1)", &[]).await.unwrap();
    admin.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('reviewers',$1,'reviewer-one','staff')", &[&idp.issuer()]).await.unwrap();
    admin.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('reviewers',$1,'supervisor-one','supervisor')", &[&idp.issuer()]).await.unwrap();
    let service = CaseworkService::new(
        store.clone(),
        project.clone(),
        [provider as Arc<dyn ReviewContextProvider>],
    )
    .unwrap();
    let mut verifier = oidc_verifier_config(idp.issuer(), vec![CASEWORK_AUDIENCE.into()]);
    verifier.allowed_clients = vec![
        "facility-registry".into(),
        "casework-human".into(),
        "other-service".into(),
    ];
    let casework_auth = CaseworkAuthenticator::new(
        &project,
        vec![CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier,
            keys: Arc::new(JwksFetcher::new_with_fetch_url_policy(
                idp.jwks_uri(),
                JwksFetcherConfig::defaults(),
                registry_platform_httputil::FetchUrlPolicy::https_or_loopback(),
            )),
            declared: DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .expect("one issuer entry")
    .with_human_source_audiences(BTreeMap::from([("facility".into(), BREG_AUDIENCE.into())]));
    let progress_reads = Arc::new(AtomicUsize::new(0));
    let progress_unavailable = Arc::new(AtomicBool::new(false));
    let progress_counter = Arc::clone(&progress_reads);
    let unavailable = Arc::clone(&progress_unavailable);
    let retention_service = service.clone();
    // The journey reads the refusal counter to tell which side refused.
    let refusals =
        Arc::new(registry_platform_authcommon::RefusalRecorder::new("casework").unwrap());
    let casework =
        registry_casework::router_with_recorder(
            HttpState {
                posture: registry_platform_config::PostureReport::new(
                    registry_platform_config::DeclaredPosture {
                        posture: registry_platform_config::Posture::Production,
                        source: registry_platform_config::PostureSource::Flag,
                    },
                ),
                service,
                authenticator: Arc::new(casework_auth),
                project: Arc::new(project.clone()),
            },
            Arc::clone(&refusals),
        )
        .layer(axum::middleware::from_fn(
            move |request: axum::extract::Request, next: axum::middleware::Next| {
                let count = Arc::clone(&progress_counter);
                let unavailable = Arc::clone(&unavailable);
                async move {
                    if request.uri().query().is_some_and(|query| {
                        query.split('&').any(|pair| pair == "include=progress")
                    }) {
                        count.fetch_add(1, Ordering::SeqCst);
                        if unavailable.load(Ordering::SeqCst) {
                            return StatusCode::SERVICE_UNAVAILABLE.into_response();
                        }
                    }
                    next.run(request).await
                }
            },
        ));
    let casework_server =
        tokio::spawn(async move { axum::serve(casework_listener, casework).await.unwrap() });
    let proposal_id = Uuid::parse_str(proposal.id()).unwrap();
    let row = fixture.database.admin.query_one("SELECT create_request FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
    let create: Value = row.get(0);
    assert_eq!(create["policy"], serde_json::to_value(&binding).unwrap());
    assert_eq!(create["subject"]["id"], proposal.id());
    assert_eq!(create["title"], TITLE);
    assert_eq!(
        create["subject"]["digest"],
        proposal.effect_digest().unwrap()
    );
    assert!(live_approval
        .casework
        .set((
            ReviewClient::new(
                registry_review_client::ReviewClientConfig::new_without_peer_policy(
                    casework_url.clone(),
                )
            )
            .unwrap(),
            HttpBearerToken::new(producer.clone()).unwrap(),
        ))
        .is_ok());
    let logs = ReviewLogs::default();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_max_level(tracing::Level::WARN)
        .with_writer(logs.clone())
        .finish();
    assert!(
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .with_subscriber(subscriber)
        .await
        .unwrap()
    );
    let row = fixture.database.admin.query_one("SELECT state,accepted_binding,last_error_code FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
    if producer_id != "facility-registry" {
        assert_eq!(
            row.get::<_, Option<String>>(2).as_deref(),
            Some("producer-identity-mismatch"),
            "an explicit configured producer mismatch must be distinct from uncertain delivery"
        );
        assert_eq!(row.get::<_, String>(0), "failed");
        let output = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
        let event: Value = output
            .lines()
            .filter(|line| line.contains("producer-identity-mismatch"))
            .map(|line| serde_json::from_str(line).unwrap())
            .next()
            .expect("bounded operator mismatch diagnostic");
        assert_eq!(event["fields"]["configured_producer_id"], producer_id);
        assert_eq!(event["fields"]["provider_producer_id"], "facility-registry");
        assert!(event.to_string().len() < 2048);
        for canary in [
            &producer,
            proposal.id(),
            &facility,
            "3 Civic Road",
            "Chiang Mai",
            casework_url.as_str(),
        ] {
            assert!(
                !output.contains(canary),
                "operator logs withhold submission bodies, credentials and source identifiers"
            );
        }

        assert!(row.get::<_, Option<Value>>(1).is_none());
        assert_eq!(
            fixture
                .database
                .admin
                .query_one(
                    "SELECT count(*) FROM registry_internal.registry_proposal_review_results",
                    &[]
                )
                .await
                .unwrap()
                .get::<_, i64>(0),
            0,
            "mismatched acceptance cannot become application evidence"
        );
        casework_server.abort();
        breg_server.abort();
        admin
            .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
            .await
            .unwrap();
        fixture.finish().await;
        return;
    }
    assert_eq!(
        row.get::<_, String>(0),
        "accepted",
        "{:?}",
        row.get::<_, Option<String>>(2)
    );
    let accepted: registry_review_client::ReviewRequestAccepted =
        serde_json::from_value(row.get(1)).unwrap();
    assert_eq!(accepted.subject.id, proposal.id());
    let plain = serde_json::to_value(
        author
            .read_proposal_review_status(&proposal)
            .await
            .unwrap()
            .value,
    )
    .unwrap();
    let other_status = registry_platform_httputil::reqwest_client()
        .get(
            breg_url
                .join(&format!(
                    "v1/proposals/{}/review-status?accessProfile=facility-correction-author&include=progress",
                    proposal.id()
                ))
                .unwrap(),
        )
        .bearer_auth(author_token(&idp, "another-facility-applicant"))
        .send()
        .await
        .unwrap();
    assert_eq!(other_status.status(), StatusCode::NOT_FOUND);
    assert_eq!(progress_reads.load(Ordering::SeqCst), 0);

    let mut initial = progress_status(&author, &proposal).await;
    assert_eq!(
        initial.as_object_mut().unwrap().remove("progressCode"),
        Some(json!("initial-verification"))
    );
    assert_eq!(
        initial, plain,
        "the projection only adds the configured code"
    );
    assert_eq!(progress_reads.load(Ordering::SeqCst), 1);
    let initial_proposal = author.read_proposal(&proposal).await.unwrap().value;
    let other = minted(
        &idp,
        json!(CASEWORK_AUDIENCE),
        "other-service",
        "other-service",
        "casework:reviews:request",
        "service",
        None,
    );
    let (status, _) = post_review(&casework_url, &other, &create, "other-producer").await;
    assert!(status == StatusCode::FORBIDDEN || status == StatusCode::NOT_FOUND);
    let human = (
        minted(
            &idp,
            json!(CASEWORK_AUDIENCE),
            "reviewer-one",
            "casework-human",
            "casework:staff",
            "human",
            Some("facility-review"),
        ),
        minted(
            &idp,
            json!(BREG_AUDIENCE),
            "reviewer-one",
            "casework-human",
            "registry:proposal:review",
            "human",
            Some("facility-review"),
        ),
    );
    let (_, batch_proposal) = start_proposal(&fixture, &breg_url, &idp, 99).await;
    assert!(
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations
        )
        .await
        .unwrap()
    );
    let extra_id = Uuid::parse_str(batch_proposal.id()).unwrap();
    let extra_row = fixture.database.admin.query_one(
        "SELECT accepted_binding FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&extra_id]).await.unwrap();
    let extra_accepted: registry_review_client::ReviewRequestAccepted =
        serde_json::from_value(extra_row.get(0)).unwrap();
    batch_reads.store(0, Ordering::SeqCst);
    scalar_reads.store(0, Ordering::SeqCst);
    let page = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join("v1/review-tasks?queue=review&limit=25")
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page: Value = page.json().await.unwrap();
    assert_eq!(page["items"].as_array().unwrap().len(), 2);
    assert_eq!(
        batch_reads.load(Ordering::SeqCst),
        1,
        "two unique BReg subjects use one bounded exchange"
    );
    assert_eq!(
        scalar_reads.load(Ordering::SeqCst),
        0,
        "the inbox sends no scalar context exchange"
    );
    let supervisor = (
        minted(
            &idp,
            json!(CASEWORK_AUDIENCE),
            "supervisor-one",
            "casework-human",
            "casework:supervisor",
            "human",
            Some("facility-review"),
        ),
        minted(
            &idp,
            json!(BREG_AUDIENCE),
            "supervisor-one",
            "casework-human",
            "registry:proposal:review",
            "human",
            Some("facility-review"),
        ),
    );
    let batch_task = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["requestId"] == extra_accepted.request_id.to_string())
        .unwrap();
    pattern_decide(
        &casework_url,
        &human,
        "staff",
        batch_task,
        "native-progress-return-review",
        json!({"type":"approve","outcome":"approved"}),
    )
    .await;
    assert_eq!(
        progress_status(&author, &batch_proposal).await["progressCode"],
        "final-validation"
    );
    let supervisor_tasks = pattern_tasks(&casework_url, &supervisor, "supervisor", "review").await;
    let batch_validation = supervisor_tasks
        .iter()
        .find(|task| task["requestId"] == extra_accepted.request_id.to_string())
        .unwrap();
    pattern_decide(
        &casework_url,
        &supervisor,
        "supervisor",
        batch_validation,
        "native-progress-return-validation",
        json!({"type":"changes-requested","outcome":"changes-requested","reason":"Verify the corrected address"}),
    )
    .await;
    assert!(progress_status(&author, &batch_proposal)
        .await
        .get("progressCode")
        .is_none());
    for _ in 0..8 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        if progress_status(&author, &batch_proposal).await["result"]["state"] == "changes-requested"
        {
            break;
        }
    }
    let returned = author.read_proposal(&batch_proposal).await.unwrap().value;
    let revise = author
        .prepare_proposal(
            &returned,
            "revise",
            json!({}),
            &key("native-progress-revise"),
        )
        .unwrap();
    let revised = author.execute_proposal(&revise).await.unwrap().value;
    let submit = author
        .prepare_proposal(
            &revised,
            "submit",
            json!({}),
            &key("native-progress-resubmit"),
        )
        .unwrap();
    let resubmitted = author.execute_proposal(&submit).await.unwrap().value;
    let pending_round = progress_status(&author, &resubmitted).await;
    assert_eq!(pending_round["submissionVersion"], 2);
    assert_eq!(pending_round["handoff"]["state"], "pending");
    assert!(pending_round.get("progressCode").is_none());
    for _ in 0..8 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        if progress_status(&author, &resubmitted).await["handoff"]["state"] == "accepted" {
            break;
        }
    }
    let new_round = progress_status(&author, &resubmitted).await;
    assert_eq!(new_round["submissionVersion"], 2);
    assert_eq!(new_round["progressCode"], "initial-verification");
    assert_ne!(
        new_round["requestId"],
        extra_accepted.request_id.to_string()
    );
    let new_request_id = new_round["requestId"].as_str().unwrap();
    let cancellation = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-requests/{new_request_id}/cancel"))
                .unwrap(),
        )
        .bearer_auth(&producer)
        .query(&[("accessProfile", "requester")])
        .header("idempotency-key", "batch-canary-cancel")
        .json(&json!({"subject":{
            "source":new_round["subject"]["source"],
            "type":new_round["subject"]["subjectType"],
            "id":new_round["subject"]["id"],
            "version":new_round["subject"]["version"],
            "digest":new_round["subject"]["digest"],
        },"reason":"batch proof complete"}))
        .send()
        .await
        .unwrap();
    assert!(
        cancellation.status().is_success(),
        "synthetic batch cancellation returned {}",
        cancellation.status()
    );
    let task = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["subject"]["id"] == proposal.id())
        .unwrap();
    assert_eq!(task["title"], TITLE);
    assert_eq!(task["heldByCaller"], false);
    let id = task["taskId"].as_str().unwrap();
    let response = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let status = response.status();
    let shown: Value = response.json().await.unwrap();
    assert_eq!(status, StatusCode::OK, "{shown}");
    assert_eq!(shown["subject"]["id"], proposal.id(), "{shown}");
    assert_eq!(shown["title"], TITLE);
    let context = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!("v1/review-tasks/{id}/context"))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(context.status(), StatusCode::OK);
    let context: Value = context.json().await.unwrap();
    assert_eq!(context["subject"]["id"], proposal.id(), "{context}");
    assert_eq!(context["title"], TITLE);
    assert_eq!(
        context["context"]["projection"]["display"]["facilityId"], facility,
        "{context}"
    );
    assert!(
        !fixture
            .mutations
            .run_automatic_proposal_once_for_test()
            .await
            .unwrap(),
        "a submitted review cannot grant BReg application authority"
    );
    // Run the adopter example against the same live BReg and Casework routers.
    use std::io::Write;
    let mut auth_header = tempfile::NamedTempFile::new_in(scratch.path()).unwrap();
    writeln!(auth_header, "Authorization: Bearer {}", human.0).unwrap();
    let mut source_header = tempfile::NamedTempFile::new_in(scratch.path()).unwrap();
    writeln!(
        source_header,
        "Registry-Source-Authorization: Bearer {}\nRegistry-Source-Profile: proposal-reviewer",
        human.1
    )
    .unwrap();
    let mut example = std::process::Command::new("bash");
    example
        .arg(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/casework/examples/canonical-review/approve-task.sh"
        ))
        .args([casework_url.as_str(), id])
        .arg(auth_header.path())
        .arg(source_header.path());
    let example = tokio::task::spawn_blocking(move || example.output())
        .await
        .unwrap()
        .expect("run the canonical staff review example");
    assert!(
        example.status.success(),
        "staff review example failed: {}",
        String::from_utf8_lossy(&example.stderr)
    );
    let receipt: Value = serde_json::from_slice(&example.stdout).unwrap();
    assert_eq!(receipt["decision"], "approve");
    assert_eq!(receipt["outcome"], "approved");
    assert_eq!(receipt["policy"], serde_json::to_value(&binding).unwrap());
    assert!(receipt.get("reason").is_none());
    assert!(receipt.get("result").is_none());
    let final_stage = progress_status(&author, &proposal).await;
    assert_eq!(final_stage["progressCode"], "final-validation");
    assert_eq!(final_stage["requestId"], accepted.request_id.to_string());
    let after_stage_change = author.read_proposal(&proposal).await.unwrap().value;
    assert_eq!(after_stage_change.state(), BRegProposalState::Submitted);
    assert_eq!(after_stage_change.revision(), initial_proposal.revision());
    progress_unavailable.store(true, Ordering::SeqCst);
    let unavailable = progress_status(&author, &proposal).await;
    assert_eq!(unavailable["handoff"]["state"], "accepted");
    assert_eq!(unavailable["result"]["state"], "pending");
    assert!(unavailable.get("progressCode").is_none());
    progress_unavailable.store(false, Ordering::SeqCst);
    let supervisor_page = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join("v1/review-tasks?queue=review&limit=25")
                .unwrap(),
        )
        .bearer_auth(&supervisor.0)
        .query(&[("accessProfile", "supervisor")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", supervisor.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(supervisor_page.status(), StatusCode::OK);
    let supervisor_page: Value = supervisor_page.json().await.unwrap();
    let supervisor_task = supervisor_page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["requestId"] == accepted.request_id.to_string())
        .expect("the second-stage native Proposal task is reviewable");
    let supervisor_task_id = supervisor_task["taskId"].as_str().unwrap().to_owned();
    let supervisor_claim = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-tasks/{supervisor_task_id}/claim"))
                .unwrap(),
        )
        .bearer_auth(&supervisor.0)
        .query(&[("accessProfile", "supervisor")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", supervisor.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", supervisor_task["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "native-supervisor-claim")
        .send()
        .await
        .unwrap();
    let supervisor_claim_status = supervisor_claim.status();
    let supervisor_claim: Value = supervisor_claim.json().await.unwrap();
    assert_eq!(
        supervisor_claim_status,
        StatusCode::OK,
        "{supervisor_claim}"
    );
    let supervisor_task_url = casework_url
        .join(&format!("v1/review-tasks/{supervisor_task_id}"))
        .unwrap();
    let http = registry_platform_httputil::reqwest_client();
    let read_task = |source_token: &str| {
        http.get(supervisor_task_url.clone())
            .bearer_auth(&supervisor.0)
            .query(&[("accessProfile", "supervisor")])
            .header(
                "registry-source-authorization",
                format!("Bearer {source_token}"),
            )
            .header("registry-source-profile", "proposal-reviewer")
    };
    let detail = read_task(&supervisor.1).send().await.unwrap();
    let detail_status = detail.status();
    let detail: Value = detail.json().await.unwrap();
    assert_eq!(detail_status, StatusCode::OK, "{detail}");
    assert_eq!(detail["taskId"], supervisor_task_id);
    assert_eq!(detail["revision"], supervisor_claim["revision"]);
    assert_eq!(detail["state"], supervisor_claim["state"]);
    assert_eq!(
        detail["state"]["held"]["holder"]["subject"],
        "supervisor-one"
    );
    assert_eq!(detail["heldByCaller"], true);
    assert_eq!(detail["heldByCaller"], supervisor_claim["heldByCaller"]);

    let unscoped_supervisor_source = minted(
        &idp,
        json!(BREG_AUDIENCE),
        "supervisor-one",
        "casework-human",
        "registry:other",
        "human",
        Some("facility-review"),
    );
    let concealed = read_task(&unscoped_supervisor_source).send().await.unwrap();
    assert_eq!(concealed.status(), StatusCode::NOT_FOUND);
    let retained = admin
        .query_one(
            "SELECT revision, state, holder_subject FROM casework_review_tasks WHERE task_id=$1",
            &[&Uuid::parse_str(&supervisor_task_id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(
        retained.get::<_, i64>(0),
        detail["revision"].as_i64().unwrap()
    );
    assert_eq!(retained.get::<_, String>(1), "claimed");
    assert_eq!(retained.get::<_, String>(2), "supervisor-one");

    let supervisor_decision = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-tasks/{supervisor_task_id}/decisions"))
                .unwrap(),
        )
        .bearer_auth(&supervisor.0)
        .query(&[("accessProfile", "supervisor")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", supervisor.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", supervisor_claim["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "native-supervisor-approve")
        .json(&json!({"decision":{"type":"approve","outcome":"approved"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(supervisor_decision.status(), StatusCode::NO_CONTENT);
    let (review_client, review_token) = live_approval.casework.get().unwrap();
    let ReviewResultResponse::Available(result) = review_client
        .result(ReviewAuth::new(review_token, "requester"), &accepted)
        .await
        .unwrap()
    else {
        panic!("the producer must read its actual terminal Casework result");
    };
    assert_eq!(result.value.status, ReviewResultStatus::Approved);
    for _ in 0..8 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        let row = fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_results WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
        if row.get::<_, i64>(0) == 1 {
            break;
        }
    }
    let applied_work = fixture
        .mutations
        .run_automatic_proposal_once_for_test()
        .await
        .unwrap();
    let state = fixture.database.admin.query_one("SELECT state,result_poll_attempts,next_result_poll_at<=transaction_timestamp() FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
    let results = fixture.database.admin.query_one("SELECT count(*) FROM registry_internal.registry_proposal_review_results WHERE proposal_id=$1", &[&proposal_id]).await.unwrap();
    assert!(
        applied_work,
        "review state={}, poll_attempts={}, poll_due={}, result_rows={}",
        state.get::<_, String>(0),
        state.get::<_, i32>(1),
        state.get::<_, bool>(2),
        results.get::<_, i64>(0)
    );
    let applied = author.read_proposal(&proposal).await.unwrap().value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    let count = progress_reads.load(Ordering::SeqCst);
    let terminal = progress_status(&author, &applied).await;
    assert_eq!(terminal["result"]["state"], "approved");
    assert!(terminal.get("progressCode").is_none());
    assert_eq!(progress_reads.load(Ordering::SeqCst), count);
    let decided_task = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let decided_task_status = decided_task.status();
    let decided_task: Value = decided_task.json().await.unwrap();
    assert_eq!(decided_task_status, StatusCode::OK, "{decided_task}");
    assert_eq!(decided_task["taskId"], id, "{decided_task}");
    assert_eq!(decided_task["state"], "decided", "{decided_task}");
    let retained = admin
        .query_one(
            "SELECT result_erased_at IS NULL,result_available_until>now() \
             FROM casework_review_requests WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap();
    assert!(retained.get::<_, bool>(0));
    assert!(retained.get::<_, bool>(1));
    let retained_context = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!("v1/review-tasks/{id}/context"))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let retained_context_status = retained_context.status();
    let retained_context: Value = retained_context.json().await.unwrap();
    assert_eq!(
        retained_context_status,
        StatusCode::OK,
        "the recorded decision author retains the exact source context while the terminal result is available: {retained_context}"
    );
    assert_eq!(retained_context["taskId"], id, "{retained_context}");
    assert_eq!(
        retained_context["requestId"],
        accepted.request_id.to_string(),
        "{retained_context}"
    );
    assert_eq!(
        retained_context["subject"], create["subject"],
        "{retained_context}"
    );
    assert_eq!(
        retained_context["requesterReference"], create["requesterReference"],
        "{retained_context}"
    );
    assert_eq!(
        retained_context["policy"],
        serde_json::to_value(&binding).unwrap(),
        "{retained_context}"
    );
    assert_eq!(
        retained_context["policyClosure"]["identity"],
        serde_json::to_value(&binding).unwrap(),
        "{retained_context}"
    );
    assert_eq!(
        retained_context["policyClosure"]["context"],
        json!({
            "mode":"current-source",
            "provider":"facility",
            "contract":exported.contract
        }),
        "{retained_context}"
    );
    assert_eq!(
        retained_context["context"]["reference"], context["context"]["reference"],
        "{retained_context}"
    );
    assert_eq!(
        retained_context["context"]["bindingStatus"], "current",
        "{retained_context}"
    );
    assert_eq!(
        retained_context["context"]["projection"]["binding"], create["subject"],
        "{retained_context}"
    );
    assert_eq!(
        retained_context["context"]["projection"]["displayReference"],
        context["context"]["projection"]["displayReference"],
        "{retained_context}"
    );
    assert_eq!(
        retained_context["context"]["projection"]["display"],
        json!({
            "facilityId":facility,
            "currentAddressLine":"3 Civic Road",
            "changes":[{
                "recordId":facility,
                "operation":"patch",
                "before":{
                    "address-line":"1 Main Road",
                    "city":"Bangkok",
                    "postal-code":"10200"
                },
                "after":{
                    "address-line":"3 Civic Road",
                    "city":"Chiang Mai",
                    "postal-code":"50000"
                }
            }],
            "supportingDocument":null
        }),
        "{retained_context}"
    );
    // Another current team member with the same BReg source authority is not
    // the decision's author, so the retained context stays not found and is
    // indistinguishable from an unknown task.
    admin.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('reviewers',$1,'reviewer-two','staff')", &[&idp.issuer()]).await.unwrap();
    let other_reviewer = (
        minted(
            &idp,
            json!(CASEWORK_AUDIENCE),
            "reviewer-two",
            "casework-human",
            "casework:staff",
            "human",
            Some("facility-review"),
        ),
        minted(
            &idp,
            json!(BREG_AUDIENCE),
            "reviewer-two",
            "casework-human",
            "registry:proposal:review",
            "human",
            Some("facility-review"),
        ),
    );
    let context_body = |task: String, tokens: (String, String)| {
        let url = casework_url
            .join(&format!("v1/review-tasks/{task}/context"))
            .unwrap();
        async move {
            let response = registry_platform_httputil::reqwest_client()
                .get(url)
                .bearer_auth(&tokens.0)
                .query(&[("accessProfile", "staff")])
                .header(
                    "registry-source-authorization",
                    format!("Bearer {}", tokens.1),
                )
                .header("registry-source-profile", "proposal-reviewer")
                .send()
                .await
                .unwrap();
            let status = response.status();
            (status, response.json::<Value>().await.unwrap())
        }
    };
    let other_task = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&other_reviewer.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", other_reviewer.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let other_task_status = other_task.status();
    let other_task: Value = other_task.json().await.unwrap();
    assert_eq!(other_task_status, StatusCode::OK, "{other_task}");
    assert_eq!(other_task["state"], "decided", "{other_task}");
    let (other_context_status, mut other_context) =
        context_body(id.to_string(), other_reviewer.clone()).await;
    assert_eq!(
        other_context_status,
        StatusCode::NOT_FOUND,
        "a non-author reviewer cannot read the retained context: {other_context}"
    );
    assert_eq!(
        other_context["code"], "request.not-found",
        "{other_context}"
    );
    let (unknown_context_status, mut unknown_context) =
        context_body(Uuid::new_v4().to_string(), other_reviewer.clone()).await;
    assert_eq!(unknown_context_status, StatusCode::NOT_FOUND);
    // Each response carries its own trace id; everything else must match.
    for body in [&mut other_context, &mut unknown_context] {
        let trace = body
            .as_object_mut()
            .unwrap()
            .remove("traceId")
            .expect("problem body carries a trace id");
        assert!(trace.is_string(), "{trace}");
    }
    assert_eq!(
        other_context, unknown_context,
        "a non-author refusal matches an unknown task"
    );
    let casework_only_human = minted(
        &idp,
        json!(CASEWORK_AUDIENCE),
        "reviewer-one",
        "casework-human",
        "casework:staff",
        "human",
        None,
    );
    source_unavailable.store(true, Ordering::SeqCst);
    let source_reads_before =
        batch_reads.load(Ordering::SeqCst) + scalar_reads.load(Ordering::SeqCst);
    let retained_task = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&casework_only_human)
        .query(&[("accessProfile", "staff")])
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let retained_task_status = retained_task.status();
    let retained_task: Value = retained_task.json().await.unwrap();
    assert_eq!(retained_task_status, StatusCode::OK, "{retained_task}");
    assert_eq!(retained_task["taskId"], id, "{retained_task}");
    assert_eq!(retained_task["state"], "decided", "{retained_task}");
    assert_eq!(retained_task["heldByCaller"], false);
    assert_eq!(retained_task["title"], TITLE);
    assert_eq!(
        batch_reads.load(Ordering::SeqCst) + scalar_reads.load(Ordering::SeqCst),
        source_reads_before
    );
    source_unavailable.store(false, Ordering::SeqCst);
    let missing_source_context = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!("v1/review-tasks/{id}/context"))
                .unwrap(),
        )
        .bearer_auth(&casework_only_human)
        .query(&[("accessProfile", "staff")])
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(missing_source_context.status(), StatusCode::UNAUTHORIZED);
    let missing_source_problem: Value = missing_source_context.json().await.unwrap();
    assert_eq!(
        missing_source_problem["code"],
        "source-authorization.required"
    );
    let unscoped_breg_source = minted(
        &idp,
        json!(BREG_AUDIENCE),
        "reviewer-one",
        "casework-human",
        "registry:other",
        "human",
        Some("facility-review"),
    );
    let concealed_context = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!("v1/review-tasks/{id}/context"))
                .unwrap(),
        )
        .bearer_auth(&casework_only_human)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {unscoped_breg_source}"),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(concealed_context.status(), StatusCode::NOT_FOUND);

    // A reviewer outside the record's jurisdiction passes Casework and is
    // refused by BReg's row boundary. The answer matches an unknown task and
    // carries no source value, and the operator's counter names the source.
    let source_refusals = || refusals.counter().get(&["source-authority"]).unwrap_or(0);
    let local_refusals = || refusals.counter().get(&["visibility"]).unwrap_or(0);
    let (source_before, local_before) = (source_refusals(), local_refusals());
    let out_of_jurisdiction = idp.mint_token(json!({"aud":BREG_AUDIENCE,"sub":"reviewer-one",
        "azp":"casework-human","registry_principal":"reviewer-one",
        "scope":"registry:proposal:review","registry_actor_kind":"human",
        "jurisdiction":"zone-b","registry_purpose":"facility-review"}));
    let (status, mut refused) =
        context_body(id.to_string(), (human.0.clone(), out_of_jurisdiction)).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");
    let (_, mut unknown) = context_body(Uuid::new_v4().to_string(), human.clone()).await;
    for body in [&mut refused, &mut unknown] {
        body.as_object_mut().unwrap().remove("traceId");
    }
    assert_eq!(refused, unknown, "a source refusal matches an unknown task");
    for value in ["1 Main Road", "zone-a", "Bangkok"] {
        assert!(!refused.to_string().contains(value), "{refused}");
    }
    assert_eq!(source_refusals(), source_before + 1);
    // The unknown task is Casework's own concealment.
    assert_eq!(local_refusals(), local_before + 1);
    let retained_note = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-requests/{}/notes", accepted.request_id))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header("idempotency-key", "native-retained-note")
        .json(&json!({"audience":"reviewers","note":"decision archived"}))
        .send()
        .await
        .unwrap();
    let retained_note_status = retained_note.status();
    let retained_note: Value = retained_note.json().await.unwrap();
    assert!(retained_note_status.is_success(), "{retained_note}");
    let retained_history = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!(
                    "v1/review-requests/{}/history",
                    accepted.request_id
                ))
                .unwrap(),
        )
        .bearer_auth(&casework_only_human)
        .query(&[("accessProfile", "staff")])
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let retained_history_status = retained_history.status();
    let retained_history: Value = retained_history.json().await.unwrap();
    assert_eq!(
        retained_history_status,
        StatusCode::OK,
        "{retained_history}"
    );
    assert!(
        retained_history["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|entry| entry["eventId"] == retained_note["eventId"]),
        "{retained_history}"
    );
    let former_reviewer = minted(
        &idp,
        json!(CASEWORK_AUDIENCE),
        "former-reviewer",
        "casework-human",
        "casework:staff",
        "human",
        None,
    );
    let unauthorized_terminal_task = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&former_reviewer)
        .query(&[("accessProfile", "staff")])
        .send()
        .await
        .unwrap();
    assert_eq!(unauthorized_terminal_task.status(), StatusCode::NOT_FOUND);
    // A decided task stays listed while BReg still shows the applied
    // Proposal to the reader, although it is no longer reviewable there.
    let decided_list = |path: &'static str, tokens: (String, String), profile: &'static str| {
        let url = casework_url.join(path).unwrap();
        async move {
            let response = registry_platform_httputil::reqwest_client()
                .get(url)
                .bearer_auth(&tokens.0)
                .query(&[("accessProfile", profile)])
                .header(
                    "registry-source-authorization",
                    format!("Bearer {}", tokens.1),
                )
                .header("registry-source-profile", "proposal-reviewer")
                .send()
                .await
                .unwrap();
            let status = response.status();
            let page: Value = response.json().await.unwrap();
            assert_eq!(status, StatusCode::OK, "{page}");
            page
        }
    };
    let own = decided_list(
        "v1/review-tasks/own-decisions?queue=review",
        human.clone(),
        "staff",
    )
    .await;
    assert!(
        own["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["taskId"] == id && row["title"] == TITLE),
        "the reviewer's own decision stays listed after BReg applied: {own}"
    );
    let supervised = decided_list(
        "v1/review-tasks/supervision?queue=review",
        supervisor.clone(),
        "supervisor",
    )
    .await;
    assert!(
        supervised["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["taskId"] == id),
        "the supervisor still sees the decided task after BReg applied: {supervised}"
    );
    // Backdate the whole 30-day retention window so expiry remains after
    // completion even when the preceding HTTP checks take less than a second.
    admin
        .execute(
            "UPDATE casework_review_requests SET terminal_at=now()-interval '31 days', \
             result_available_until=now()-interval '1 day' WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap();
    let expired_task = registry_platform_httputil::reqwest_client()
        .get(casework_url.join(&format!("v1/review-tasks/{id}")).unwrap())
        .bearer_auth(&casework_only_human)
        .query(&[("accessProfile", "staff")])
        .send()
        .await
        .unwrap();
    assert_eq!(expired_task.status(), StatusCode::NOT_FOUND);
    assert_eq!(
        admin
            .query_one(
                "SELECT title FROM casework_review_requests WHERE request_id=$1",
                &[&accepted.request_id],
            )
            .await
            .unwrap()
            .get::<_, Option<String>>(0)
            .as_deref(),
        Some(TITLE)
    );
    retention_service.erase_expired_reviews().await.unwrap();
    let erased = admin
        .query_one(
            "SELECT title, requester_reference = submission_digest
         FROM casework_review_requests WHERE request_id=$1",
            &[&accepted.request_id],
        )
        .await
        .unwrap();
    assert_eq!(erased.get::<_, Option<String>>(0), None);
    assert!(erased.get::<_, bool>(1));
    let (_, pending_proposal) = start_proposal(&fixture, &breg_url, &idp, 2).await;
    let pending_id = Uuid::parse_str(pending_proposal.id()).unwrap();
    let row = fixture.database.admin.query_one("SELECT create_request FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&pending_id]).await.unwrap();
    let pending_create: Value = row.get(0);
    assert_eq!(
        pending_create["policy"],
        serde_json::to_value(&binding).unwrap()
    );
    for _ in 0..12 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        let row = fixture.database.admin.query_one("SELECT state FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&pending_id]).await.unwrap();
        if row.get::<_, String>(0) == "accepted" {
            break;
        }
    }
    let row = fixture.database.admin.query_one("SELECT state,accepted_binding,last_error_code FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&pending_id]).await.unwrap();
    assert_eq!(
        row.get::<_, String>(0),
        "accepted",
        "{:?}",
        row.get::<_, Option<String>>(2)
    );
    let pending_accepted: registry_review_client::ReviewRequestAccepted =
        serde_json::from_value(row.get(1)).unwrap();
    let page = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join("v1/review-tasks?queue=review&limit=25")
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page: Value = page.json().await.unwrap();
    let pending_task = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["requestId"] == pending_accepted.request_id.to_string())
        .expect("the pending native Proposal is reviewable before supersession");
    let pending_task_id = pending_task["taskId"].as_str().unwrap().to_owned();
    let pending_revision = pending_task["revision"].as_i64().unwrap();
    let mut changed = pending_create.clone();
    changed["subject"]["version"] = json!("999");
    changed["requesterReference"] = json!("forged-version");
    let (status, moved) =
        post_review(&casework_url, &producer, &changed, "moved-binding-pending").await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");
    let ReviewResultResponse::Available(superseded) = review_client
        .result(
            ReviewAuth::new(review_token, "requester"),
            &pending_accepted,
        )
        .await
        .unwrap()
    else {
        panic!("the original pending review must have a terminal result after supersession");
    };
    assert_eq!(superseded.value.status, ReviewResultStatus::Superseded);
    let original = admin
        .query_one(
            "SELECT lifecycle FROM casework_review_requests WHERE request_id=$1",
            &[&pending_accepted.request_id],
        )
        .await
        .unwrap();
    assert_eq!(original.get::<_, String>(0), "superseded");
    let closed = admin
        .query_one(
            "SELECT state FROM casework_review_tasks WHERE task_id=$1",
            &[&Uuid::parse_str(&pending_task_id).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(closed.get::<_, String>(0), "closed");
    let claim = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-tasks/{pending_task_id}/claim"))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header("if-match", format!("\"{pending_revision}\""))
        .header("idempotency-key", "superseded-claim")
        .send()
        .await
        .unwrap();
    assert_eq!(claim.status(), StatusCode::NOT_FOUND);
    let replacement_id = Uuid::parse_str(moved["requestId"].as_str().unwrap()).unwrap();
    let replacement = admin
        .query_one(
            "SELECT lifecycle,subject_version FROM casework_review_requests WHERE request_id=$1",
            &[&replacement_id],
        )
        .await
        .unwrap();
    assert_eq!(replacement.get::<_, String>(0), "reviewing");
    assert_eq!(replacement.get::<_, String>(1), "999");
    let source_still_pending = author.read_proposal(&pending_proposal).await.unwrap().value;
    assert_eq!(source_still_pending.state(), BRegProposalState::Submitted);
    assert_eq!(
        source_still_pending.submission_version(),
        pending_proposal.submission_version()
    );
    assert_eq!(
        source_still_pending.effect_digest(),
        pending_proposal.effect_digest()
    );
    let page = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join("v1/review-tasks?queue=review&limit=25")
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page: Value = page.json().await.unwrap();
    assert!(
        page["items"]
            .as_array()
            .unwrap()
            .iter()
            .all(
                |task| task["requestId"] != pending_accepted.request_id.to_string()
                    && task["requestId"] != replacement_id.to_string()
            ),
        "neither the superseded task nor forged binding is visible: {page}"
    );
    let (_, rejected_proposal) = start_proposal(&fixture, &breg_url, &idp, 3).await;
    let rejected_id = Uuid::parse_str(rejected_proposal.id()).unwrap();
    for _ in 0..12 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        let row = fixture.database.admin.query_one("SELECT state FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&rejected_id]).await.unwrap();
        if row.get::<_, String>(0) == "accepted" {
            break;
        }
    }
    let row = fixture.database.admin.query_one("SELECT state,accepted_binding FROM registry_internal.registry_proposal_review_submissions WHERE proposal_id=$1", &[&rejected_id]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), "accepted");
    let rejected_accepted: registry_review_client::ReviewRequestAccepted =
        serde_json::from_value(row.get(1)).unwrap();
    let page = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join("v1/review-tasks?queue=review&limit=25")
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    assert_eq!(page.status(), StatusCode::OK);
    let page: Value = page.json().await.unwrap();
    let rejected_task = page["items"]
        .as_array()
        .unwrap()
        .iter()
        .find(|task| task["requestId"] == rejected_accepted.request_id.to_string())
        .expect("the third native Proposal is reviewable");
    let rejected_task_id = rejected_task["taskId"].as_str().unwrap().to_owned();
    let claimed = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-tasks/{rejected_task_id}/claim"))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", rejected_task["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "native-reject-claim")
        .send()
        .await
        .unwrap();
    let claim_status = claimed.status();
    let claimed: Value = claimed.json().await.unwrap();
    assert_eq!(claim_status, StatusCode::OK, "{claimed}");
    let decided = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!("v1/review-tasks/{rejected_task_id}/decisions"))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header(
            "if-match",
            format!("\"{}\"", claimed["revision"].as_i64().unwrap()),
        )
        .header("idempotency-key", "native-reject")
        .json(&json!({"decision":{"type":"reject","outcome":"rejected",
            "reason":"the address does not match the survey","publicReason":"address not confirmed"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(decided.status(), StatusCode::NO_CONTENT);
    for _ in 0..8 {
        registry_breg::review_store::run_review_authority_once_for_test(
            &fixture.pool,
            &authorities,
            &fixture.mutations,
        )
        .await
        .unwrap();
        if author
            .read_proposal(&rejected_proposal)
            .await
            .unwrap()
            .value
            .state()
            == BRegProposalState::Rejected
        {
            break;
        }
    }
    assert_eq!(
        author
            .read_proposal(&rejected_proposal)
            .await
            .unwrap()
            .value
            .state(),
        BRegProposalState::Rejected
    );
    // The rejected Proposal is no longer reviewable at BReg; the reviewer
    // still annotates the settled request and reads its history.
    let note = registry_platform_httputil::reqwest_client()
        .post(
            casework_url
                .join(&format!(
                    "v1/review-requests/{}/notes",
                    rejected_accepted.request_id
                ))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .header("idempotency-key", "native-reject-note")
        .json(&json!({"audience":"reviewers","note":"survey copy filed"}))
        .send()
        .await
        .unwrap();
    let note_status = note.status();
    let note_body = note.text().await.unwrap();
    assert!(note_status.is_success(), "{note_status} {note_body}");
    let history = registry_platform_httputil::reqwest_client()
        .get(
            casework_url
                .join(&format!(
                    "v1/review-requests/{}/history",
                    rejected_accepted.request_id
                ))
                .unwrap(),
        )
        .bearer_auth(&human.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", human.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap();
    let history_status = history.status();
    let history: Value = history.json().await.unwrap();
    assert_eq!(history_status, StatusCode::OK, "{history}");
    assert!(
        !history["items"].as_array().unwrap().is_empty(),
        "{history}"
    );
    casework_server.abort();
    breg_server.abort();
    admin
        .batch_execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await
        .unwrap();
    fixture.finish().await;
}
