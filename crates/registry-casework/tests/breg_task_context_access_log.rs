// SPDX-License-Identifier: Apache-2.0
//! BReg's task-grant context read, reached through Casework's BReg context
//! provider after a live Casework acceptance, writes a subject access entry
//! for each Record it releases and is refused whole when it cannot.
//!
//! The test calls the provider's task-grant context read directly. It does
//! not drive Casework's task-grant preview or approve endpoints, which need
//! task templates and a signing task authority: the BReg route and the
//! cross-product client path are the real ones, not the whole staff journey.
#![cfg(feature = "postgres-test")]
#[path = "../../registry-breg/tests/support/client_http.rs"]
#[allow(dead_code)]
mod client_http;
#[path = "../../registry-breg/tests/support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use axum::Router;
use registry_breg::{
    api::{authenticated_router, VerifiedClaimValue, VerifiedRequestClaims},
    auth::{AuthorityClaimConfig, RegistryAuthenticator},
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource},
    mutation::MutationError,
    review_store::{ReviewAuthorityClient, ReviewAuthorityRegistry, ReviewResultSource},
};
use registry_breg_client::{
    BRegActionInvocationRequest, BRegCreateRequest, BRegDirectWrite, BRegIdempotencyKey,
    BRegRecordFormat, BaseRegistryClient, BaseRegistryClientConfig, BearerToken,
};
use registry_casework::{
    CaseworkAuthenticator, CaseworkIssuerVerifier, CaseworkService, DatabaseConfig, HttpState,
    PostgresStore,
};
use registry_casework_breg::{
    BregContextExport, BregContextProvider, DESCRIPTION_API_VERSION, DESCRIPTION_KIND,
};
use registry_casework_core::{
    CaseworkProject, ContentDigest, ReviewContextContract, ReviewContextError,
    ReviewContextIdentity, ReviewContextProvider, ServiceContextRequest,
};
use registry_platform_config::{DatabaseTransport, Gated, SecretProvider, SecretResolver};
use registry_platform_httputil::StaticToken;
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use registry_review_client::{ReviewClient, ReviewRequestAccepted};
use reqwest::Url;
use serde_json::{json, Map, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    sync::Arc,
};
use tokio::net::TcpListener;
use uuid::Uuid;

const BREG_AUDIENCE: &str = "urn:casework:facility-breg";
const CASEWORK_AUDIENCE: &str = "urn:casework:facility-review";
const SOURCE: &str = "facility-registry";
const TASK_PROFILE: &str = "casework-task-context";
const TASK_OPERATION: &str = "proposals.correct-address.get-task-grant-context";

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
    let artifacts = registry.artifacts();
    let index: Value = serde_json::from_slice(
        &artifacts
            .get("generated/review-context-schemas/index.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let entry = &index["correct-address"];
    let path = entry["path"].as_str().unwrap();
    let schema_bytes = String::from_utf8(artifacts.get(path).unwrap().bytes.clone()).unwrap();
    let schema: Value = serde_json::from_str(&schema_bytes).unwrap();
    let result = BregContextExport {
        api_version: DESCRIPTION_API_VERSION.into(),
        kind: DESCRIPTION_KIND.into(),
        source_namespace: SOURCE.into(),
        action_id: "correct-address".into(),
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
        "project":{"id":"facility-task-context","version":"1"},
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
            "stages":[{"id":"review","publicProgressCode":"initial-verification","queue":"review",
                "decidingProfiles":["staff"],"requiredApprovals":1,"excludeInitiator":true}],
            "retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":90},
            "displaySchema":{"$ref":"schemas/address.schema.json"},
            "outcomes":{"approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"},
                "rejected":{"label":"Reject","settlement":"rejected","reasonRequired":true,"publicReason":"required"}}}},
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

/// The facility package with an access log on the target Record type and a
/// service profile that may read the Record-backed context field.
fn source_with_task_context(binding: &Value) -> Value {
    let mut source = canonical_source();
    source["actions"]["correct-address"]["execution"]["proposal"]["review"]["policy"] =
        binding.clone();
    source["recordTypes"]["facility"]["accessLog"] = json!({"subjectField":"facility-code"});
    let same_jurisdiction = json!({"rowBoundarySet":"same-jurisdiction"});
    source["accessProfiles"][TASK_PROFILE] = json!({
        "actorKind":"service","principalClaim":"registry_principal",
        "requesterClients":["casework-service"],
        "requiredScopes":["registry:proposal:review-status"],"requiredPurposes":["facility-review"],
        "permissions":{
            "records":[{"recordType":"facility","operations":["get"],
                "readableFields":["address-line"],"rowBoundaries":same_jurisdiction}],
            "proposals":[{"action":"correct-address","operations":["get-task-grant-context"],
                "readableContextFields":["currentAddressLine"],
                "targets":[{"recordType":"facility","rowBoundaries":same_jurisdiction}]}]
        }
    });
    source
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

/// The test never applies, so no approval evidence is read.
struct NoResult;
#[async_trait::async_trait]
impl ReviewResultSource for NoResult {
    async fn approved_evidence(
        &self,
        _authority: &str,
        _accepted: &ReviewRequestAccepted,
    ) -> Result<registry_breg::review_integration::AcceptedReviewEvidence, MutationError> {
        Err(MutationError::Unavailable)
    }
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
    let schema = format!("breg_task_context_{}", Uuid::new_v4().simple());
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
    let name = format!("CASEWORK_TASK_CONTEXT_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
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

/// Seed one facility and submit one correction to it as its author.
async fn submitted_proposal(
    fixture: &client_http::ClientFixture,
    breg_url: &Url,
    idp: &MockIdp,
) -> (String, String) {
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
    let operator = fixture
        .http
        .client
        .create_record(
            &create,
            &BRegCreateRequest::new(map(
                json!({"operatorCode":"OP-TASK-1","status":"active","jurisdiction":"zone-a"}),
            ))
            .unwrap(),
            &key("task-context-operator"),
            BRegRecordFormat::Json,
        )
        .await
        .unwrap()
        .value
        .data
        .record_id;
    let client = |token: String| {
        BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
            breg_url.clone(),
        ))
        .unwrap()
        .with_bearer_token(BearerToken::new(token).unwrap())
    };
    let registrar = client(minted(
        idp,
        json!(BREG_AUDIENCE),
        "facility-registrar",
        "registrar-client",
        "registry:facility:register",
        "human",
        Some("facility-administration"),
    ));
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
        "facilityCode":"TASK-1","name":"Civic clinic","addressLine":"1 Main Road",
        "city":"Bangkok","postalCode":"10200","operatorId":operator,"jurisdiction":"zone-a"})),
        None,
    )
    .unwrap();
    let registered = registrar
        .invoke_action(&action, &registration, &key("task-context-register"))
        .await
        .unwrap()
        .value;
    let facility = registered.results()["facility"]
        .record_identifier()
        .to_string();
    let author = client(minted(
        idp,
        json!(BREG_AUDIENCE),
        "facility-author",
        "author-client",
        "registry:facility:correction:submit",
        "human",
        Some("facility-administration"),
    ));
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
        .start_proposal(&action, &input, &key("task-context-start"))
        .await
        .unwrap()
        .value;
    let submit = author
        .prepare_proposal(&draft, "submit", json!({}), &key("task-context-submit"))
        .unwrap();
    let submitted = author.execute_proposal(&submit).await.unwrap().value;
    (facility, submitted.id().to_owned())
}

struct Accepted {
    fixture: client_http::ClientFixture,
    provider: Arc<BregContextProvider>,
    request: ServiceContextRequest,
    facility: String,
    casework_admin: tokio_postgres::Client,
    casework_schema: String,
    servers: [tokio::task::JoinHandle<()>; 2],
}

impl Accepted {
    /// A submitted correction that Casework accepted for review, and the
    /// provider Casework uses to read its task-grant context from BReg.
    async fn start() -> Self {
        let idp = MockIdp::start().await;
        let scratch = tempfile::tempdir().unwrap();
        let exported = export(&compile(&canonical_source()));
        let project = project(scratch.path(), &idp, &exported);
        let binding = project
            .compile_policy("facility-address-review")
            .unwrap()
            .binding();
        let registry = compile(&source_with_task_context(
            &serde_json::to_value(&binding).unwrap(),
        ));
        let native = export(&registry);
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
            Arc::new(StaticToken::new(producer).unwrap()),
            "requester".into(),
            "facility-registry".into(),
            7,
            None,
            None,
        )
        .unwrap();
        let authorities = Arc::new(
            ReviewAuthorityRegistry::new(BTreeMap::from([(
                "casework".into(),
                Arc::new(authority),
            )]))
            .unwrap(),
        );
        let authorities_for_fixture = Arc::clone(&authorities);
        let fixture = client_http::ClientFixture::start_with_mutations(
            registry,
            claims("fixture:seed", "facility-administration"),
            move |service| {
                service.with_proposal_review_substitute_for_test(
                    authorities_for_fixture,
                    Arc::new(NoResult),
                )
            },
        )
        .await;
        let mut verifier = oidc_verifier_config(idp.issuer(), vec![BREG_AUDIENCE.into()]);
        verifier.allowed_clients = vec![
            "casework-service".into(),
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
        let (breg_url, breg_server) = serve(authenticated_router(
            fixture.service(),
            Arc::new(authenticator),
        ))
        .await;
        let (facility, proposal_id) = submitted_proposal(&fixture, &breg_url, &idp).await;

        let service_token = minted(
            &idp,
            json!(BREG_AUDIENCE),
            "casework-service",
            "casework-service",
            "registry:proposal:review-status",
            "service",
            Some("facility-review"),
        );
        let breg_client = BaseRegistryClient::new(
            BaseRegistryClientConfig::new_without_peer_policy(breg_url.clone()),
        )
        .unwrap()
        .with_bearer_token(BearerToken::new(service_token).unwrap());
        let provider = Arc::new(
            BregContextProvider::new(
                "facility".into(),
                native,
                breg_client,
                "casework-review-status".into(),
            )
            .unwrap()
            .with_task_grant_profile(TASK_PROFILE.into())
            .unwrap(),
        );
        let (store, casework_admin, casework_schema) = casework_store().await;
        casework_admin
            .execute(
                "INSERT INTO casework_teams(team_id,revision) VALUES('reviewers',1)",
                &[],
            )
            .await
            .unwrap();
        casework_admin
            .execute(
                "INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('review','reviewers',1)",
                &[],
            )
            .await
            .unwrap();
        let service = CaseworkService::new(
            store,
            project.clone(),
            [Arc::clone(&provider) as Arc<dyn ReviewContextProvider>],
        )
        .unwrap();
        let mut verifier = oidc_verifier_config(idp.issuer(), vec![CASEWORK_AUDIENCE.into()]);
        verifier.allowed_clients = vec!["facility-registry".into()];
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
        .expect("one issuer entry");
        let casework = registry_casework::router(HttpState {
            posture: registry_platform_config::PostureReport::new(
                registry_platform_config::DeclaredPosture {
                    posture: registry_platform_config::Posture::Production,
                    source: registry_platform_config::PostureSource::Flag,
                },
            ),
            service,
            authenticator: Arc::new(casework_auth),
            project: Arc::new(project),
        });
        let casework_server =
            tokio::spawn(async move { axum::serve(casework_listener, casework).await.unwrap() });

        assert!(
            registry_breg::review_store::run_review_authority_once_for_test(
                &fixture.pool,
                &authorities,
                &fixture.mutations,
            )
            .await
            .unwrap(),
            "BReg hands the submission to Casework"
        );
        let proposal = Uuid::parse_str(&proposal_id).unwrap();
        let row = fixture
            .database
            .admin
            .query_one(
                "SELECT state,accepted_binding FROM registry_internal.registry_proposal_review_submissions
                  WHERE proposal_id=$1",
                &[&proposal],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<_, String>(0), "accepted");
        let accepted: ReviewRequestAccepted =
            serde_json::from_value(row.get::<_, Value>(1)).unwrap();
        let task_id: Uuid = casework_admin
            .query_one(
                "SELECT task_id FROM casework_review_tasks WHERE request_id=$1",
                &[&accepted.request_id],
            )
            .await
            .unwrap()
            .get(0);
        let request = ServiceContextRequest {
            identity: ReviewContextIdentity {
                subject: accepted.subject,
                contract: exported.contract,
            },
            request_id: accepted.request_id,
            task_id,
            task_revision: 1,
            policy: accepted.policy,
            purpose: "task-grant-recheck".to_owned(),
            fields: vec!["currentAddressLine".to_owned()],
        };
        Self {
            fixture,
            provider,
            request,
            facility,
            casework_admin,
            casework_schema,
            servers: [breg_server, casework_server],
        }
    }

    /// The task-grant context entries written for the facility.
    async fn entries(&self) -> Vec<String> {
        self.fixture
            .database
            .admin
            .query(
                "SELECT requester || ' ' || operation_id || ' ' || coalesce(purpose,'')
                   FROM registry_internal.registry_subject_access_log
                  WHERE entity_id = 'facility' AND record_id = $1::text::uuid
                    AND operation_id = $2
                  ORDER BY accessed_at, event_id",
                &[&self.facility, &TASK_OPERATION],
            )
            .await
            .unwrap()
            .iter()
            .map(|row| row.get(0))
            .collect()
    }

    async fn all_entries(&self) -> i64 {
        self.fixture
            .database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_subject_access_log",
                &[],
            )
            .await
            .unwrap()
            .get(0)
    }

    async fn set_access_log_insert(&self, granted: bool) {
        let statement = if granted {
            "GRANT INSERT ON registry_internal.registry_subject_access_log TO"
        } else {
            "REVOKE INSERT ON registry_internal.registry_subject_access_log FROM"
        };
        self.fixture
            .database
            .admin
            .batch_execute(&format!(
                "{statement} \"{}\"",
                self.fixture.database.runtime_role.as_str()
            ))
            .await
            .unwrap();
    }

    async fn finish(self) {
        for server in self.servers {
            server.abort();
        }
        self.casework_admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", self.casework_schema))
            .await
            .unwrap();
        self.fixture.finish().await;
    }
}

const RELEASED: &str =
    "casework-service proposals.correct-address.get-task-grant-context facility-review";

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_grant_context_writes_one_subject_entry_per_released_record() {
    let accepted = Accepted::start().await;
    assert!(accepted.entries().await.is_empty());

    let observed = accepted
        .provider
        .task_grant_context(&accepted.request)
        .await
        .expect("Casework reads the task-grant context");
    assert!(observed.reviewable);
    assert_eq!(observed.fields["currentAddressLine"], "1 Main Road");
    assert_eq!(
        accepted.entries().await,
        [RELEASED],
        "one entry for the one facility the context released, under the service's attribution"
    );

    // A second read releases the facility again and writes a second entry.
    accepted
        .provider
        .task_grant_context(&accepted.request)
        .await
        .unwrap();
    assert_eq!(accepted.entries().await, [RELEASED, RELEASED]);
    accepted.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn task_grant_context_is_refused_whole_when_its_subject_entry_cannot_be_written() {
    let accepted = Accepted::start().await;
    let before = accepted.all_entries().await;

    accepted.set_access_log_insert(false).await;
    let refused = accepted
        .provider
        .task_grant_context(&accepted.request)
        .await;
    accepted.set_access_log_insert(true).await;
    assert!(
        matches!(refused, Err(ReviewContextError::Unavailable)),
        "nothing is released without its entry: {refused:?}"
    );
    assert_eq!(accepted.all_entries().await, before);

    // The refusal came from the entry alone: with it restored, the same read
    // releases the facility and writes its entry.
    accepted
        .provider
        .task_grant_context(&accepted.request)
        .await
        .unwrap();
    assert_eq!(accepted.entries().await, [RELEASED]);
    accepted.finish().await;
}
