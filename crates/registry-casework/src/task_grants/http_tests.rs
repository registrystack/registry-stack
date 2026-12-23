use super::*;
use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use registry_platform_config::{DatabaseTransport, Gated, SecretProvider, SecretResolver};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig, TokenVerifierConfig};
use std::collections::BTreeMap;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc,
};
use tokio::sync::Notify;
use tower::ServiceExt;

const ISSUER: &str = "https://task-token.test";
const SECRET: &[u8] = b"01234567890123456789012345678901";

struct Source {
    mode: Arc<AtomicUsize>,
    read_started: Arc<Notify>,
    read_continue: Arc<Notify>,
}
#[async_trait]
impl ReviewContextProvider for Source {
    fn provider_id(&self) -> &str {
        "source"
    }
    fn capabilities(&self) -> &[ReviewContextCapability] {
        &[
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
            ReviewContextCapability::TaskGrantContext,
        ]
    }
    async fn human_display(
        &self,
        request: HumanDisplayRequest<'_>,
    ) -> Result<HumanDisplayObservation, ReviewContextError> {
        match self.mode.load(Ordering::SeqCst) {
            3 => return Err(ReviewContextError::Denied),
            5 => return Err(ReviewContextError::Unavailable),
            7 => {
                self.read_started.notify_one();
                self.read_continue.notified().await;
            }
            _ => {}
        }
        Ok(HumanDisplayObservation {
            additional_forms: Default::default(),
            messages: None,
            office_unread_messages: None,
            answers: Default::default(),
            identity: request.identity.clone(),
            reviewable: true,
            display_reference: None,
            fields: BTreeMap::new(),
        })
    }
    async fn service_status(
        &self,
        identity: &ReviewContextIdentity,
    ) -> Result<ServiceStatusObservation, ReviewContextError> {
        Ok(ServiceStatusObservation {
            identity: identity.clone(),
            reviewable: true,
        })
    }
    async fn task_grant_context(
        &self,
        request: &ServiceContextRequest,
    ) -> Result<ServiceContextObservation, ReviewContextError> {
        assert_eq!(request.fields, ["person-reference"]);
        match self.mode.load(Ordering::SeqCst) {
            1 => return Err(ReviewContextError::Unavailable),
            4 => tokio::time::sleep(std::time::Duration::from_millis(1250)).await,
            6 => {
                self.read_started.notify_one();
                self.read_continue.notified().await;
            }
            _ => {}
        }
        let mut actual = request.clone();
        if self.mode.load(Ordering::SeqCst) == 9 {
            actual.identity.subject.version = "materially-changed-subject".into();
        }
        let person = if self.mode.load(Ordering::SeqCst) == 2 {
            "different-person"
        } else {
            "synthetic-person"
        };
        Ok(ServiceContextObservation {
            request: actual,
            reviewable: true,
            fields: BTreeMap::from([("person-reference".into(), json!(person))]),
        })
    }
}
fn context_contract() -> ReviewContextContract {
    ReviewContextContract {
        id: "source-context".into(),
        revision: ContentDigest::for_bytes(b"contract"),
        schema_digest: ContentDigest::for_bytes(
            &registry_platform_canonical_json::canonicalize_json(&context_schema()).unwrap(),
        ),
    }
}
fn context_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"properties":{"person-reference":{"type":"string","maxLength":128}}})
}

pub(super) fn source_token(subject: &str) -> String {
    token_claims(json!({
        "aud": "urn:source:test",
        "sub": subject,
        "azp": "source-client",
        "registry_actor_kind": "human",
        "scope": "source:read"
    }))
}

pub(super) fn token(subject: &str, client: &str, kind: &str, scope: &str) -> String {
    token_claims(json!({"sub":subject,"azp":client,"registry_actor_kind":kind,"scope":scope}))
}
fn token_claims(mut claims: Value) -> String {
    let now = Utc::now().timestamp();
    let object = claims.as_object_mut().unwrap();
    object.insert("iss".into(), json!(ISSUER));
    object.entry("aud").or_insert(json!("urn:casework:test"));
    object.insert("iat".into(), json!(now));
    object.insert("exp".into(), json!(now + 300));
    let mut header = Header::new(Algorithm::HS256);
    header.kid = Some("test".into());
    header.typ = Some("at+jwt".into());
    encode(&header, &claims, &EncodingKey::from_secret(SECRET)).unwrap()
}
pub(super) struct Fixture {
    pub(super) app: Router,
    pub(super) mode: Arc<AtomicUsize>,
    pub(super) read_started: Arc<Notify>,
    pub(super) read_continue: Arc<Notify>,
    pub(super) review_task: Uuid,
    profile_id: &'static str,
    template: TaskTemplate,
    pub(super) project: CaseworkProject,
    pub(super) admin: tokio_postgres::Client,
    pub(super) schema: String,
    pub(super) store: PostgresStore,
    audit: crate::AuditCapture,
}
impl Fixture {
    /// The store as the service uses it, reading the fixture's project as the
    /// active configuration.
    fn serving_store(&self) -> PostgresStore {
        let source = Arc::new(Source {
            mode: self.mode.clone(),
            read_started: self.read_started.clone(),
            read_continue: self.read_continue.clone(),
        }) as Arc<dyn ReviewContextProvider>;
        self.store.clone().with_current_configuration(
            Arc::new(self.project.clone()),
            Arc::new(BTreeMap::from([(source.provider_id().to_owned(), source)])),
        )
    }
}
fn review_summary_template(profile_id: &str, lifetime: u64) -> TaskTemplate {
    serde_json::from_value(json!({"id":"review-summary","version":"1","label":"Prepare review summary","eligibleTeams":["team"],"eligibleProfiles":[profile_id],"source":"source","reviewPolicies":["external-review"],"agent":{"issuer":ISSUER,"subject":"agent"},"client":"agent-client","resource":"urn:breg:test","purpose":"prepare-review-summary","scopes":["records:get"],"bounds":{"type":"breg","permissions":[{"collection":"people","operations":["get"]}]},"subjects":{"person_reference":"person-reference"},"lifetimeSeconds":lifetime})).unwrap()
}

pub(super) async fn fixture(lifetime: u64) -> Fixture {
    fixture_for_role(lifetime, CaseworkActsAs::Staff).await
}
async fn fixture_for_role(lifetime: u64, role: CaseworkActsAs) -> Fixture {
    fixture_for_role_with_templates(lifetime, role, None).await
}
async fn fixture_for_role_with_templates(
    lifetime: u64,
    role: CaseworkActsAs,
    replacement: Option<TaskTemplate>,
) -> Fixture {
    let (profile_id, scope, membership_kind) = match role {
        CaseworkActsAs::Staff => ("staff", "casework:staff", "staff"),
        CaseworkActsAs::Supervisor => ("supervisor", "casework:supervisor", "supervisor"),
        CaseworkActsAs::Administrator
        | CaseworkActsAs::Requester
        | CaseworkActsAs::Operator
        | CaseworkActsAs::Recovery => {
            panic!("task approval requires a staff or supervisor role")
        }
    };
    let base = std::env::var("CASEWORK_ASSIGNMENT_TEST_DATABASE_URL")
        .expect("disposable database is required");
    let schema = format!("task_http_{}", Uuid::new_v4().simple());
    let (admin, connection) = tokio_postgres::connect(&base, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(async move { connection.await.unwrap() });
    admin
        .batch_execute(&format!("CREATE SCHEMA {schema}"))
        .await
        .unwrap();
    let separator = if base.contains('?') { '&' } else { '?' };
    let url = format!("{base}{separator}options=-csearch_path%3D{schema}");
    let name = format!("CASEWORK_HTTP_{}", Uuid::new_v4().simple()).to_ascii_uppercase();
    std::env::set_var(&name, &url);
    let secrets = SecretResolver::new([SecretProvider::Environment], "/private/tmp").unwrap();
    let config = crate::DatabaseConfig {
        runtime_url_ref: format!("secret:env/{name}"),
        migration_url_ref: format!("secret:env/{name}"),
        ca_bundle_ref: None,
        transport: Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap()),
    };
    let (audit, audit_capture) = crate::CaseworkAudit::capture();
    let store = PostgresStore::connect_migration(&config, &secrets, None)
        .unwrap()
        .with_audit(audit);
    store.migrate().await.unwrap();
    std::env::remove_var(name);
    let template:TaskTemplate=serde_json::from_value(json!({"id":"summary","version":"1","label":"Prepare summary","eligibleTeams":["team"],"eligibleProfiles":[profile_id],"source":"source","reviewPolicies":["external-review"],"agent":{"issuer":ISSUER,"subject":"agent"},"client":"agent-client","resource":"urn:breg:test","purpose":"prepare-summary","scopes":["records:get"],"bounds":{"type":"breg","permissions":[{"collection":"people","operations":["get"]}]},"subjects":{"person_reference":"person-reference"},"lifetimeSeconds":lifetime})).unwrap();
    let review_template = review_summary_template(profile_id, lifetime);
    let mut project:CaseworkProject=serde_json::from_value(json!({
        "apiVersion":CASEWORK_API_VERSION,"kind":CASEWORK_KIND,"project":{"id":"tasks","version":"1"},
        "accessProfiles":{profile_id:{"principalClaim":"sub","requiredScopes":[scope],"actsAs":profile_id},(if role==CaseworkActsAs::Staff{"supervisor"}else{"staff"}):{"principalClaim":"sub","requiredScopes":[if role==CaseworkActsAs::Staff{"casework:supervisor"}else{"casework:staff"}],"actsAs":if role==CaseworkActsAs::Staff{"supervisor"}else{"staff"}},"administrator":{"principalClaim":"sub","requiredScopes":["casework:admin"],"actsAs":"administrator"},"producer":{"principalClaim":"sub","requiredScopes":["casework:producer"],"actsAs":"requester"}},
        "queues":{"review":{"label":"Review"}},
        "teams":{"team":{"label":"Review team","serves":["review"],"memberProfiles":["staff"],"supervisorProfiles":["supervisor"]}},
        "contextProviders":{"source":{"deploymentRef":"source","sourceNamespace":"source","capabilities":["human-display","service-status","task-grant-context"],"serviceProfiles":{"service-status":"status-reader","task-grant-context":"task-reader"}}},
        "reviewPolicies":{"external-review":{"version":"1","purpose":"approval","context":{"mode":"current-source","provider":"source","contract":context_contract()},"stages":[{"id":"review","queue":"review","decidingProfiles":[profile_id],"requiredApprovals":1,"excludeInitiator":true,"excludePreviousStageReviewers":false}],"retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":90},"displaySchema":context_schema(),"outcomes":{"approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"}}}},
        "trustedProducers":{"producer":{"profile":"producer","issuer":ISSUER,"subject":"producer","trustedInitiatorIssuer":ISSUER,"trustedInitiatorPrincipalClaim":"sub","sourceNamespaces":["source"],"reviewPolicies":["external-review"],"retention":{"receiptRetentionDays":30}}}
    })).unwrap();
    project.task_templates = vec![template, review_template];
    if lifetime > TASK_GRANT_LIFETIME_SECONDS {
        for template in &mut project.task_templates {
            template.authorization_mode = TaskAuthorizationMode::Deferred;
        }
    }
    if let Some(replacement) = replacement {
        project.task_templates[1] = replacement;
    }
    let template = project.task_templates[0].clone();
    store
        .activate_task_templates(&project.task_templates)
        .await
        .unwrap();
    let db = store.client().await.unwrap();
    db.execute(
        "INSERT INTO casework_teams(team_id,revision) VALUES('team',1)",
        &[],
    )
    .await
    .unwrap();
    db.execute("INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('team',$1,'human',$2)",&[&ISSUER,&membership_kind]).await.unwrap();
    db.execute(
        "INSERT INTO casework_queue_service(queue_id,team_id,revision) VALUES('review','team',1)",
        &[],
    )
    .await
    .unwrap();
    let review_request = Uuid::new_v4();
    let review_task = Uuid::new_v4();
    project.check().expect("canonical grant fixture policy");
    let snapshot = project.compile_policy("external-review").unwrap();
    db.execute(
        "INSERT INTO casework_review_requests(
            request_id,producer_id,producer_issuer,producer_subject,source_namespace,
            subject_source,subject_type,subject_id,subject_version,subject_digest,
            requester_reference,initiator_issuer,initiator_subject,context_strategy,context,
            policy_id,policy_version,policy_digest,policy_snapshot,submission_digest,
            lifecycle,active_stage_index,revision,created_at,updated_at)
         VALUES($1,'producer',$2,'producer','source','source','request','request-1',
            'proposal-1',$3,'task-grant-review',$2,'initiator','current-source',$4,
            'external-review','1',$5,$6,$7,'reviewing',0,1,now(),now())",
        &[
            &review_request,
            &ISSUER,
            &ContentDigest::for_bytes(b"request-1").to_string(),
            &json!({"reference":"source:request:request-1"}),
            &snapshot.identity.digest.to_string(),
            &serde_json::to_value(&snapshot).unwrap(),
            &ContentDigest::for_bytes(b"submission").to_string(),
        ],
    )
    .await
    .unwrap();
    db.execute(
        "INSERT INTO casework_review_tasks(
            task_id,request_id,stage_index,stage_id,slot,queue_id,state,
            holder_issuer,holder_subject,assignment_kind,assignment_owner_issuer,
            assignment_owner_subject,revision,created_at,updated_at,waiting_since)
         VALUES($1,$2,0,'review',0,'review','claimed',$3,'human','claim',$3,'human',1,now(),now(),now())",
        &[&review_task, &review_request, &ISSUER],
    )
    .await
    .unwrap();
    let mode = Arc::new(AtomicUsize::new(0));
    let read_started = Arc::new(Notify::new());
    let read_continue = Arc::new(Notify::new());
    let app = test_app(
        &store,
        &project,
        mode.clone(),
        read_started.clone(),
        read_continue.clone(),
    );
    Fixture {
        app,
        mode,
        read_started,
        read_continue,
        review_task,
        profile_id,
        template,
        project,
        admin,
        schema,
        store,
        audit: audit_capture,
    }
}

pub(super) fn test_app(
    store: &PostgresStore,
    project: &CaseworkProject,
    mode: Arc<AtomicUsize>,
    read_started: Arc<Notify>,
    read_continue: Arc<Notify>,
) -> Router {
    let mut key = registry_platform_crypto::generate_private_jwk(
        registry_platform_crypto::GeneratedKeyAlgorithm::Rs384,
    )
    .unwrap();
    key.alg = Some("RS256".into());
    let authority = TaskAuthority {
        posture: registry_platform_config::Posture::Production,
        config: crate::TaskAuthorityConfig {
            issuer: "https://task-authority.test".into(),
            exchange_audience: "https://issuer.test/token".into(),
            signing_key_ref: "secret:env/TEST_ONLY".into(),
            status_clients: std::collections::BTreeMap::from([
                ("breg-status".into(), "urn:breg:test".into()),
                ("other-resource".into(), "urn:other:test".into()),
            ]),
        },
        key,
        identifiers: registry_platform_audit::AuditKeyHasher::unkeyed_dev_only(),
    };
    let service = crate::CaseworkService::new(
        store.clone(),
        project.clone(),
        [Arc::new(Source {
            mode: mode.clone(),
            read_started,
            read_continue,
        }) as Arc<dyn ReviewContextProvider>],
    )
    .unwrap()
    .with_task_authority(Some(authority));
    let verifier = TokenVerifierConfig::access_token_profile(
        ISSUER,
        vec!["urn:casework:test".into()],
        vec![Algorithm::HS256],
        vec!["at+jwt".into()],
    )
    .with_scope_claim("scope")
    .with_allowed_clients(
        [
            "human-client",
            "agent-client",
            "other-agent",
            "breg-status",
            "other-resource",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect(),
    );
    let jwks=serde_json::from_value(json!({"keys":[{"kty":"oct","kid":"test","alg":"HS256","use":"sig","k":"MDEyMzQ1Njc4OTAxMjM0NTY3ODkwMTIzNDU2Nzg5MDE"}]})).unwrap();
    let authenticator = crate::CaseworkAuthenticator::new(
        project,
        vec![crate::CaseworkIssuerVerifier {
            id: "main".to_owned(),
            verifier,
            keys: Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults())),
            declared: registry_platform_oidc::DeclaredKinds::None,
            access_profiles: None,
        }],
    )
    .expect("one issuer entry")
    .with_human_source_audiences(std::collections::BTreeMap::from([(
        "source".to_owned(),
        "urn:source:test".to_owned(),
    )]));
    crate::router(crate::HttpState {
        posture: registry_platform_config::PostureReport::new(
            registry_platform_config::DeclaredPosture {
                posture: registry_platform_config::Posture::Production,
                source: registry_platform_config::PostureSource::Flag,
            },
        ),
        service,
        authenticator: Arc::new(authenticator),
        project: Arc::new(project.clone()),
    })
}
pub(super) async fn request(
    f: &Fixture,
    method: &str,
    path: &str,
    token: &str,
    human: bool,
    body: Option<Value>,
    key: Option<&str>,
) -> (StatusCode, Value) {
    request_with_profiles(f, method, path, token, human, human, body, key).await
}

async fn start_blocked_get(
    f: &Fixture,
    path: &str,
    token: &str,
    mode: usize,
) -> tokio::task::JoinHandle<(StatusCode, Value)> {
    f.mode.store(mode, Ordering::SeqCst);
    let app = f.app.clone();
    let path = path.to_owned();
    let token = token.to_owned();
    let profile_id = f.profile_id.to_owned();
    let request = tokio::spawn(async move {
        let sep = if path.contains('?') { '&' } else { '?' };
        let request = Request::builder()
            .method("GET")
            .uri(format!("{path}{sep}accessProfile={profile_id}"))
            .header("authorization", format!("Bearer {token}"))
            .header(SOURCE_PROFILE_HEADER, "source-reader")
            .header(
                SOURCE_AUTHORIZATION_HEADER,
                format!("Bearer {}", source_token("human")),
            )
            .body(Body::empty())
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    });
    tokio::time::timeout(std::time::Duration::from_secs(5), f.read_started.notified())
        .await
        .expect("the request reaches its controlled provider read");
    request
}

#[allow(clippy::too_many_arguments)]
async fn request_with_profiles(
    f: &Fixture,
    method: &str,
    path: &str,
    token: &str,
    casework_profile: bool,
    source_profile: bool,
    body: Option<Value>,
    key: Option<&str>,
) -> (StatusCode, Value) {
    let uri = if casework_profile {
        let sep = if path.contains('?') { '&' } else { '?' };
        format!("{path}{sep}accessProfile={}", f.profile_id)
    } else {
        path.to_owned()
    };
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .header("authorization", format!("Bearer {token}"));
    if source_profile {
        req = req.header(SOURCE_PROFILE_HEADER, "source-reader");
        if !path.ends_with("/revoke") && !path.ends_with("/assertion") && !path.ends_with("/status")
        {
            let subject = token
                .split('.')
                .nth(1)
                .and_then(|part| URL_SAFE_NO_PAD.decode(part).ok())
                .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
                .and_then(|claims| claims["sub"].as_str().map(str::to_owned))
                .unwrap_or_else(|| "human".to_owned());
            req = req.header(
                SOURCE_AUTHORIZATION_HEADER,
                format!("Bearer {}", source_token(&subject)),
            );
        }
    }
    if let Some(key) = key {
        req = req
            .header(IF_MATCH_HEADER, "\"1\"")
            .header(IDEMPOTENCY_KEY_HEADER, key);
    }
    let body = if let Some(body) = body {
        req = req.header("content-type", "application/json");
        Body::from(body.to_string())
    } else {
        Body::empty()
    };
    let response = f
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    assert!(response
        .headers()
        .get("cache-control")
        .is_some_and(|value| value.to_str().unwrap().contains("no-store")));
    let bytes = to_bytes(response.into_body(), 65536).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn replace_membership(store: &PostgresStore, kind: &str) {
    let mut db = store.client().await.unwrap();
    let transaction = db.transaction().await.unwrap();
    transaction
        .execute(
            "UPDATE casework_memberships SET membership_kind=$1",
            &[&kind],
        )
        .await
        .unwrap();
    transaction
        .execute(
            "UPDATE casework_meta SET directory_revision=directory_revision+1",
            &[],
        )
        .await
        .unwrap();
    transaction.commit().await.unwrap();
}

async fn replace_task_holder(store: &PostgresStore, task_id: Uuid, subject: &str) {
    let db = store.client().await.unwrap();
    db.execute("UPDATE casework_review_tasks SET holder_subject=$2,revision=revision+1,updated_at=now() WHERE task_id=$1",&[&task_id,&subject]).await.unwrap();
}

#[tokio::test]
async fn development_runtime_marks_probes_audit_and_task_assertions() {
    use crate::{ActivationCandidate, ApplyRequest};
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm};
    use std::{fs, os::unix::fs::PermissionsExt, time::Duration};

    let f = fixture(900).await;
    let mut project = f.project.clone();
    project.context_providers.clear();
    project.review_policies[0].context = registry_casework_core::ReviewContextPolicy::Submitted;
    project.check().unwrap();
    let policy = project.compile_policy("external-review").unwrap();
    let db = f.store.client().await.unwrap();
    db.execute(
        "UPDATE casework_review_requests SET context_strategy='submitted', context=$1,
         policy_snapshot=$2, policy_digest=$3",
        &[
            &json!({"person-reference":"synthetic-person"}),
            &serde_json::to_value(&policy).unwrap(),
            &policy.identity.digest.to_string(),
        ],
    )
    .await
    .unwrap();

    let root = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let package = root.path().join("package");
    let manifest = BTreeMap::from([(
        crate::POLICY_FILE.into(),
        serde_norway::to_string(&project).unwrap().into_bytes(),
    )]);
    registry_platform_config::write_package(
        &package,
        &manifest,
        None,
        &crate::package_limits(),
        crate::PACKAGE_COMMAND,
    )
    .unwrap();
    let secrets = root.path().join("secrets");
    fs::create_dir(&secrets).unwrap();
    fs::set_permissions(&secrets, fs::Permissions::from_mode(0o700)).unwrap();
    let issuer_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let authority_key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let mut authority_document = serde_json::to_value(authority_key.public()).unwrap();
    authority_document["d"] = json!(authority_key.d);
    let base = std::env::var("CASEWORK_ASSIGNMENT_TEST_DATABASE_URL").unwrap();
    let separator = if base.contains('?') { '&' } else { '?' };
    for (name, bytes) in [
        (
            "url",
            format!("{base}{separator}options=-csearch_path%3D{}", f.schema).into_bytes(),
        ),
        ("audit", vec![b'a'; 64]),
        (
            "issuer",
            serde_json::to_vec(&json!({"keys":[issuer_key.public()]})).unwrap(),
        ),
        (
            "authority",
            serde_json::to_vec(&authority_document).unwrap(),
        ),
    ] {
        let path = secrets.join(name);
        fs::write(&path, bytes).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    let api = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let metrics = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let api_addr = api.local_addr().unwrap();
    let metrics_addr = metrics.local_addr().unwrap();
    let audit = root.path().join("audit.ndjson");
    let runtime = root.path().join("runtime.yaml");
    fs::write(
        &runtime,
        serde_norway::to_string(&json!({
            "apiVersion": crate::RUNTIME_CONFIG_API_VERSION,
            "kind": crate::RUNTIME_CONFIG_KIND,
            "identity": {"databaseId": "development-test"},
            "package": {"root": package},
            "listener": {"bind": api_addr.to_string(), "tlsTermination": "loopback-plaintext"},
            "metricsListener": {"bind": metrics_addr.to_string()},
            "database": {"runtimeUrlRef": "secret:file/url", "migrationUrlRef": "secret:file/url",
                         "transport": "loopback-plaintext"},
            "secretProviders": {"file": {"root": secrets}},
            "authentication": {"oidc": {"issuers": {"main": {
              "issuer": ISSUER, "audience": "urn:casework:test", "scopeClaim": "scope",
              "allowedClients": ["human-client", "agent-client", "breg-status"],
              "jwksSource": {"type": "static", "documentRef": "secret:file/issuer"}}}}},
            "audit": {"path": audit, "hashKeyRef": "secret:file/audit", "retentionDays": 90},
            "taskAuthority": {"issuer": "https://authority.test", "exchangeAudience": ISSUER,
                              "signingKeyRef": "secret:file/authority",
                              "statusClients": {"breg-status": "urn:breg:test"}}
        }))
        .unwrap(),
    )
    .unwrap();
    fs::set_permissions(&runtime, fs::Permissions::from_mode(0o600)).unwrap();
    let declared = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let verified = crate::RuntimeConfig::load(&runtime, declared)
        .unwrap()
        .config
        .load_package()
        .unwrap();
    let user = f.store.current_user().await.unwrap();
    f.store
        .apply_activation(
            &user,
            &ActivationCandidate {
                posture: declared.posture,
                database_id: "development-test",
                package_digest: verified.digest(),
                project: verified.project(),
                providers: &[],
                completion_destinations: &[],
                document_store: false,
            },
            &ApplyRequest::default(),
        )
        .await
        .unwrap();

    drop((api, metrics));

    let bearer = |subject: &str, client: &str, kind: &str, scope: &str| {
        let now = now_seconds().unwrap();
        let header = json!({"typ":"at+jwt","alg":"ES256","kid":issuer_key.kid});
        let payload = json!({"iss":ISSUER,"aud":"urn:casework:test","sub":subject,"azp":client,
            "registry_actor_kind":kind,"scope":scope,"iat":now,"exp":now+300});
        let input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload).unwrap())
        );
        let signature = sign(input.as_bytes(), &issuer_key).unwrap();
        format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature))
    };
    let assertions = async {
        let client = registry_platform_httputil::reqwest_client_builder()
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        let api = format!("http://{api_addr}");
        let ready = loop {
            if let Ok(response) = client.get(format!("{api}/ready")).send().await {
                break response;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        };
        assert_eq!(ready.status(), StatusCode::OK);
        assert_eq!(ready.headers()["registry-posture"], "development");
        assert_eq!(
            ready.json::<Value>().await.unwrap()["posture"],
            "development"
        );
        let metrics = client
            .get(format!("http://{metrics_addr}/metrics"))
            .send()
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        assert_eq!(metrics.headers()["registry-posture"], "development");

        let approval = client
            .post(format!(
                "{api}/v1/review-tasks/{}/task-grants?accessProfile=staff",
                f.review_task
            ))
            .bearer_auth(bearer("human", "human-client", "human", "casework:staff"))
            .header(IF_MATCH_HEADER, "\"1\"")
            .header(IDEMPOTENCY_KEY_HEADER, "development-grant")
            .json(&json!({"templateId":"summary","templateVersion":"1"}))
            .send()
            .await
            .unwrap();
        let status = approval.status();
        let grant = approval.json::<Value>().await.unwrap();
        assert_eq!(status, StatusCode::OK, "{grant}");
        let grant_id = grant["id"].as_str().unwrap();
        let assertion = client
            .post(format!("{api}/v1/task-grants/{grant_id}/assertion"))
            .bearer_auth(bearer(
                "agent",
                "agent-client",
                "agent",
                "casework:grants:assert",
            ))
            .send()
            .await
            .unwrap();
        let status = assertion.status();
        let assertion = assertion.json::<Value>().await.unwrap();
        assert_eq!(status, StatusCode::OK, "task assertion refused");
        let jwt = assertion["assertion"].as_str().unwrap();
        let payload = URL_SAFE_NO_PAD
            .decode(jwt.split('.').nth(1).unwrap())
            .unwrap();
        let claims: Value = serde_json::from_slice(&payload).unwrap();
        assert_eq!(claims["registry_posture"], "development");

        let lines = fs::read_to_string(audit).unwrap();
        assert!(!lines.is_empty());
        for line in lines.lines() {
            let value: Value = serde_json::from_str(line).unwrap();
            assert_eq!(value["posture"], "development");
        }
    };
    tokio::select! {
        result = crate::serve_from_path(&runtime, declared) => panic!("runtime stopped: {result:?}"),
        result = tokio::time::timeout(Duration::from_secs(20), assertions) => result.unwrap(),
    }
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn task_http_approval_assertion_status_and_revocation_enforce_current_authority() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let base = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let preview = format!("/v1/review-tasks/{}/task-templates", f.review_task);
    let (status, body) = request(&f, "GET", &preview, &human, true, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        body["templates"][0]["subjects"]["person_reference"],
        "synthetic-person"
    );
    let approval = json!({"templateId":"summary","templateVersion":"1"});
    let (status, body) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1","resource":"urn:attacker"})),
        Some("extra-field"),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    f.mode.store(3, Ordering::SeqCst);
    let (status, body) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(approval.clone()),
        Some("approve"),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
    f.mode.store(0, Ordering::SeqCst);
    let (status, approved) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(approval.clone()),
        Some("approve"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    assert!(approved.get("subjects").is_none());
    let id = approved["id"].as_str().unwrap();
    let assertion_path = format!("/v1/task-grants/{id}/assertion");
    let status_path = format!("/v1/task-grants/{id}/status");
    let (_, retried) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(approval),
        Some("approve"),
    )
    .await;
    assert_eq!(
        retried, approved,
        "idempotent approval preserves identifier and deadline"
    );
    let wrong = token("agent", "other-agent", "agent", "casework:grants:assert");
    assert_eq!(
        request(&f, "POST", &assertion_path, &wrong, false, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        request(&f, "POST", &assertion_path, &agent, true, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let multi = token_claims(
        json!({"sub":"agent","azp":"agent-client","registry_actor_kind":"agent","scope":"casework:grants:assert","aud":["urn:casework:test","urn:breg:test"]}),
    );
    assert_eq!(
        request(&f, "POST", &assertion_path, &multi, false, None, None)
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    let (status, assertion) = request(&f, "POST", &assertion_path, &agent, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{assertion}");
    let raw = assertion["assertion"].as_str().unwrap();
    use base64::Engine;
    let (_, jwks) = request(
        &f,
        "GET",
        "/.well-known/jwks.json",
        &human,
        false,
        None,
        None,
    )
    .await;
    let keys = JwksFetcher::new_static(
        serde_json::from_value(jwks).unwrap(),
        JwksFetcherConfig::defaults(),
    );
    let verifier = registry_platform_oidc::TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            "https://task-authority.test",
            vec!["https://issuer.test/token".into()],
            vec![Algorithm::RS256],
            vec!["JWT".into()],
        ),
        Arc::new(keys),
    );
    verifier
        .verify(raw)
        .await
        .expect("the returned assertion verifies against the served public keys");
    let payload: Value = serde_json::from_slice(
        &base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(raw.split('.').nth(1).unwrap())
            .unwrap(),
    )
    .unwrap();
    assert_eq!(payload["registry_grant_exp"], approved["expiresAt"]);
    assert_eq!(payload["scope"], "records:get");
    assert_eq!(approved["scopes"], json!(["records:get"]));
    assert!(payload["exp"].as_u64().unwrap() - payload["iat"].as_u64().unwrap() <= 60);
    assert_eq!(payload["identity"]["person_reference"], "synthetic-person");
    assert_eq!(payload["sub"], "agent");
    let (status, active) = request(&f, "GET", &status_path, &resource, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{active}");
    assert_eq!(active["active"], true);
    assert_eq!(active["grant"]["grantId"], id);
    assert_eq!(
        active["grant"]["sourceIssuer"],
        "https://task-authority.test"
    );
    assert!(active["grant"].get("authority").is_none());
    let other = token(
        "resource",
        "other-resource",
        "service",
        "casework:grants:status",
    );
    assert_eq!(
        request(&f, "GET", &status_path, &other, false, None, None)
            .await
            .0,
        StatusCode::NOT_FOUND
    );
    f.mode.store(1, Ordering::SeqCst);
    assert_eq!(
        request(&f, "POST", &assertion_path, &agent, false, None, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.mode.store(0, Ordering::SeqCst);
    assert_eq!(
        request(&f, "POST", &assertion_path, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK,
        "temporary unavailability must not revoke"
    );
    f.mode.store(2, Ordering::SeqCst);
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false
    );
    f.mode.store(0, Ordering::SeqCst);
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false,
        "source selector regain must not revive grant"
    );
    let (status, second) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("new-approval"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{second}");
    assert_ne!(second["id"], approved["id"]);
    let second_id = second["id"].as_str().unwrap();
    let revoke = format!("{base}/{second_id}/revoke");
    assert_eq!(
        request(&f, "POST", &revoke, &human, true, None, None)
            .await
            .0,
        StatusCode::OK
    );
    let second_status = format!("/v1/task-grants/{second_id}/status");
    assert_eq!(
        request(&f, "GET", &second_status, &resource, false, None, None)
            .await
            .1["active"],
        false
    );
    for (extra, expected) in [
        (json!({"act":{"sub":"human"}}), StatusCode::UNAUTHORIZED),
        (json!({"registry_grant_id":"forged"}), StatusCode::FORBIDDEN),
    ] {
        let mut claims = json!({"sub":"agent","azp":"agent-client","registry_actor_kind":"agent","scope":"casework:grants:assert"});
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        assert_eq!(
            request(
                &f,
                "POST",
                &assertion_path,
                &token_claims(claims),
                false,
                None,
                None
            )
            .await
            .0,
            expected
        );
    }
    let stored = f
        .store
        .review_task_grant(Uuid::parse_str(id).unwrap())
        .await
        .unwrap();
    assert!(stored.invalidated);
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn task_grant_previews_and_lists_recheck_eligibility_after_source_reads() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let item_grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let review_grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    assert_eq!(
        request(
            &f,
            "POST",
            &item_grants,
            &human,
            true,
            Some(json!({"templateId":"summary","templateVersion":"1"})),
            Some("race-item-grant"),
        )
        .await
        .0,
        StatusCode::OK
    );
    assert_eq!(
        request(
            &f,
            "POST",
            &review_grants,
            &human,
            true,
            Some(json!({"templateId":"review-summary","templateVersion":"1"})),
            Some("race-review-grant"),
        )
        .await
        .0,
        StatusCode::OK
    );

    let pending = start_blocked_get(&f, &item_grants, &human, 7).await;
    f.store.activate_task_templates(&[]).await.unwrap();
    f.read_continue.notify_one();
    let (status, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);
    f.store
        .activate_task_templates(&f.project.task_templates)
        .await
        .unwrap();

    let item_preview = format!("/v1/review-tasks/{}/task-templates", f.review_task);
    let pending = start_blocked_get(&f, &item_preview, &human, 6).await;
    f.store.activate_task_templates(&[]).await.unwrap();
    f.read_continue.notify_one();
    let (status, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["templates"], json!([]));
    f.store
        .activate_task_templates(&f.project.task_templates)
        .await
        .unwrap();

    let review_preview = format!("/v1/review-tasks/{}/task-templates", f.review_task);
    let pending = start_blocked_get(&f, &review_preview, &human, 6).await;
    replace_task_holder(&f.store, f.review_task, "other").await;
    f.read_continue.notify_one();
    let (status, body) = pending.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["taskRevision"], 0);
    assert_eq!(body["templates"], json!([]));
    replace_task_holder(&f.store, f.review_task, "human").await;

    let pending = start_blocked_get(&f, &review_grants, &human, 6).await;
    replace_task_holder(&f.store, f.review_task, "other").await;
    f.read_continue.notify_one();
    let (status, _) = pending.await.unwrap();
    assert_eq!(status, StatusCode::NOT_FOUND);

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn task_grants_do_not_survive_an_approver_profile_role_change() {
    let mut f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let path = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"summary","templateVersion":"1"});
    let (_, assertion_grant) = request(
        &f,
        "POST",
        &path,
        &human,
        true,
        Some(approval.clone()),
        Some("role-change-assertion"),
    )
    .await;
    let (_, status_grant) = request(
        &f,
        "POST",
        &path,
        &human,
        true,
        Some(approval),
        Some("role-change-status"),
    )
    .await;
    let assertion_id = assertion_grant["id"].as_str().unwrap();
    let status_id = status_grant["id"].as_str().unwrap();

    let original_app = f.app.clone();
    let mut changed_project = f.project.clone();
    let staff = changed_project
        .access_profiles
        .iter()
        .position(|profile| profile.id == "staff")
        .expect("the fixture declares the staff profile");
    changed_project.access_profiles[staff].acts_as = CaseworkActsAs::Supervisor;
    let mut replacement_staff = changed_project.access_profiles[staff].clone();
    replacement_staff.id = "replacement-staff".into();
    replacement_staff.acts_as = CaseworkActsAs::Staff;
    replacement_staff.required_scopes = vec!["casework:replacement-staff".into()];
    changed_project.access_profiles.push(replacement_staff);
    changed_project.teams[0].member_profiles = vec!["replacement-staff".into()];
    changed_project.teams[0].supervisor_profiles = vec!["staff".into()];
    changed_project
        .check()
        .expect("the changed project is valid");
    f.app = test_app(
        &f.store,
        &changed_project,
        f.mode.clone(),
        f.read_started.clone(),
        f.read_continue.clone(),
    );

    let assertion_path = format!("/v1/task-grants/{assertion_id}/assertion");
    let status_path = format!("/v1/task-grants/{status_id}/status");
    let assertion_status = request(&f, "POST", &assertion_path, &agent, false, None, None)
        .await
        .0;
    let changed_status = request(&f, "GET", &status_path, &resource, false, None, None)
        .await
        .1;
    assert_eq!(assertion_status, StatusCode::FORBIDDEN);
    assert_eq!(changed_status["active"], false);

    f.app = original_app;
    for grant_id in [assertion_id, status_id] {
        let (_, restored_status) = request(
            &f,
            "GET",
            &format!("/v1/task-grants/{grant_id}/status"),
            &resource,
            false,
            None,
            None,
        )
        .await;
        assert_eq!(
            restored_status["active"], false,
            "restoring the former role must not revive the grant"
        );
    }

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn task_approval_distinguishes_a_stale_holder_from_a_nonholder() {
    let f = fixture(900).await;
    let path = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"summary","templateVersion":"1"});
    let db = f.store.client().await.unwrap();
    db.execute(
        "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('team',$1,'other','staff')",
        &[&ISSUER],
    )
    .await
    .unwrap();
    let nonholder = token("other", "human-client", "human", "casework:staff");
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            &nonholder,
            true,
            Some(approval.clone()),
            Some("nonholder-approval"),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );

    db.execute(
        "UPDATE casework_review_tasks SET revision=2 WHERE task_id=$1",
        &[&f.review_task],
    )
    .await
    .unwrap();
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            &nonholder,
            true,
            Some(approval.clone()),
            Some("stale-nonholder-approval"),
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let holder = token("human", "human-client", "human", "casework:staff");
    assert_eq!(
        request(
            &f,
            "POST",
            &path,
            &holder,
            true,
            Some(approval),
            Some("stale-holder-approval"),
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn delegated_or_grant_bearing_human_tokens_cannot_approve_or_revoke_task_grants() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let base = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"summary","templateVersion":"1"});
    let (status, grant) = request(
        &f,
        "POST",
        &base,
        &human,
        true,
        Some(approval.clone()),
        Some("valid-approval"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let grant_id = grant["id"].as_str().unwrap();
    let revoke = format!("{base}/{grant_id}/revoke");

    for (key, extra, expected) in [
        (
            "delegated-approval",
            json!({"act": {"sub": "agent"}}),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "grant-bearing-approval",
            json!({"registry_grant_id": "delegated-grant"}),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let mut claims = json!({
            "sub": "human",
            "azp": "human-client",
            "registry_actor_kind": "human",
            "scope": "casework:staff"
        });
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let credential = token_claims(claims);
        assert_eq!(
            request(
                &f,
                "POST",
                &base,
                &credential,
                true,
                Some(approval.clone()),
                Some(key),
            )
            .await
            .0,
            expected
        );
        assert_eq!(
            request(&f, "POST", &revoke, &credential, true, None, None)
                .await
                .0,
            expected
        );
    }

    assert!(
        !f.store
            .review_task_grant(Uuid::parse_str(grant_id).unwrap())
            .await
            .unwrap()
            .invalidated
    );
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn eligible_officer_can_revoke_without_holding_the_task_or_reading_the_source() {
    let f = fixture(900).await;
    let holder = token("human", "human-client", "human", "casework:staff");
    let base = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, grant) = request(
        &f,
        "POST",
        &base,
        &holder,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("approval-for-revocation"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let grant_id = grant["id"].as_str().unwrap();
    let revoke = format!("{base}/{grant_id}/revoke");

    f.mode.store(5, Ordering::SeqCst);
    let outsider = token("outsider", "human-client", "human", "casework:staff");
    assert_eq!(
        request(&f, "POST", &revoke, &outsider, true, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN,
        "a profile alone cannot revoke without eligible-team membership"
    );

    let db = f.store.client().await.unwrap();
    db.execute(
        "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('team',$1,'revoker','staff')",
        &[&ISSUER],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE casework_meta SET directory_revision=directory_revision+1",
        &[],
    )
    .await
    .unwrap();

    let revoker = token("revoker", "human-client", "human", "casework:staff");
    let (status, body) = request(&f, "POST", &revoke, &revoker, true, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["invalidated"], true);

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn a_revoke_refusal_names_the_template_or_the_profile_that_refused_it() {
    let f = fixture(900).await;
    let holder = token("human", "human-client", "human", "casework:staff");
    let base = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, grant) = request(
        &f,
        "POST",
        &base,
        &holder,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("approval-for-refused-revocation"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let grant_id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
    let actor = |subject: &str| ActorContext {
        principal: IssuerPrincipal {
            issuer: ISSUER.into(),
            subject: subject.into(),
        },
        profile_id: "staff".into(),
        role: CaseworkActsAs::Staff,
    };
    let db = f.store.client().await.unwrap();
    db.execute(
        "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind) VALUES('team',$1,'revoker','staff')",
        &[&ISSUER],
    )
    .await
    .unwrap();
    db.execute(
        "UPDATE casework_meta SET directory_revision=directory_revision+1",
        &[],
    )
    .await
    .unwrap();
    assert!(
        matches!(
            f.store
                .invalidate_review_task_grant(grant_id, "revoked", Some(&actor("outsider")))
                .await,
            Err(StoreError::Forbidden(FailedCheck::AccessProfile))
        ),
        "a caller outside the eligible team is refused under access-profile"
    );
    db.execute("UPDATE casework_task_templates SET active=false", &[])
        .await
        .unwrap();
    assert!(
        matches!(
            f.store
                .invalidate_review_task_grant(grant_id, "revoked", Some(&actor("revoker")))
                .await,
            Err(StoreError::Forbidden(FailedCheck::Operation))
        ),
        "an inactive template is refused under operation"
    );
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn review_task_grants_bind_holder_revision_subject_and_revocation() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let preview = format!("/v1/review-tasks/{}/task-templates", f.review_task);
    let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, body) = request(&f, "GET", &preview, &human, true, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["taskRevision"], 1);
    assert_eq!(body["templates"].as_array().unwrap().len(), 2);
    assert!(body["templates"]
        .as_array()
        .unwrap()
        .iter()
        .any(|template| template["id"] == "review-summary"));

    let approval = json!({"templateId":"review-summary","templateVersion":"1"});
    let (status, first) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("review-grant"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{first}");
    let first_id = first["id"].as_str().unwrap();
    let (_, replay) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("review-grant"),
    )
    .await;
    assert_eq!(replay, first);
    let assertion = format!("/v1/task-grants/{first_id}/assertion");
    let status_path = format!("/v1/task-grants/{first_id}/status");
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        true
    );
    f.mode.store(1, Ordering::SeqCst);
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    f.mode.store(0, Ordering::SeqCst);
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK,
        "temporary source outage must not revoke a review task grant"
    );

    let (_, revoked) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("review-revoke"),
    )
    .await;
    let revoked_id = revoked["id"].as_str().unwrap();
    let revoke_path = format!(
        "/v1/review-tasks/{}/task-grants/{revoked_id}/revoke",
        f.review_task
    );
    let db = f.store.client().await.unwrap();
    db.execute(
        "INSERT INTO casework_memberships(team_id,issuer,subject,membership_kind)
             VALUES('team',$1,'revoker','staff')",
        &[&ISSUER],
    )
    .await
    .unwrap();
    let revoker = token("revoker", "human-client", "human", "casework:staff");
    let (status, body) =
        request_with_profiles(&f, "POST", &revoke_path, &revoker, true, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/task-grants/{revoked_id}/status"),
            &resource,
            false,
            None,
            None,
        )
        .await
        .1["active"],
        false
    );

    let revocations: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE task_id=$1 AND kind='task-grant-revoked'
               AND detail->>'grantId'=$2 AND detail->>'reason'='revoked'
               AND actor_ref IS NOT NULL",
            &[&f.review_task, &revoked_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(revocations, 1, "the first revocation is recorded once");
    let grant = f.audit.reference("grantId", revoked_id);
    let audited = f
        .audit
        .responses("task-grant-revoked")
        .into_iter()
        .filter(|record| record["grantPseudonym"] == grant.as_str())
        .count();
    assert_eq!(audited, 1, "the revocation is audited");
    assert_eq!(
        request_with_profiles(&f, "POST", &revoke_path, &revoker, true, false, None, None)
            .await
            .0,
        StatusCode::OK
    );
    let repeated: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE kind='task-grant-revoked' AND detail->>'grantId'=$1",
            &[&revoked_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(repeated, 1, "a repeated revocation is not recorded again");

    let (_, source_changed) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("review-source-change"),
    )
    .await;
    let source_changed_id = source_changed["id"].as_str().unwrap();
    let source_changed_status = format!("/v1/task-grants/{source_changed_id}/status");
    f.mode.store(2, Ordering::SeqCst);
    assert_eq!(
        request(
            &f,
            "GET",
            &source_changed_status,
            &resource,
            false,
            None,
            None,
        )
        .await
        .1["active"],
        false
    );
    f.mode.store(0, Ordering::SeqCst);
    assert_eq!(
        request(
            &f,
            "GET",
            &source_changed_status,
            &resource,
            false,
            None,
            None,
        )
        .await
        .1["active"],
        false,
        "restored source disclosure must not revive an invalidated review task grant"
    );

    let existing: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_task_grants WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    db.execute(
        "INSERT INTO casework_review_task_grants(
                grant_id,task_id,request_id,task_revision,holder_issuer,holder_subject,
                approver_profile,approver_role,idempotency_key,request_hash,record,
                approved_at,expires_at)
             SELECT md5($1::text||'-'||n::text)::uuid,task_id,request_id,task_revision,
                    holder_issuer,holder_subject,approver_profile,approver_role,
                    'capacity-'||n::text,request_hash,record,approved_at,expires_at
             FROM (
                 SELECT * FROM casework_review_task_grants WHERE task_id=$1 LIMIT 1
             ) seed CROSS JOIN generate_series(1,$2::integer) n",
        &[&f.review_task, &i32::try_from(128 - existing).unwrap()],
    )
    .await
    .unwrap();
    let (status, body) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval),
        Some("review-capacity-overflow"),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");

    f.store
        .client()
        .await
        .unwrap()
        .execute(
            "UPDATE casework_review_tasks SET revision=revision+1 WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap();
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false
    );
    let eligibility_history: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE task_id=$1 AND kind='task-grant-invalidated'
               AND detail->>'grantId'=$2 AND detail->>'reason'='eligibility'
               AND actor_ref IS NULL",
            &[&f.review_task, &first_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        eligibility_history, 1,
        "the first eligibility invalidation is recorded like every other loss of authority"
    );
    let grant = f.audit.reference("grantId", first_id);
    let eligibility_audited = f
        .audit
        .responses("task-grant-invalidated")
        .into_iter()
        .filter(|record| {
            record["grantPseudonym"] == grant.as_str()
                && record["profileId"] == "system:task-grants"
                && record.get("principalPseudonym").is_none()
        })
        .count();
    assert_eq!(
        eligibility_audited, 1,
        "the eligibility invalidation is written to the audit destination"
    );
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false
    );
    let eligibility_repeat: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE kind='task-grant-invalidated' AND detail->>'grantId'=$1",
            &[&first_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        eligibility_repeat, 1,
        "a repeated eligibility check is not recorded again"
    );

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn immediate_review_task_grants_refuse_a_changed_request_subject() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let (status, grant) = request(
        &f,
        "POST",
        &format!("/v1/review-tasks/{}/task-grants", f.review_task),
        &human,
        true,
        Some(json!({"templateId":"review-summary","templateVersion":"1"})),
        Some("review-subject"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
    let assertion = format!("/v1/task-grants/{id}/assertion");
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK
    );
    // The task revision an immediate grant pins does not cover the request
    // row, so the approved subject is compared on its own.
    let db = f.store.client().await.unwrap();
    db.execute(
        "UPDATE casework_review_requests r SET subject_version='changed-version'
         FROM casework_review_tasks t
         WHERE t.request_id=r.request_id AND t.task_id=$1",
        &[&f.review_task],
    )
    .await
    .unwrap();
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(
            &f,
            "GET",
            &format!("/v1/task-grants/{id}/status"),
            &resource,
            false,
            None,
            None,
        )
        .await
        .1["active"],
        false
    );
    let reason: Option<String> = db
        .query_one(
            "SELECT invalidation_reason FROM casework_review_task_grants WHERE grant_id=$1",
            &[&id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(reason.as_deref(), Some("eligibility"));

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn retiring_and_reintroducing_a_review_template_cannot_revive_its_grant() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let item_grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, ordinary_grant) = request(
        &f,
        "POST",
        &item_grants,
        &human,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("ordinary-template-retirement"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ordinary_grant}");
    let ordinary_grant_id = Uuid::parse_str(ordinary_grant["id"].as_str().unwrap()).unwrap();
    let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, granted) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(json!({"templateId":"review-summary","templateVersion":"1"})),
        Some("review-template-retirement"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let grant_id = Uuid::parse_str(granted["id"].as_str().unwrap()).unwrap();
    let assertion = format!("/v1/task-grants/{grant_id}/assertion");
    let status_path = format!("/v1/task-grants/{grant_id}/status");
    let ordinary_assertion = format!("/v1/task-grants/{ordinary_grant_id}/assertion");
    let database = f.store.client().await.unwrap();

    database
        .batch_execute(
            "ALTER TABLE casework_review_history
             ADD CONSTRAINT reject_template_retirement_history
             CHECK (detail->>'reason' IS DISTINCT FROM 'template')",
        )
        .await
        .unwrap();
    assert!(matches!(
        f.store.activate_task_templates(&[]).await,
        Err(StoreError::Postgres(_))
    ));
    let row = database
        .query_one(
            "SELECT
               (SELECT count(*)=2 AND bool_and(active) FROM casework_task_templates),
               (SELECT invalidated_at IS NOT NULL FROM casework_review_task_grants
                WHERE grant_id=$1),
               (SELECT invalidated_at IS NOT NULL FROM casework_review_task_grants
                WHERE grant_id=$2)",
            &[&ordinary_grant_id, &grant_id],
        )
        .await
        .unwrap();
    let templates_active: bool = row.get(0);
    let ordinary_grant_invalidated: bool = row.get(1);
    let review_grant_invalidated: bool = row.get(2);
    assert!(
        templates_active,
        "failed activation must roll back both template retirements"
    );
    assert!(
        !ordinary_grant_invalidated && !review_grant_invalidated,
        "failed activation must roll back both grant invalidations"
    );
    assert_eq!(
        request(&f, "POST", &ordinary_assertion, &agent, false, None, None,)
            .await
            .0,
        StatusCode::OK,
        "the rolled-back retirement must leave the ordinary grant usable"
    );
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK,
        "the rolled-back retirement must leave the grant usable"
    );
    database
        .batch_execute(
            "ALTER TABLE casework_review_history
             DROP CONSTRAINT reject_template_retirement_history",
        )
        .await
        .unwrap();

    f.store.activate_task_templates(&[]).await.unwrap();
    let ordinary_invalidation: (bool, Option<String>) = {
        let row = database
            .query_one(
                "SELECT invalidated_at IS NOT NULL,invalidation_reason
                 FROM casework_review_task_grants WHERE grant_id=$1",
                &[&ordinary_grant_id],
            )
            .await
            .unwrap();
        (row.get(0), row.get(1))
    };
    assert_eq!(ordinary_invalidation, (true, Some("template".into())));
    let row = database
        .query_one(
            "SELECT invalidated_at IS NOT NULL,invalidation_reason
             FROM casework_review_task_grants WHERE grant_id=$1",
            &[&grant_id],
        )
        .await
        .unwrap();
    let invalidation: (bool, Option<String>) = (row.get(0), row.get(1));
    assert_eq!(invalidation, (true, Some("template".into())));

    f.store
        .activate_task_templates(&f.project.task_templates)
        .await
        .unwrap();
    assert_eq!(
        request(&f, "POST", &ordinary_assertion, &agent, false, None, None,)
            .await
            .0,
        StatusCode::FORBIDDEN,
        "reintroducing the ordinary template must not revive its old grant"
    );
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN,
        "reintroducing the same immutable template must not revive its old grant"
    );
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false
    );
    let history_events: i64 = database
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE task_id=$1 AND kind='task-grant-invalidated'
               AND detail->>'grantId'=$2 AND detail->>'reason'='template'
               AND actor_ref IS NULL",
            &[&f.review_task, &grant_id.to_string()],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(history_events, 1);
    let grant = f.audit.reference("grantId", &grant_id.to_string());
    let audit_events = f
        .audit
        .responses("task-grant-invalidated")
        .into_iter()
        .filter(|record| {
            record["grantPseudonym"] == grant.as_str()
                && record["profileId"] == "system:task-grants"
        })
        .count();
    assert_eq!(audit_events, 1);

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn oversized_task_assertion_refuses_http_approval_before_persistence() {
    let mut template = review_summary_template("staff", 900);
    template.bounds = super::evidence_assertion_tests::oversized_assertion_bounds();
    let f = fixture_for_role_with_templates(900, CaseworkActsAs::Staff, Some(template)).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let (status, problem) = request(
        &f,
        "POST",
        &format!("/v1/review-tasks/{}/task-grants", f.review_task),
        &human,
        true,
        Some(json!({"templateId":"review-summary","templateVersion":"1"})),
        Some("oversized-approval"),
    )
    .await;

    let db = f.store.client().await.unwrap();
    let counts = db
        .query_one(
            "SELECT (SELECT count(*) FROM casework_review_task_grants WHERE task_id=$1),
                    (SELECT count(*) FROM casework_review_history
                     WHERE task_id=$1 AND kind='task-grant-approved')",
            &[&f.review_task],
        )
        .await
        .unwrap();
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();

    assert_eq!(counts.get::<_, i64>(0), 0, "no grant may be stored");
    assert_eq!(counts.get::<_, i64>(1), 0, "no approval may enter history");
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let body = problem.to_string();
    for private in ["synthetic-person", "request-1", "local_register_", "eyJ"] {
        assert!(
            !body.contains(private),
            "approval problem disclosed grant or token data"
        );
    }
    assert_eq!(problem["code"], "request.invalid");
    let detail = problem["detail"].as_str().unwrap().to_ascii_lowercase();
    assert!(detail.contains("assertion") && detail.contains("limit"));
    assert!(detail.contains("32768"));
}

#[tokio::test]
async fn review_task_grant_approval_reaches_history_and_audit() {
    let f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"review-summary","templateVersion":"1"});
    let (status, granted) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("review-approval-audit"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{granted}");
    let grant_id = granted["id"].as_str().unwrap();

    let db = f.store.client().await.unwrap();
    let approvals: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE task_id=$1 AND kind='task-grant-approved'
               AND detail->>'grantId'=$2 AND actor_ref IS NOT NULL",
            &[&f.review_task, &grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        approvals, 1,
        "the approval is recorded once, bound to the approving actor"
    );
    let grant = f.audit.reference("grantId", grant_id);
    let approver = f.audit.principal(ISSUER, "human");
    let audited = f
        .audit
        .responses("task-grant-approved")
        .into_iter()
        .filter(|record| {
            record["grantPseudonym"] == grant.as_str()
                && record["profileId"] == f.profile_id
                && record["principalPseudonym"] == approver.as_str()
        })
        .count();
    assert_eq!(
        audited, 1,
        "the approval is written to the audit destination under the approver's profile"
    );

    let (_, replay) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval),
        Some("review-approval-audit"),
    )
    .await;
    assert_eq!(replay, granted);
    let replays: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE kind='task-grant-approved' AND detail->>'grantId'=$1",
            &[&grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(replays, 1, "an idempotent replay is not recorded again");

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn review_task_grant_approval_recovers_a_lost_response_after_the_task_revision_advances() {
    let f = fixture(900).await;
    let actor = ActorContext {
        principal: IssuerPrincipal {
            issuer: ISSUER.into(),
            subject: "human".into(),
        },
        profile_id: "staff".into(),
        role: CaseworkActsAs::Staff,
    };
    let database = f.store.client().await.unwrap();
    let request_id: Uuid = database
        .query_one(
            "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    let template = f.project.task_templates[1].clone();
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let grant = ReviewTaskGrant {
        id: Uuid::new_v4(),
        task_id: f.review_task,
        request_id,
        task_revision: 1,
        assignment_generation: None,
        holder: actor.principal.clone(),
        template: template.clone(),
        template_digest: template_digest(&template).unwrap(),
        source_issuer: "https://task-authority.test".into(),
        approver_profile: actor.profile_id.clone(),
        subject: SubjectBinding {
            source: "source".into(),
            subject_type: "request".into(),
            id: "request-1".into(),
            version: "proposal-1".into(),
            digest: ContentDigest::for_bytes(b"request-1"),
        },
        subjects: BTreeMap::from([("person_reference".into(), json!("synthetic-person"))]),
        approved_at: now,
        expires_at: now + 900,
    };
    let store = f.serving_store();
    // The approval commits, but the response is lost before the caller sees it.
    store
        .approve_review_task_grant(&actor, "lost-response", grant.clone())
        .await
        .unwrap();
    // An intervening draft save advances the task revision the same way
    // save_review_task_draft does, without touching holder or state.
    database
        .execute(
            "UPDATE casework_review_tasks SET revision=revision+1,updated_at=now()
             WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap();
    // The documented exact retry: same idempotency key, original task_revision.
    let recovered = store
        .approve_review_task_grant(&actor, "lost-response", grant.clone())
        .await
        .unwrap();
    assert_eq!(recovered.grant.id, grant.id);
    assert!(!recovered.invalidated);
    let approvals: i64 = database
        .query_one(
            "SELECT count(*) FROM casework_review_task_grants
             WHERE task_id=$1 AND idempotency_key='lost-response'",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(approvals, 1, "the retry must not create a second grant");

    // A replay whose grant holder differs is an idempotency conflict, never
    // the stored response.
    let mut different_holder = grant.clone();
    different_holder.holder = IssuerPrincipal {
        issuer: ISSUER.into(),
        subject: "someone-else".into(),
    };
    assert!(matches!(
        store
            .approve_review_task_grant(&actor, "lost-response", different_holder)
            .await,
        Err(StoreError::IdempotencyConflict)
    ));

    // A retry after the task was released is still refused, so resolving
    // idempotency earlier does not loosen the authority check.
    database
        .execute(
            "UPDATE casework_review_tasks
             SET state='open',holder_issuer=NULL,holder_subject=NULL,
                 assignment_kind=NULL,assignment_owner_issuer=NULL,
                 assignment_owner_subject=NULL,revision=revision+1,updated_at=now()
             WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap();
    assert!(matches!(
        store
            .approve_review_task_grant(&actor, "lost-response", grant)
            .await,
        Err(StoreError::Forbidden(FailedCheck::AccessProfile))
    ));

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn an_exact_approval_replay_over_http_recovers_the_grant_after_a_draft_save() {
    let f = fixture(DEFERRED_TASK_GRANT_LIFETIME_SECONDS).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"review-summary","templateVersion":"1"});
    // The approval commits at task revision 1, but the response is lost
    // before the caller sees it.
    let (status, approved) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("lost-response"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    // A private draft save through the router advances the task revision.
    let (status, draft) = request(
        &f,
        "PUT",
        &format!("/v1/review-tasks/{}/draft", f.review_task),
        &human,
        true,
        Some(json!({"body":{"note":"synthetic"}})),
        Some("draft-save"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{draft}");
    let db = f.store.client().await.unwrap();
    let revision: i64 = db
        .query_one(
            "SELECT revision FROM casework_review_tasks WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(revision, 2, "the draft save advanced the task revision");

    // The exact replay: same key, same body, original If-Match revision.
    let (status, recovered) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("lost-response"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{recovered}");
    assert_eq!(recovered, approved, "the replay returns the stored grant");

    // A new approval at the stale revision is still a precondition failure.
    let (status, stale) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval.clone()),
        Some("fresh-key"),
    )
    .await;
    assert_eq!(status, StatusCode::PRECONDITION_FAILED, "{stale}");

    // Reusing the stored key for a different approval is a key reuse,
    // never the stored grant.
    let (status, reused) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("lost-response"),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");

    let approvals: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_task_grants WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(approvals, 1, "neither retry created a second grant");

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn review_task_grants_do_not_survive_an_approver_profile_role_change() {
    let mut f = fixture(900).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let approval = json!({"templateId":"review-summary","templateVersion":"1"});
    let (_, granted) = request(
        &f,
        "POST",
        &grants,
        &human,
        true,
        Some(approval),
        Some("review-role-change"),
    )
    .await;
    let grant_id = granted["id"].as_str().unwrap();

    let original_app = f.app.clone();
    let mut changed_project = f.project.clone();
    let staff = changed_project
        .access_profiles
        .iter()
        .position(|profile| profile.id == "staff")
        .expect("the fixture declares the staff profile");
    changed_project.access_profiles[staff].acts_as = CaseworkActsAs::Supervisor;
    let mut replacement_staff = changed_project.access_profiles[staff].clone();
    replacement_staff.id = "replacement-staff".into();
    replacement_staff.acts_as = CaseworkActsAs::Staff;
    replacement_staff.required_scopes = vec!["casework:replacement-staff".into()];
    changed_project.access_profiles.push(replacement_staff);
    changed_project.teams[0].member_profiles = vec!["replacement-staff".into()];
    changed_project.teams[0].supervisor_profiles = vec!["staff".into()];
    changed_project
        .check()
        .expect("the changed project is valid");
    f.app = test_app(
        &f.store,
        &changed_project,
        f.mode.clone(),
        f.read_started.clone(),
        f.read_continue.clone(),
    );

    let assertion = format!("/v1/task-grants/{grant_id}/assertion");
    let status_path = format!("/v1/task-grants/{grant_id}/status");
    assert_eq!(
        request(&f, "POST", &assertion, &agent, false, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false
    );

    let db = f.store.client().await.unwrap();
    let invalidations: i64 = db
        .query_one(
            "SELECT count(*) FROM casework_review_history
             WHERE task_id=$1 AND kind='task-grant-invalidated'
               AND detail->>'grantId'=$2 AND detail->>'reason'='eligibility'",
            &[&f.review_task, &grant_id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(
        invalidations, 1,
        "the role change invalidates the grant through the eligibility path"
    );

    f.app = original_app;
    assert_eq!(
        request(&f, "GET", &status_path, &resource, false, None, None)
            .await
            .1["active"],
        false,
        "restoring the former role must not revive the grant"
    );

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn review_task_grant_database_bound_allows_postgres_jsonb_rendering_overhead() {
    let f = fixture(900).await;
    let actor = ActorContext {
        principal: IssuerPrincipal {
            issuer: ISSUER.into(),
            subject: "human".into(),
        },
        profile_id: "staff".into(),
        role: CaseworkActsAs::Staff,
    };
    let mut template = f.project.task_templates[1].clone();
    template.id = "review-jsonb-boundary".into();
    template.bounds = TaskGrantBounds::Breg {
        permissions: (0..64)
            .map(|permission| TaskPermission {
                collection: format!("collection_{permission}"),
                operations: (0..32)
                    .map(|operation| {
                        let suffix = if operation < 26 {
                            char::from(b'a' + operation).to_string()
                        } else {
                            format!("a{}", char::from(b'a' + operation - 26))
                        };
                        format!("operation_{suffix}")
                    })
                    .collect(),
            })
            .collect(),
    };

    let database = f.store.client().await.unwrap();
    let base_document = serde_json::to_value(&template).unwrap();
    let base_rendered: i32 = database
        .query_one("SELECT octet_length($1::jsonb::text)", &[&base_document])
        .await
        .unwrap()
        .get(0);
    let target_document_bytes = 65_400_i32;
    assert!(base_rendered < target_document_bytes);
    let TaskGrantBounds::Breg { permissions } = &mut template.bounds else {
        unreachable!("the test template uses BREG bounds")
    };
    let padding = usize::try_from(target_document_bytes - base_rendered).unwrap();
    let operation_count = permissions.len() * permissions[0].operations.len();
    for (index, operation) in permissions
        .iter_mut()
        .flat_map(|permission| permission.operations.iter_mut())
        .enumerate()
    {
        let extra = padding / operation_count + usize::from(index < padding % operation_count);
        operation.insert_str(0, &"x".repeat(extra));
    }
    template.check(&f.project).unwrap();
    let document = serde_json::to_value(&template).unwrap();
    assert!(serde_json::to_vec(&document).unwrap().len() <= 65_536);
    let rendered_document: i32 = database
        .query_one("SELECT octet_length($1::jsonb::text)", &[&document])
        .await
        .unwrap()
        .get(0);
    assert_eq!(rendered_document, target_document_bytes);
    // Admit a fresh request whose immutable closure already contains these bounds.
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
    let f =
        fixture_for_role_with_templates(900, CaseworkActsAs::Staff, Some(template.clone())).await;
    let store = f.serving_store();
    let database = f.store.client().await.unwrap();
    f.store
        .activate_task_templates(&[template.clone()])
        .await
        .unwrap();

    let request_id: Uuid = database
        .query_one(
            "SELECT request_id FROM casework_review_tasks WHERE task_id=$1",
            &[&f.review_task],
        )
        .await
        .unwrap()
        .get(0);
    let now = u64::try_from(Utc::now().timestamp()).unwrap();
    let grant = ReviewTaskGrant {
        id: Uuid::new_v4(),
        task_id: f.review_task,
        request_id,
        task_revision: 1,
        assignment_generation: None,
        holder: actor.principal.clone(),
        template: template.clone(),
        template_digest: template_digest(&template).unwrap(),
        source_issuer: "https://task-authority.test".into(),
        approver_profile: actor.profile_id.clone(),
        subject: SubjectBinding {
            source: "source".into(),
            subject_type: "request".into(),
            id: "request-1".into(),
            version: "proposal-1".into(),
            digest: ContentDigest::for_bytes(b"request-1"),
        },
        subjects: BTreeMap::from([("person_reference".into(), json!("synthetic-person"))]),
        approved_at: now,
        expires_at: now + 900,
    };
    let record = serde_json::to_value(&grant).unwrap();
    let admitted_bytes = serde_json::to_vec(&record).unwrap().len();
    assert!(admitted_bytes <= 65_536);
    let rendered_record: i32 = database
        .query_one("SELECT octet_length($1::jsonb::text)", &[&record])
        .await
        .unwrap()
        .get(0);
    assert!(rendered_record > 65_536);
    assert!(rendered_record <= 131_072);

    store
        .approve_review_task_grant(&actor, "jsonb-boundary", grant.clone())
        .await
        .unwrap();
    let stored_bytes: i32 = database
        .query_one(
            "SELECT octet_length(record::text) FROM casework_review_task_grants WHERE grant_id=$1",
            &[&grant.id],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(stored_bytes, rendered_record);

    let mut oversized = grant;
    oversized.id = Uuid::new_v4();
    oversized
        .subjects
        .insert("oversized".into(), json!("x".repeat(65_536)));
    assert!(serde_json::to_vec(&oversized).unwrap().len() > 65_536);
    assert!(matches!(
        store
            .approve_review_task_grant(&actor, "jsonb-boundary-oversized", oversized)
            .await,
        Err(StoreError::Invalid)
    ));

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn supervisor_task_grant_requires_continued_supervisor_membership() {
    let f = fixture_for_role(900, CaseworkActsAs::Supervisor).await;
    let supervisor = token("human", "human-client", "human", "casework:supervisor");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    replace_membership(&f.store, "staff").await;
    let actor = ActorContext {
        principal: IssuerPrincipal {
            issuer: ISSUER.into(),
            subject: "human".into(),
        },
        profile_id: "supervisor".into(),
        role: CaseworkActsAs::Supervisor,
    };
    assert!(
        f.store
            .eligible_review_task_template(&actor, f.review_task, &f.template)
            .await
            .unwrap()
            .is_none(),
        "a supervisor profile cannot approve through staff membership"
    );
    replace_membership(&f.store, "supervisor").await;
    let approval_path = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, grant) = request(
        &f,
        "POST",
        &approval_path,
        &supervisor,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("supervisor-approval"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    let grant_id = grant["id"].as_str().unwrap();
    let assertion_path = format!("/v1/task-grants/{grant_id}/assertion");
    let status_path = format!("/v1/task-grants/{grant_id}/status");

    replace_membership(&f.store, "supervisor").await;
    assert_eq!(
        request(&f, "POST", &assertion_path, &agent, false, None, None)
            .await
            .0,
        StatusCode::OK,
        "an unchanged supervisor membership must preserve the grant"
    );
    let (status, active) = request(&f, "GET", &status_path, &resource, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{active}");
    assert_eq!(active["active"], true);

    replace_membership(&f.store, "staff").await;
    assert_eq!(
        request(&f, "POST", &assertion_path, &agent, false, None, None)
            .await
            .0,
        StatusCode::FORBIDDEN
    );
    let (status, inactive) = request(&f, "GET", &status_path, &resource, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{inactive}");
    assert_eq!(inactive["active"], false);
    assert!(inactive.get("grant").is_none());
    let invalidation_reason: Option<String> = f
        .store
        .client()
        .await
        .unwrap()
        .query_one(
            "SELECT invalidation_reason FROM casework_review_task_grants WHERE grant_id=$1",
            &[&Uuid::parse_str(grant_id).unwrap()],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(invalidation_reason.as_deref(), Some("eligibility"));
    replace_membership(&f.store, "supervisor").await;
    let (_, still_inactive) = request(&f, "GET", &status_path, &resource, false, None, None).await;
    assert_eq!(still_inactive["active"], false);

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn status_cannot_outlive_grant_deadline_during_source_read() {
    let f = fixture(1).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let resource = token(
        "resource",
        "breg-status",
        "service",
        "casework:grants:status",
    );
    let path = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    let (status, grant) = request(
        &f,
        "POST",
        &path,
        &human,
        true,
        Some(json!({"templateId":"summary","templateVersion":"1"})),
        Some("short-grant"),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{grant}");
    f.mode.store(4, Ordering::SeqCst);
    let path = format!("/v1/task-grants/{}/status", grant["id"].as_str().unwrap());
    let (status, result) = request(&f, "GET", &path, &resource, false, None, None).await;
    assert_eq!(status, StatusCode::OK, "{result}");
    assert_eq!(result["active"], false);
    assert!(result.get("grant").is_none());
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

/// Move the synthetic approval clock forward without a fifteen-minute sleep.
/// Only fixture data is changed; production renewals cannot mutate these fields.
async fn age_deferred_grant(f: &Fixture, id: Uuid, seconds: i64) -> u64 {
    let table = "casework_review_task_grants";
    let db = f.store.client().await.unwrap();
    let row = db.query_one(&format!(
        "UPDATE {table} SET approved_at=approved_at-make_interval(secs=>($2::bigint)::double precision),
         expires_at=expires_at-make_interval(secs=>($2::bigint)::double precision),
         record=jsonb_set(jsonb_set(record,'{{approvedAt}}',to_jsonb((record->>'approvedAt')::bigint-$2::bigint)),
         '{{expiresAt}}',to_jsonb((record->>'expiresAt')::bigint-$2::bigint))
         WHERE grant_id=$1 RETURNING record"), &[&id, &seconds]).await.unwrap();
    row.get::<_, Value>(0)["expiresAt"].as_u64().unwrap()
}

#[tokio::test]
async fn deferred_grants_resume_after_fifteen_minutes_and_restart_without_widening_authority() {
    let mut f = fixture(DEFERRED_TASK_GRANT_LIFETIME_SECONDS).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    for review in [false, true] {
        let (path, template) = if review {
            (
                format!("/v1/review-tasks/{}/task-grants", f.review_task),
                "review-summary",
            )
        } else {
            (
                format!("/v1/review-tasks/{}/task-grants", f.review_task),
                "summary",
            )
        };
        let approval = json!({"templateId":template,"templateVersion":"1"});
        let (status, grant) = request(
            &f,
            "POST",
            &path,
            &human,
            true,
            Some(approval.clone()),
            Some(template),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{grant}");
        assert_eq!(grant["authorizationMode"], "deferred");
        assert_eq!(
            request(
                &f,
                "POST",
                &path,
                &human,
                true,
                Some(approval),
                Some(template)
            )
            .await
            .1,
            grant
        );
        let id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
        let deadline = age_deferred_grant(&f, id, 901).await;
        // A fresh service and fresh bootstrap simulate a caller/runtime restart;
        // neither retained bearer token nor a second approval is used.
        f.app = test_app(
            &f.store,
            &f.project,
            f.mode.clone(),
            f.read_started.clone(),
            f.read_continue.clone(),
        );
        let assertion_path = format!("/v1/task-grants/{id}/assertion");
        let (status, fresh) = request(&f, "POST", &assertion_path, &agent, false, None, None).await;
        assert_eq!(status, StatusCode::OK, "{fresh}");
        assert_eq!(fresh["grantExpiresAt"], deadline);
        let now = u64::try_from(Utc::now().timestamp()).unwrap();
        assert!(fresh["expiresAt"].as_u64().unwrap() <= now + 60);
        let claims: Value = serde_json::from_slice(
            &URL_SAFE_NO_PAD
                .decode(
                    fresh["assertion"]
                        .as_str()
                        .unwrap()
                        .split('.')
                        .nth(1)
                        .unwrap(),
                )
                .unwrap(),
        )
        .unwrap();
        assert_eq!(claims["registry_grant_exp"], deadline);
        assert_eq!(claims["registry_grant_bounds"], grant["bounds"]);
        assert_eq!(claims["sub"], grant["agent"]["subject"]);
        let wrong_agent = token(
            "different-principal",
            "agent-client",
            "agent",
            "casework:grants:assert",
        );
        assert_eq!(
            request(&f, "POST", &assertion_path, &wrong_agent, false, None, None)
                .await
                .0,
            StatusCode::NOT_FOUND
        );
        f.mode.store(9, Ordering::SeqCst); // Exact proposal changed.
        assert_eq!(
            request(&f, "POST", &assertion_path, &agent, false, None, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
        f.mode.store(0, Ordering::SeqCst);
        assert_eq!(
            request(&f, "POST", &assertion_path, &agent, false, None, None)
                .await
                .0,
            StatusCode::FORBIDDEN
        );
    }
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn deferred_review_grants_ignore_drafts_but_never_revive_after_responsibility_changes() {
    for change in [
        "release_reclaim",
        "assignment",
        "queue",
        "completion",
        "generation_missing",
    ] {
        let f = fixture(DEFERRED_TASK_GRANT_LIFETIME_SECONDS).await;
        let human = token("human", "human-client", "human", "casework:staff");
        let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
        let grants = format!("/v1/review-tasks/{}/task-grants", f.review_task);
        let (status, grant) = request(
            &f,
            "POST",
            &grants,
            &human,
            true,
            Some(json!({"templateId":"review-summary","templateVersion":"1"})),
            Some(change),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{grant}");
        let id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
        let assertion = format!("/v1/task-grants/{id}/assertion");
        let db = f.store.client().await.unwrap();
        let before: i64 = db
            .query_one(
                "SELECT assignment_generation FROM casework_review_tasks WHERE task_id=$1",
                &[&f.review_task],
            )
            .await
            .unwrap()
            .get(0);
        // The trigger owns the counter even if a caller tries to overwrite it.
        db.execute("UPDATE casework_review_tasks SET revision=revision+1,assignment_generation=99 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
        let after: i64 = db
            .query_one(
                "SELECT assignment_generation FROM casework_review_tasks WHERE task_id=$1",
                &[&f.review_task],
            )
            .await
            .unwrap()
            .get(0);
        assert_eq!(
            before, after,
            "ordinary draft revision keeps responsibility unchanged"
        );
        assert_eq!(
            request(&f, "POST", &assertion, &agent, false, None, None)
                .await
                .0,
            StatusCode::OK
        );
        match change {
            "release_reclaim" => {
                // No status/assertion observes the interim release. Returning
                // to the same holder must still refuse the original approval.
                db.execute("UPDATE casework_review_tasks SET state='open',holder_issuer=NULL,holder_subject=NULL,assignment_kind=NULL,assignment_owner_issuer=NULL,assignment_owner_subject=NULL,revision=revision+1 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
                db.execute("UPDATE casework_review_tasks SET state='claimed',holder_issuer=$2,holder_subject='human',assignment_kind='claim',assignment_owner_issuer=$2,assignment_owner_subject='human',revision=revision+1 WHERE task_id=$1",&[&f.review_task,&ISSUER]).await.unwrap();
            }
            "assignment" => {
                db.execute("UPDATE casework_review_tasks SET holder_subject='other',revision=revision+1 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
                db.execute("UPDATE casework_review_tasks SET holder_subject='human',revision=revision+1 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
            }
            "queue" => {
                db.execute("UPDATE casework_review_tasks SET queue_id='another-queue',revision=revision+1 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
            }
            "completion" => {
                db.execute("UPDATE casework_review_tasks SET state='decided',settled_at=now(),revision=revision+1 WHERE task_id=$1",&[&f.review_task]).await.unwrap();
            }
            "generation_missing" => {
                db.execute("UPDATE casework_review_task_grants SET record=record-'assignmentGeneration' WHERE grant_id=$1",&[&id]).await.unwrap();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            request(&f, "POST", &assertion, &agent, false, None, None)
                .await
                .0,
            StatusCode::FORBIDDEN,
            "{change}"
        );
        let row=db.query_one("SELECT invalidated_at IS NOT NULL FROM casework_review_task_grants WHERE grant_id=$1",&[&id]).await.unwrap();
        assert!(row.get::<_, bool>(0), "{change} is permanently invalidated");
        f.admin
            .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn deferred_grants_expire_and_revoke_without_extending_the_approved_window() {
    let f = fixture(3600).await;
    let human = token("human", "human-client", "human", "casework:staff");
    let agent = token("agent", "agent-client", "agent", "casework:grants:assert");
    let path = format!("/v1/review-tasks/{}/task-grants", f.review_task);
    for expire in [false, true] {
        let key = if expire { "expired" } else { "revoked" };
        let (status, grant) = request(
            &f,
            "POST",
            &path,
            &human,
            true,
            Some(json!({"templateId":"review-summary","templateVersion":"1"})),
            Some(key),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{grant}");
        let id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
        if expire {
            age_deferred_grant(&f, id, 3601).await;
        } else {
            let revoke = format!("/v1/review-tasks/{}/task-grants/{id}/revoke", f.review_task);
            assert_eq!(
                request(&f, "POST", &revoke, &human, true, None, None)
                    .await
                    .0,
                StatusCode::OK
            );
        }
        assert_eq!(
            request(
                &f,
                "POST",
                &format!("/v1/task-grants/{id}/assertion"),
                &agent,
                false,
                None,
                None
            )
            .await
            .0,
            StatusCode::FORBIDDEN
        );
    }
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn deferred_database_window_uses_elapsed_seconds_across_daylight_saving_changes() {
    let f = fixture(DEFERRED_TASK_GRANT_LIFETIME_SECONDS).await;
    let human = token("human", "human-client", "human", "casework:staff");
    for review in [false, true] {
        let (path, template, table) = if review {
            (
                format!("/v1/review-tasks/{}/task-grants", f.review_task),
                "review-summary",
                "casework_review_task_grants",
            )
        } else {
            (
                format!("/v1/review-tasks/{}/task-grants", f.review_task),
                "summary",
                "casework_review_task_grants",
            )
        };
        let (status, grant) = request(
            &f,
            "POST",
            &path,
            &human,
            true,
            Some(json!({"templateId":template,"templateVersion":"1"})),
            Some(template),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{grant}");
        let id = Uuid::parse_str(grant["id"].as_str().unwrap()).unwrap();
        let mut db = f.store.client().await.unwrap();
        let transaction = db.transaction().await.unwrap();
        transaction
            .batch_execute("SET LOCAL TIME ZONE 'America/New_York'")
            .await
            .unwrap();
        // Check the database boundary alone using synthetic historical dates.
        // Seven elapsed days cross spring's shorter and autumn's longer day.
        for approved in ["2026-03-05T12:00:00Z", "2026-10-29T12:00:00Z"] {
            let approved = DateTime::parse_from_rfc3339(approved)
                .unwrap()
                .with_timezone(&Utc);
            let expires = approved + chrono::Duration::seconds(604800);
            transaction
                .execute(
                    &format!("UPDATE {table} SET approved_at=$2,expires_at=$3 WHERE grant_id=$1"),
                    &[&id, &approved, &expires],
                )
                .await
                .unwrap();
            transaction
                .batch_execute("SAVEPOINT over_window")
                .await
                .unwrap();
            let too_late = expires + chrono::Duration::seconds(1);
            let refusal = transaction
                .execute(
                    &format!("UPDATE {table} SET expires_at=$2 WHERE grant_id=$1"),
                    &[&id, &too_late],
                )
                .await
                .unwrap_err();
            assert_eq!(
                refusal.code(),
                Some(&tokio_postgres::error::SqlState::CHECK_VIOLATION)
            );
            transaction
                .batch_execute("ROLLBACK TO SAVEPOINT over_window")
                .await
                .unwrap();
        }
        transaction.rollback().await.unwrap();
    }
    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}

#[tokio::test]
async fn task_templates_and_grants_require_source_authorization_only_after_eligibility() {
    let f = fixture(60).await;
    let holder = token("human", "human-client", "human", "casework:staff");
    let non_holder = token("colleague", "human-client", "human", "casework:staff");

    // 1) Eligible holder on a claimed current-source task: omitting Registry-Source-Authorization
    //    must refuse with 401 source-authorization.required on all three routes.
    for (method, path, body, key) in [
        (
            "GET",
            format!("/v1/review-tasks/{}/task-templates", f.review_task),
            None,
            None,
        ),
        (
            "GET",
            format!("/v1/review-tasks/{}/task-grants", f.review_task),
            None,
            None,
        ),
        (
            "POST",
            format!("/v1/review-tasks/{}/task-grants", f.review_task),
            Some(json!({"templateId":"review-summary","templateVersion":"1"})),
            Some("missing-source-approve"),
        ),
    ] {
        let (status, resp) =
            request_with_profiles(&f, method, &path, &holder, true, false, body, key).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{method} {path}: {resp}");
        assert_eq!(resp["code"], "source-authorization.required");
    }

    // 2) Non-holder colleague on the same task: answers identically to an unknown task
    //    (200 empty templates, 404 visibility on list, 403 on approve), never 401.
    let unknown = Uuid::new_v4();
    for (method, existing, missing, body, key, expected) in [
        (
            "GET",
            format!("/v1/review-tasks/{}/task-templates", f.review_task),
            format!("/v1/review-tasks/{unknown}/task-templates"),
            None,
            None,
            StatusCode::OK,
        ),
        (
            "GET",
            format!("/v1/review-tasks/{}/task-grants", f.review_task),
            format!("/v1/review-tasks/{unknown}/task-grants"),
            None,
            None,
            StatusCode::NOT_FOUND,
        ),
        (
            "POST",
            format!("/v1/review-tasks/{}/task-grants", f.review_task),
            format!("/v1/review-tasks/{unknown}/task-grants"),
            Some(json!({"templateId":"review-summary","templateVersion":"1"})),
            Some("colleague-approve"),
            StatusCode::FORBIDDEN,
        ),
    ] {
        let (s1, b1) = request_with_profiles(
            &f,
            method,
            &existing,
            &non_holder,
            true,
            false,
            body.clone(),
            key,
        )
        .await;
        let (s2, b2) =
            request_with_profiles(&f, method, &missing, &non_holder, true, false, body, key).await;
        assert_eq!(s1, expected, "{method} {existing}: {b1}");
        assert_eq!(s1, s2, "{method} {existing} vs {missing}");
        assert_eq!(b1["code"], b2["code"]);
    }

    f.admin
        .batch_execute(&format!("DROP SCHEMA {} CASCADE", f.schema))
        .await
        .unwrap();
}
