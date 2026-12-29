// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

#[path = "support/action_requirements.rs"]
mod action_source;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::{to_bytes, Body};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderValue, Request, StatusCode};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::Algorithm;
use registry_breg::api::{
    authenticated_router, router, ActingForPartiesPage, ActingForPartiesPageInfo,
    ActingForPartiesRequest, ActingForParty, ActingForPartySource, HeldReadResponse, HttpService,
    ReadRuntimeIdentity, ReadServiceError, ReadinessProbe, RecordReadRequest, RecordReadService,
    ServiceFuture, VerifiedClaimValue, VerifiedRequestClaims,
};
use registry_breg::auth::{
    AuthenticationConfigError, AuthenticationError, AuthenticatorIssuer, AuthorityClaimConfig,
    RegistryAuthenticator,
};
use registry_breg::cursor::CursorCodec;
use registry_breg::postgres::{ConnectionConfig, PoolBounds, RuntimePool};
use registry_breg::problem::ProblemCode;
use registry_breg::review_store::{
    ReviewAuthorityClient, ReviewAuthorityRegistry, ReviewCompletionReceiver,
};
use registry_breg::{compile_project, parse_project_yaml, CompileProfile, CompiledRegistry};
use registry_platform_crypto::{
    delivery_signature::{sign, DeliveryKey, DeliveryKeys},
    PrivateJwk,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::call_context::{
    ActingForContext, CallContextCall, CallContextFunction, CallContextPerson, CallContextSigner,
    CallContextSigningInput, CallContextVerificationError, CallContextVerifier, SignedCallContext,
    ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_oidc::{
    access_token_typ_set, ActorKind, DeclaredKinds, JwksFetcher, JwksFetcherConfig, OidcError,
    TokenVerifier, TokenVerifierConfig,
};
use registry_platform_testing::{
    fixtures, jwks_from_private_jwk, oidc_verifier_config, sign_ed25519_compact_jwt, MockIdp,
};
use registry_review_client::{ReviewClient, ReviewClientConfig};
use serde_json::{json, Value};
use tower::ServiceExt as _;
use zeroize::Zeroizing;

const AUDIENCE: &str = "urn:example:breg";

#[tokio::test]
async fn compact_token_admission_refuses_malformed_credentials_and_writes_no_line_itself() {
    use registry_platform_testing::{malformed_access_token_fixtures, CapturedDiagnosticLogs};
    use tracing::instrument::WithSubscriber;
    let captured = CapturedDiagnosticLogs::default();
    let subscriber = captured.subscriber();
    let tokens = malformed_access_token_fixtures();
    let registry = compile_project(
        &parse_project_yaml(PROJECT.as_bytes()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    let idp = MockIdp::start().await;
    let auth = authenticator(&registry, &idp, authority_claims()).unwrap();
    for _ in 0..3 {
        for token in &tokens {
            assert!(matches!(
                auth.authenticate(token)
                    .with_subscriber(subscriber.clone())
                    .await,
                Err(AuthenticationError::MalformedCredential)
            ));
        }
    }
    // The counted refusal and its one bounded line belong to the request
    // boundary, which `tests/authentication_refusals.rs` drives with this
    // same corpus.
    assert_eq!(captured.text(), "", "admission writes no line of its own");
}

#[tokio::test]
async fn separate_resource_rs256_and_es256_profiles_refuse_cross_resource_reuse() {
    use registry_platform_testing::{
        access_token_test_key, assert_resource_audience_and_token_type_rules,
    };
    let registry = compile_project(
        &parse_project_yaml(PROJECT.as_bytes()).unwrap(),
        &[],
        CompileProfile::Authoring,
    )
    .unwrap();
    for algorithm in [Algorithm::RS256, Algorithm::ES256] {
        let key = access_token_test_key(algorithm);
        let source = Arc::new(JwksFetcher::new_static(
            serde_json::from_value(json!({"keys":[key.public()]})).unwrap(),
            JwksFetcherConfig::defaults(),
        ));
        let config = TokenVerifierConfig::access_token_profile(
            "https://canary-issuer.test",
            vec![AUDIENCE.into()],
            vec![algorithm],
            vec!["at+jwt".into()],
        );
        let auth =
            RegistryAuthenticator::new(&registry, config, source, authority_claims()).unwrap();
        let mut claims = valid_claims();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        claims["iss"] = json!("https://canary-issuer.test");
        claims["iat"] = json!(now);
        claims["exp"] = json!(now + 300);
        assert_resource_audience_and_token_type_rules(
            &key,
            claims,
            |token: String| {
                let auth = &auth;
                async move { auth.authenticate(&token).await }
            },
            |error| matches!(error, AuthenticationError::VerificationRefused),
        )
        .await;
    }
}
const PRINCIPAL: &str = "principal-value-never-rendered";
const PURPOSE: &str = "case-management-never-rendered";
const JURISDICTION: &str = "area-a-never-rendered";
const TENANT: &str = "tenant-a-never-rendered";
const RECORD_ID: &str = "00000000-0000-4000-8000-000000000001";
const ACTOR_ID: &str = "00000000-0000-4000-8000-0000000000aa";

const PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: authenticated-read-surface
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    tombstone: false
    classification: public
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
      - {id: secret, type: string, required: true, maximumLength: 100, classification: restricted}
      - {id: jurisdiction, type: string, required: true, maximumLength: 100, classification: internal}
      - {id: tenant, type: string, required: true, maximumLength: 100, classification: internal}
datasets:
  test-dataset: {}

accessProfiles:
  public:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label]
          rowBoundaries: unrestricted
  caseworker:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management-never-rendered]
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label, secret]
          rowBoundaries:
            - {field: jurisdiction, claim: jurisdictions, operator: in}
            - {field: tenant, claim: tenant, operator: equals}
"#;

const PROPOSING_HOOK_PROFILE_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: proposing-hook-profile
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
package:
  sourceRevision: proposing-hook-profile-fixture
datasets:
  cases: {}
recordTypes:
  case:
    primaryDataset: cases
    route: cases
    mutationMode: mutable
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
    hooks:
      - id: case-created
        phase: after
        trigger: created
        principal: hook-worker
        projection: [label]
        handler: {type: url, destinationId: case-events}
  followup:
    primaryDataset: cases
    route: followups
    mutationMode: create-only
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
actions:
  open-followup:
    execution: {mode: immediate}
    inputs:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
    plan:
      type: fixed
      effects:
        - id: followup
          target: {recordType: followup}
          operation: create
          set: {label: {fromInput: label}}
accessProfiles:
  ordinary-reader:
    default: true
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management-never-rendered]
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label]
          rowBoundaries: unrestricted
  hook-worker:
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label]
          rowBoundaries:
            - {field: id, claim: registry_principal, operator: equals}
      actions:
        - action: open-followup
          operations: [invoke]
          targets:
            - recordType: followup
              rowBoundaries: unrestricted
          results: [followup]
"#;

const CANONICAL_ID_BOUNDARY_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: canonical-id-auth-boundary
  version: 0.1.0
  defaultLanguage: en
  canonicalBaseIri: https://authoring.example.test
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    tombstone: false
    classification: public
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
      - {id: tenant, type: string, required: true, maximumLength: 100, classification: internal}
datasets:
  test-dataset: {}

accessProfiles:
  caseworker:
    default: true
    principalClaim: registry_principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label]
          rowBoundaries:
            - {field: id, claim: record_id, operator: equals}
"#;

const CONTEXTUAL_PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: contextual-auth, version: 0.1.0, defaultLanguage: en, canonicalBaseIri: https://authoring.example.test}
recordTypes:
  case:
    primaryDataset: test-dataset
    route: cases
    mutationMode: mutable
    tombstone: false
    classification: public
    fields:
      - {id: label, type: string, required: true, maximumLength: 100, classification: public}
      - {id: tenant, type: string, required: true, maximumLength: 100, classification: internal}
datasets:
  test-dataset: {}

accessProfiles:
  standing-human:
    principalClaim: sub
    actorKind: human
    requesterClients: [agent-client]
    requiredScopes: [registry.read]
    requiredPurposes: [record-review]
    permissions:
      records:
        - {recordType: case, operations: [get], readableFields: [label], rowBoundaries: unrestricted}
  standing-agent:
    principalClaim: sub
    requiredScopes: unrestricted
    actorKind: agent
    requesterClients: [agent-client]
    requiredPurposes: [citizen-self-service]
    permissions:
      records:
        - {recordType: case, operations: [get], readableFields: [label], rowBoundaries: unrestricted}
  delegated-agent:
    default: true
    principalClaim: sub
    requiredScopes: unrestricted
    actorKind: agent
    requesterClients: [agent-client]
    requiredPurposes: [record-review]
    taskGrant: {sourceIssuer: https://casework.example}
    permissions:
      records:
        - recordType: case
          operations: [get]
          readableFields: [label]
          rowBoundaries:
            - {field: tenant, claim: tenant_claim, operator: equals}
"#;

fn project_with_membership(base: &str, profiles: &[&str]) -> String {
    assert!(
        !profiles.is_empty(),
        "membership helper requires at least one profile"
    );
    let membership = r#"recordTypes:
  membership:
    primaryDataset: test-dataset
    route: memberships
    mutationMode: mutable
    membership:
      key: party
      principal: principal
      active: active
      profiles: [__PROFILES__]
    fields:
      - {id: party, type: reference, target: case, required: true, classification: internal}
      - {id: principal, type: string, maximumLength: 80, required: true, classification: restricted}
      - {id: active, type: boolean, required: true, classification: internal}"#
        .replace("__PROFILES__", &profiles.join(", "));
    let source = base.replace("recordTypes:", &membership);
    assert_ne!(source, base, "base project must declare recordTypes");
    source
}

#[derive(Default)]
struct RecordingReadService {
    calls: AtomicUsize,
    requests: Mutex<Vec<RecordReadRequest>>,
}

impl RecordReadService for RecordingReadService {
    fn get(
        &self,
        request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        let selected_fields = request.selected_fields.clone();
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.requests.lock().expect("record requests").push(request);
        Box::pin(async move {
            Ok(Some(held(project_fixture(
                json!({
                    "id": RECORD_ID,
                    "revision": 1,
                    "data": {
                        "label": "Visible",
                        "secret": "SECRET-RESPONSE-CANARY"
                    }
                }),
                &selected_fields,
            ))))
        })
    }

    fn list(
        &self,
        _request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(held(json!({"items": []}))) })
    }

    fn list_acting_for_parties(
        &self,
        _request: ActingForPartiesRequest,
    ) -> ServiceFuture<'_, Result<ActingForPartiesPage, ReadServiceError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(ActingForPartiesPage {
                parties: Vec::new(),
                page_info: ActingForPartiesPageInfo {
                    has_more: false,
                    next_cursor: None,
                },
            })
        })
    }

    fn lookup(
        &self,
        _request: RecordReadRequest,
    ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(None) })
    }
}

fn held(value: Value) -> HeldReadResponse {
    HeldReadResponse::from_json(&value).expect("fake read response serializes")
}

fn project_fixture(mut record: Value, selected_fields: &BTreeSet<String>) -> Value {
    record["data"]
        .as_object_mut()
        .expect("fixture data is an object")
        .retain(|field, _| selected_fields.contains(field));
    record
}

struct Ready;

impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

struct Harness {
    app: axum::Router,
    authenticator: Arc<RegistryAuthenticator>,
    records: Arc<RecordingReadService>,
    registry: Arc<CompiledRegistry>,
    idp: MockIdp,
}

impl Harness {
    async fn new() -> Self {
        Self::with_source(PROJECT).await
    }

    async fn with_source(source: &str) -> Self {
        let project = parse_project_yaml(source.as_bytes()).expect("project parses");
        let registry = Arc::new(
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
        );
        Self::with_registry(registry).await
    }

    async fn with_registry(registry: Arc<CompiledRegistry>) -> Self {
        Self::with_registry_and_posture(registry, registry_platform_config::Posture::Production)
            .await
    }

    async fn with_registry_and_posture(
        registry: Arc<CompiledRegistry>,
        posture: registry_platform_config::Posture,
    ) -> Self {
        let idp = MockIdp::start().await;
        let authenticator = authenticator(&registry, &idp, authority_claims())
            .expect("authentication config is valid");
        let records = Arc::new(RecordingReadService::default());
        let service = Arc::new(
            HttpService::new(
                Arc::clone(&registry),
                read_identity(),
                records.clone(),
                Arc::new(Ready),
                cursor_codec(),
            )
            .with_declared_posture_for_test(
                registry_platform_config::DeclaredPosture {
                    posture,
                    source: registry_platform_config::PostureSource::Default,
                },
            ),
        );
        let authenticator = Arc::new(authenticator);
        let app = authenticated_router(service, Arc::clone(&authenticator));
        Self {
            app,
            authenticator,
            records,
            registry,
            idp,
        }
    }

    async fn send(
        &self,
        uri: &str,
        authorization: &[HeaderValue],
        injected_claims: Option<VerifiedRequestClaims>,
    ) -> axum::response::Response {
        let mut request = Request::builder()
            .uri(uri)
            .body(Body::empty())
            .expect("request");
        for value in authorization {
            request.headers_mut().append(AUTHORIZATION, value.clone());
        }
        if let Some(claims) = injected_claims {
            request.extensions_mut().insert(claims);
        }
        self.app
            .clone()
            .oneshot(request)
            .await
            .expect("router responds")
    }

    fn valid_token(&self) -> String {
        self.idp.mint_token(valid_claims())
    }

    fn signed_token(&self, mut claims: Value, typ: &str) -> String {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs();
        let claims = claims
            .as_object_mut()
            .expect("fixture claims are an object");
        claims
            .entry("iss")
            .or_insert_with(|| json!(self.idp.issuer()));
        claims.entry("iat").or_insert_with(|| json!(now));
        claims.entry("nbf").or_insert_with(|| json!(now));
        claims.entry("exp").or_insert_with(|| json!(now + 900));
        sign_ed25519_compact_jwt(
            fixtures::ED25519_PRIVATE_JWK,
            typ,
            "registry-platform-testing-ed25519-1",
            Value::Object(claims.clone()),
        )
    }
}

async fn contextual_harness() -> Harness {
    contextual_harness_with(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
        None,
    )
    .await
}

async fn contextual_harness_with(
    source: &str,
    claims: AuthorityClaimConfig,
    max_token_lifetime: Option<std::time::Duration>,
) -> Harness {
    contextual_harness_declaring(source, claims, max_token_lifetime, DeclaredKinds::None).await
}

/// [`contextual_harness_with`] whose one issuer declares `declared`.
async fn contextual_harness_declaring(
    source: &str,
    claims: AuthorityClaimConfig,
    max_token_lifetime: Option<std::time::Duration>,
    declared: DeclaredKinds,
) -> Harness {
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let idp = MockIdp::start().await;
    let mut verifier = verifier_config(&idp);
    verifier.allowed_clients = vec!["agent-client".to_owned()];
    verifier.max_token_lifetime = max_token_lifetime;
    let claims = claims.with_trusted_actors(BTreeMap::from([(
        "agent-client".to_owned(),
        ACTOR_ID.to_owned(),
    )]));
    let authenticator = Arc::new(
        RegistryAuthenticator::with_issuers(
            &registry,
            vec![
                AuthenticatorIssuer::new("issuer", verifier, key_source(&idp))
                    .with_declared_kinds(declared),
            ],
            claims,
        )
        .expect("contextual authentication config is valid"),
    );
    let records = Arc::new(RecordingReadService::default());
    let service = Arc::new(HttpService::new(
        Arc::clone(&registry),
        read_identity(),
        records.clone(),
        Arc::new(Ready),
        cursor_codec(),
    ));
    let app = authenticated_router(service, Arc::clone(&authenticator));
    Harness {
        app,
        authenticator,
        records,
        registry,
        idp,
    }
}

#[tokio::test]
async fn a_token_without_a_kind_authenticates_as_unspecified() {
    let harness = Harness::new().await;
    let mut claims = valid_claims();
    claims
        .as_object_mut()
        .expect("fixture claims are an object")
        .remove("registry_actor_kind");

    // The `public` profile pins no kind, so an unspecified caller reaches it.
    let response = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=public"),
            &[bearer(&harness.idp.mint_token(claims))],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

const REVIEW_COMPLETION_EVENT_ID: &str = "00000000-0000-4000-8000-000000000001";
const REVIEW_COMPLETION_REQUEST_ID: &str = "00000000-0000-4000-8000-000000000002";
const REVIEW_COMPLETION_RESULT_ID: &str = "00000000-0000-4000-8000-000000000003";
const NIL_UUID: &str = "00000000-0000-0000-0000-000000000000";

struct ReviewCompletionHarness {
    app: axum::Router,
    pool: RuntimePool,
}

fn review_completion_harness() -> ReviewCompletionHarness {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let authenticator = Arc::new(
        RegistryAuthenticator::new(
            &registry,
            TokenVerifierConfig::access_token_profile(
                "https://issuer.example.test",
                vec![AUDIENCE.to_owned()],
                vec![Algorithm::EdDSA],
                vec!["at+jwt".to_owned()],
            ),
            Arc::new(JwksFetcher::new_static(
                JwkSet { keys: Vec::new() },
                JwksFetcherConfig::defaults(),
            )),
            authority_claims(),
        )
        .expect("authentication config is valid"),
    );
    let bounds = PoolBounds::new(
        1,
        std::time::Duration::from_millis(50),
        std::time::Duration::from_millis(50),
        std::time::Duration::from_millis(50),
    )
    .expect("pool bounds are valid");
    let certificate = rcgen::generate_simple_self_signed(vec!["db.example.invalid".to_owned()])
        .expect("test CA is valid");
    let pool = ConnectionConfig::require_tls_with_custom_ca(
        "postgresql://registry_runtime@db.example.invalid/registry",
        certificate.cert.der(),
        bounds,
    )
    .expect("test connection configuration is valid")
    .build_pool()
    .expect("test pool builds");
    let review_client = || {
        ReviewClient::new(ReviewClientConfig::new_without_peer_policy(
            "https://review.example.invalid/"
                .parse()
                .expect("reserved HTTPS URL"),
        ))
        .expect("review client builds")
    };
    let make_authority = |id: &str, recipient: &str, key| {
        Arc::new(
            ReviewAuthorityClient::new(
                id.to_owned(),
                review_client(),
                Arc::new(
                    registry_platform_httputil::StaticToken::new("outgoing-token".to_owned())
                        .expect("outgoing token is valid"),
                ),
                "producer-profile".to_owned(),
                "producer-a".to_owned(),
                7,
                Some(key),
                Some(recipient.to_owned()),
            )
            .expect("review authority is valid"),
        )
    };
    let authorities = Arc::new(
        ReviewAuthorityRegistry::new(BTreeMap::from([
            (
                "casework-a".to_owned(),
                make_authority(
                    "casework-a",
                    "registry-a",
                    ReviewCompletionHarness::keys(1, Some(2)),
                ),
            ),
            (
                "casework-b".to_owned(),
                make_authority(
                    "casework-b",
                    "registry-b",
                    ReviewCompletionHarness::keys(3, None),
                ),
            ),
        ]))
        .expect("review authority registry is valid"),
    );
    let receiver = Arc::new(ReviewCompletionReceiver::new(pool.clone(), authorities));
    let service = Arc::new(
        HttpService::new(
            registry,
            read_identity(),
            Arc::new(RecordingReadService::default()),
            Arc::new(Ready),
            cursor_codec(),
        )
        .with_review_completions(receiver),
    );
    let app = authenticated_router(service, authenticator);
    ReviewCompletionHarness { app, pool }
}

impl ReviewCompletionHarness {
    fn keys(current: u8, previous: Option<u8>) -> DeliveryKeys {
        DeliveryKeys::new(
            DeliveryKey::new(&[current; 32]).unwrap(),
            previous.map(|byte| DeliveryKey::new(&[byte; 32]).unwrap()),
        )
        .unwrap()
    }

    fn request(
        recipient: Option<&str>,
        id: &str,
        offset: i64,
        signing_keys: Option<DeliveryKeys>,
        content_type: &str,
        body: Vec<u8>,
    ) -> Request<Body> {
        let timestamp = chrono::Utc::now().timestamp().checked_add(offset).unwrap() as u64;
        let mut builder = Request::builder()
            .method("POST")
            .uri("/v1/review-completions")
            .header("webhook-id", id)
            .header("webhook-timestamp", timestamp.to_string())
            .header("content-type", content_type);
        if let Some(recipient) = recipient {
            builder = builder.header("registry-recipient-binding", recipient);
        }
        if let Some(keys) = signing_keys {
            builder = builder.header(
                "webhook-signature",
                sign(&keys, id, timestamp, &body).unwrap(),
            );
        }
        builder.body(Body::from(body)).unwrap()
    }

    fn valid_body_value() -> Value {
        json!({
            "type": "review.completed",
            "eventId": REVIEW_COMPLETION_EVENT_ID,
            "requestId": REVIEW_COMPLETION_REQUEST_ID,
            "resultId": REVIEW_COMPLETION_RESULT_ID,
            "completedAt": chrono::Utc::now(),
        })
    }

    fn valid_body() -> Vec<u8> {
        serde_json::to_vec(&Self::valid_body_value()).unwrap()
    }

    fn valid_request(offset: i64, key: DeliveryKeys) -> Request<Body> {
        Self::request(
            Some("registry-a"),
            REVIEW_COMPLETION_EVENT_ID,
            offset,
            Some(key),
            "application/json",
            Self::valid_body(),
        )
    }

    fn signed_body(id: &str, body: Vec<u8>) -> Request<Body> {
        Self::request(
            Some("registry-a"),
            id,
            0,
            Some(Self::keys(1, None)),
            "application/json",
            body,
        )
    }

    async fn send(&self, request: Request<Body>) -> axum::response::Response {
        self.app.clone().oneshot(request).await.unwrap()
    }

    async fn assert_auth_refusal(&self, request: Request<Body>, expected_check: &str, label: &str) {
        use registry_platform_authcommon::RefusalNote;
        let code = ProblemCode::AuthenticationRefused;
        let response = self.send(request).await;
        assert_eq!(
            response
                .extensions()
                .get::<RefusalNote>()
                .map(|note| note.check.as_str()),
            Some(expected_check),
            "{label}: refusal check"
        );
        assert_eq!(response.status().as_u16(), code.status(), "{label}: status");
        assert_eq!(
            response.headers()["www-authenticate"],
            r#"Registry-Signature scheme="standard-webhooks", version="v1""#,
            "{label}: www-authenticate"
        );
        let problem = body_json(response).await;
        assert_review_completion_problem(&problem, code, None, &[], label);
    }

    async fn assert_invalid_body(
        &self,
        label: &str,
        webhook_id: &str,
        body: Vec<u8>,
        field_path: Option<&str>,
        forbidden: &[&str],
    ) {
        let code = ProblemCode::RequestInvalid;
        let response = self.send(Self::signed_body(webhook_id, body)).await;
        assert_eq!(response.status().as_u16(), code.status(), "{label}: status");
        let problem = body_json(response).await;
        assert_review_completion_problem(&problem, code, field_path, forbidden, label);
    }
}

fn assert_review_completion_problem(
    problem: &Value,
    code: ProblemCode,
    field_path: Option<&str>,
    forbidden: &[&str],
    label: &str,
) {
    assert_eq!(problem["code"], code.code(), "{label}: code");
    assert_eq!(problem["type"], code.type_uri(), "{label}: type");
    assert_eq!(problem["title"], code.title(), "{label}: title");
    assert_eq!(problem["status"], code.status(), "{label}: status field");
    assert_eq!(problem["detail"], code.description(), "{label}: detail");
    let expected_field_path = field_path.map(|path| Value::String(path.to_owned()));
    assert_eq!(
        problem.get("fieldPath"),
        expected_field_path.as_ref(),
        "{label}: fieldPath"
    );
    let rendered = problem.to_string();
    assert!(!rendered.contains("canary"), "{label}: leaked canary");
    for value in forbidden {
        assert!(!rendered.contains(value), "{label}: leaked submitted value");
    }
}

#[tokio::test]
async fn review_completion_authentication_refusals_use_the_registered_problem() {
    let harness = review_completion_harness();
    let event = REVIEW_COMPLETION_EVENT_ID;
    let keys = ReviewCompletionHarness::keys;
    let body = ReviewCompletionHarness::valid_body;
    let valid = ReviewCompletionHarness::valid_request;
    let req = |recipient, id, signing_keys, content_type, payload| {
        ReviewCompletionHarness::request(recipient, id, 0, signing_keys, content_type, payload)
    };
    let mut duplicate = valid(0, keys(1, None));
    duplicate.headers_mut().append(
        "webhook-signature",
        HeaderValue::from_static("v1,duplicate-canary"),
    );
    let mut malformed = valid(0, keys(1, None));
    malformed.headers_mut().insert(
        "webhook-timestamp",
        HeaderValue::from_static("malformed-canary"),
    );
    for (request, check) in [
        (
            req(None, event, Some(keys(1, None)), "application/json", body()),
            "delivery-signature",
        ),
        (
            req(
                Some("wrong-recipient-canary"),
                event,
                Some(keys(1, None)),
                "application/json",
                body(),
            ),
            "delivery-signature",
        ),
        (
            req(Some("registry-a"), event, None, "application/json", body()),
            "delivery-signature",
        ),
        (
            req(Some("registry-a"), event, None, "text/plain", body()),
            "delivery-signature",
        ),
        (duplicate, "delivery-signature"),
        (valid(0, keys(4, None)), "delivery-signature"),
        (valid(0, keys(3, None)), "delivery-signature"),
        (valid(-301, keys(1, None)), "delivery-freshness"),
        (malformed, "delivery-freshness"),
    ] {
        harness.assert_auth_refusal(request, check, check).await;
    }
    assert_eq!(harness.pool.status().size, 0);
    for (request, expected) in [
        (
            req(
                Some("registry-a"),
                event,
                Some(keys(1, None)),
                "text/plain",
                body(),
            ),
            415,
        ),
        (
            req(
                Some("registry-a"),
                "another-event",
                Some(keys(1, None)),
                "application/json",
                body(),
            ),
            400,
        ),
        (
            req(
                Some("registry-a"),
                event,
                Some(keys(1, None)),
                "application/json",
                vec![b'a'; 2049],
            ),
            413,
        ),
    ] {
        assert_eq!(harness.send(request).await.status().as_u16(), expected);
    }
    for (key, expected) in [
        (2, StatusCode::SERVICE_UNAVAILABLE),
        (3, StatusCode::UNAUTHORIZED),
    ] {
        let response = harness.send(valid(0, keys(key, None))).await;
        assert_eq!(response.status(), expected);
    }
    // Unix seconds on the wire are compared against the receiver's subsecond clock.
    for (offset, previous) in [(-299, None), (300, None), (0, Some(2))] {
        let response = harness.send(valid(offset, keys(1, previous))).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
}

#[tokio::test]
async fn review_completion_invalid_body_refusals_locate_fixed_members() {
    let harness = review_completion_harness();
    let event = REVIEW_COMPLETION_EVENT_ID;
    let keys = ReviewCompletionHarness::keys;
    let empty: &[&str] = &[];
    fn body_with(edit: impl FnOnce(&mut serde_json::Map<String, Value>)) -> Vec<u8> {
        let mut value = ReviewCompletionHarness::valid_body_value();
        edit(value.as_object_mut().expect("completion body is an object"));
        serde_json::to_vec(&value).unwrap()
    }
    let without = |field: &str| body_with(|obj| assert!(obj.remove(field).is_some()));
    let with_field = |field: &str, replacement: Value| {
        body_with(|obj| {
            obj.insert(field.to_owned(), replacement);
        })
    };

    for (field, missing_forbidden, bad_string, wrong_type, wrong_forbidden) in [
        (
            "type",
            &[
                REVIEW_COMPLETION_EVENT_ID,
                REVIEW_COMPLETION_REQUEST_ID,
                REVIEW_COMPLETION_RESULT_ID,
            ][..],
            "review.unknown-type-canary",
            json!(42),
            empty,
        ),
        (
            "eventId",
            &[REVIEW_COMPLETION_EVENT_ID][..],
            "not-a-uuid-event-canary",
            json!(false),
            empty,
        ),
        (
            "requestId",
            &[REVIEW_COMPLETION_REQUEST_ID][..],
            "not-a-uuid-request-canary",
            json!(false),
            empty,
        ),
        (
            "resultId",
            &[REVIEW_COMPLETION_RESULT_ID][..],
            "not-a-uuid-result-canary",
            json!({"nestedKeyCanary": "bad-result-canary"}),
            &["nestedKeyCanary", "bad-result-canary"][..],
        ),
        (
            "completedAt",
            empty,
            "not-a-timestamp-canary",
            json!(1_700_000_000),
            empty,
        ),
    ] {
        let path = format!("/{field}");
        let bad_forbidden = [bad_string];
        for (kind, body, forbidden) in [
            ("missing", without(field), missing_forbidden),
            (
                "malformed",
                with_field(field, json!(bad_string)),
                bad_forbidden.as_slice(),
            ),
            ("non-string", with_field(field, wrong_type), wrong_forbidden),
        ] {
            harness
                .assert_invalid_body(
                    &format!("{kind} {field}"),
                    event,
                    body,
                    Some(&path),
                    forbidden,
                )
                .await;
        }
    }

    for (field, webhook_id) in [
        ("eventId", NIL_UUID),
        ("requestId", event),
        ("resultId", event),
    ] {
        let path = format!("/{field}");
        harness
            .assert_invalid_body(
                &format!("nil {field}"),
                webhook_id,
                with_field(field, json!(NIL_UUID)),
                Some(&path),
                &[NIL_UUID],
            )
            .await;
    }

    let now = chrono::Utc::now();
    let old_completed_at = (now - chrono::Duration::days(8)).to_rfc3339();
    let future_completed_at = (now + chrono::Duration::minutes(10)).to_rfc3339();
    let old_forbidden = [old_completed_at.as_str()];
    let future_forbidden = [future_completed_at.as_str()];
    let valid = ReviewCompletionHarness::valid_body_value();
    let positional = json!([
        valid["type"],
        valid["eventId"],
        valid["requestId"],
        valid["resultId"],
        valid["completedAt"],
    ]);
    let duplicate_key_body = format!(
        r#"{{"type":"review.completed","type":"duplicate-type-canary","eventId":"{event}","requestId":"{REVIEW_COMPLETION_REQUEST_ID}","resultId":"{REVIEW_COMPLETION_RESULT_ID}","completedAt":"{}"}}"#,
        now.to_rfc3339(),
    )
    .into_bytes();

    for (label, body, field_path, forbidden) in [
        (
            "completedAt older than recovery window",
            with_field("completedAt", json!(old_completed_at)),
            Some("/completedAt"),
            old_forbidden.as_slice(),
        ),
        (
            "completedAt beyond future skew window",
            with_field("completedAt", json!(future_completed_at)),
            Some("/completedAt"),
            future_forbidden.as_slice(),
        ),
        (
            "malformed json syntax",
            br#"{"type":"review.completed","eventId":"malformed-json-canary"#.to_vec(),
            None,
            &["malformed-json-canary"][..],
        ),
        (
            "non-object array root",
            br#"["array-root-canary"]"#.to_vec(),
            None,
            &["array-root-canary"][..],
        ),
        (
            "complete positional array root",
            serde_json::to_vec(&positional).unwrap(),
            None,
            &[
                event,
                REVIEW_COMPLETION_REQUEST_ID,
                REVIEW_COMPLETION_RESULT_ID,
            ][..],
        ),
        (
            "non-object scalar root",
            br#""scalar-root-canary""#.to_vec(),
            None,
            &["scalar-root-canary"][..],
        ),
        ("empty body", Vec::new(), None, empty),
        (
            "unknown top-level member",
            with_field("unknownMemberCanary", json!("unknown-value-canary")),
            None,
            &["unknownMemberCanary", "unknown-value-canary"][..],
        ),
        (
            "duplicate key",
            duplicate_key_body,
            None,
            &["duplicate-type-canary"][..],
        ),
    ] {
        harness
            .assert_invalid_body(label, event, body, field_path, forbidden)
            .await;
    }

    for (label, webhook_id) in [
        (
            "webhook-id differs from eventId",
            "mismatched-webhook-id-canary",
        ),
        (
            "distinct uuid webhook-id differs from eventId",
            "00000000-0000-4000-8000-000000000099",
        ),
    ] {
        harness
            .assert_invalid_body(
                label,
                webhook_id,
                ReviewCompletionHarness::valid_body(),
                None,
                &[webhook_id, event],
            )
            .await;
    }
    assert_eq!(harness.pool.status().size, 0);

    // Authentication precedence and 413/415/401 controls hold when the body
    // carries a single fixed member fault.
    let faulty_body = with_field("type", json!("review.precedence-type-canary"));
    let req = |offset, key, content_type, body| {
        ReviewCompletionHarness::request(Some("registry-a"), event, offset, key, content_type, body)
    };
    for (label, offset, key, content_type, expected_check) in [
        (
            "missing signature precedes 415 and 400",
            0,
            None,
            "text/plain",
            "delivery-signature",
        ),
        (
            "wrong signing key precedes 400",
            0,
            Some(keys(4, None)),
            "application/json",
            "delivery-signature",
        ),
        (
            "stale timestamp precedes 400",
            -301,
            Some(keys(1, None)),
            "application/json",
            "delivery-freshness",
        ),
    ] {
        harness
            .assert_auth_refusal(
                req(offset, key, content_type, faulty_body.clone()),
                expected_check,
                label,
            )
            .await;
    }

    let media_type_code = ProblemCode::UnsupportedMediaType;
    let wrong_media = harness
        .send(req(0, Some(keys(1, None)), "text/plain", faulty_body))
        .await;
    assert_eq!(wrong_media.status().as_u16(), media_type_code.status());
    let problem = body_json(wrong_media).await;
    assert_review_completion_problem(
        &problem,
        media_type_code,
        None,
        empty,
        "wrong content type precedes 400",
    );

    let oversized = harness
        .send(req(
            0,
            Some(keys(1, None)),
            "application/json",
            vec![b'a'; 2049],
        ))
        .await;
    assert_eq!(oversized.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let oversized_bytes = to_bytes(oversized.into_body(), 1024)
        .await
        .expect("413 body reads");
    assert!(oversized_bytes.is_empty());

    assert_eq!(harness.pool.status().size, 0);

    // The same values in an object reach the unavailable database.
    let request = ReviewCompletionHarness::signed_body(event, serde_json::to_vec(&valid).unwrap());
    assert_eq!(
        harness.send(request).await.status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
}

/// A token from `agent-client` that carries no kind, granting what the
/// `standing-human` profile requires but the kind.
fn kindless_human_profile_claims() -> Value {
    json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "scope": "registry.read",
        "registry_purpose": "record-review"
    })
}

const STANDING_HUMAN: &str = "standing-human";

fn standing_human_path() -> String {
    format!("/v1/records/cases/{RECORD_ID}?accessProfile={STANDING_HUMAN}")
}

#[tokio::test]
async fn a_human_only_profile_refuses_an_unspecified_kind() {
    let harness = contextual_harness().await;
    let token = harness.idp.mint_token(kindless_human_profile_claims());

    let response = harness
        .send(&standing_human_path(), &[bearer(&token)], None)
        .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        refusal_note(&response).check,
        registry_platform_authcommon::FailedCheck::ActorKind
    );
    assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_declared_client_kind_admits_a_token_without_a_kind() {
    let harness = contextual_harness_declaring(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
        None,
        DeclaredKinds::Clients(BTreeMap::from([(
            "agent-client".to_owned(),
            ActorKind::Human,
        )])),
    )
    .await;
    let token = harness.idp.mint_token(kindless_human_profile_claims());

    let response = harness
        .send(&standing_human_path(), &[bearer(&token)], None)
        .await;

    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_token_kind_that_contradicts_the_declared_kind_is_refused() {
    let harness = contextual_harness_declaring(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
        None,
        DeclaredKinds::Clients(BTreeMap::from([(
            "agent-client".to_owned(),
            ActorKind::Human,
        )])),
    )
    .await;
    let mut claims = kindless_human_profile_claims();
    claims["registry_actor_kind"] = json!("service");
    let token = harness.idp.mint_token(claims);

    let response = harness
        .send(&standing_human_path(), &[bearer(&token)], None)
        .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        refusal_note(&response).check,
        registry_platform_authcommon::FailedCheck::ActorKind
    );
    assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_unlisted_client_is_refused() {
    let harness = contextual_harness().await;
    let mut claims = kindless_human_profile_claims();
    claims["azp"] = json!("unlisted-client");
    claims["registry_actor_kind"] = json!("human");
    let token = harness.idp.mint_token(claims);

    let response = harness
        .send(&standing_human_path(), &[bearer(&token)], None)
        .await;

    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        refusal_note(&response).check,
        registry_platform_authcommon::FailedCheck::TokenClient
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_identity_only_token_is_refused_without_a_declared_kind() {
    let harness = contextual_harness().await;
    let mut without_scope = kindless_human_profile_claims();
    without_scope
        .as_object_mut()
        .expect("claims are an object")
        .remove("scope");
    let mut sign_in_scopes = kindless_human_profile_claims();
    sign_in_scopes["scope"] = json!("openid profile email");

    for claims in [without_scope, sign_in_scopes] {
        let token = harness.idp.mint_token(claims.clone());
        let response = harness
            .send(&standing_human_path(), &[bearer(&token)], None)
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{claims}");
        let note = refusal_note(&response);
        assert_eq!(
            note.check,
            registry_platform_authcommon::FailedCheck::ActorKind,
            "{claims}"
        );
        assert!(
            note.remedy
                .is_some_and(|remedy| remedy.contains("actorKind")),
            "the refusal names the settings that declare a kind: {note:?}"
        );
    }
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

/// A kind the token claims does not lift the identity-only rule: only a kind
/// the operator declares does. A scopeless token that claims its own kind,
/// and is not delegated, is refused.
#[tokio::test]
async fn a_scopeless_token_that_claims_a_kind_is_identity_only_without_a_declared_kind() {
    let harness = contextual_harness().await;
    for kind in ["human", "agent", "service"] {
        let mut claims = kindless_human_profile_claims();
        let members = claims.as_object_mut().expect("claims are an object");
        members.remove("scope");
        members.insert("registry_actor_kind".to_owned(), json!(kind));
        let token = harness.idp.mint_token(claims);
        let response = harness
            .send(&standing_human_path(), &[bearer(&token)], None)
            .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN, "{kind}");
        assert_eq!(
            refusal_note(&response).check,
            registry_platform_authcommon::FailedCheck::ActorKind,
            "{kind}"
        );
    }
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn task_grant_is_exactly_bound_and_cannot_fall_back_to_standing_authority() {
    let harness = contextual_harness().await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = json!({
        "aud": AUDIENCE,
        "scope": "registry.read",
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "agent",
        "registry_purpose": "record-review",
        "registry_grant_id": "00000000-0000-4000-8000-0000000000bb",
        "registry_approver": "h:synthetic-approver",
        "registry_grant_source_issuer": "https://casework.example",
        "registry_grant_client": "agent-client",
        "registry_grant_resource": AUDIENCE,
        "registry_grant_exp": now + 600,
        "registry_grant_bounds": {"type":"breg","permissions":[{"collection":"cases","operations":["get"]}]},
        "tenant_claim": "flat-claim-must-not-control-task-row",
        "identity": {"tenant_claim": "tenant-from-approved-identity"}
    });
    let token = harness.signed_token(claims.clone(), "JWT");
    let delegated = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(delegated.status(), StatusCode::OK);
    {
        let requests = harness.records.requests.lock().unwrap();
        let context = &requests[0].context;
        let task_grant = context.task_grant().expect("task grant is retained");
        assert_eq!(
            task_grant.subjects(),
            &BTreeMap::from([(
                "tenant_claim".to_owned(),
                json!("tenant-from-approved-identity"),
            )])
        );
        assert_eq!(
            context.row_boundaries()[0].values(),
            &BTreeSet::from(["tenant-from-approved-identity".to_owned()])
        );
    }

    let standing = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_ne!(standing.status(), StatusCode::OK);

    let mut wrong_issuer = claims.clone();
    wrong_issuer["registry_grant_source_issuer"] = json!("https://other-casework.example");
    let refused = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
            &[bearer(&harness.signed_token(wrong_issuer, "JWT"))],
            None,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    let mut wider = claims;
    wider["registry_grant_bounds"] =
        json!({"type":"breg","permissions":[{"collection":"cases","operations":["get","list"]}]});
    let refused = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
            &[bearer(&harness.signed_token(wider.clone(), "JWT"))],
            None,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);
    let token = harness.signed_token(wider, "JWT");
    let list = harness
        .send(
            "/v1/records/cases?accessProfile=delegated-agent",
            &[bearer(&token)],
            None,
        )
        .await;
    assert_ne!(list.status(), StatusCode::OK);
    assert_eq!(
        harness.records.calls.load(Ordering::SeqCst),
        2,
        "the profile's Get-only ceiling refuses List before Record IO"
    );
}

fn delegated_task_claims(now: u64) -> Value {
    json!({
        "aud": AUDIENCE,
        "scope": "registry.read",
        "sub": PRINCIPAL,
        "registry_principal": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "agent",
        "registry_purpose": "record-review",
        "request_purpose": "record-review",
        "registry_grant_id": "00000000-0000-4000-8000-0000000000bf",
        "registry_approver": "h:synthetic-approver",
        "registry_grant_source_issuer": "https://casework.example",
        "registry_grant_client": "agent-client",
        "registry_grant_resource": AUDIENCE,
        "registry_grant_exp": now + 600,
        "registry_grant_bounds": {"type":"breg","permissions":[{"collection":"cases","operations":["get"]}]},
        "identity": {"tenant_claim": "tenant-from-approved-identity"}
    })
}

#[tokio::test]
async fn openapi_lists_parties_for_non_delegated_service_and_agent_principals() {
    let mut source = project_with_membership(CONTEXTUAL_PROJECT, &["service", "delegated-agent"]);
    source.push_str(
        r#"
  service:
    principalClaim: sub
    actorKind: service
    requiredScopes: [registry.read]
    permissions:
      records:
        - {recordType: case, operations: [get], readableFields: [label], rowBoundaries: unrestricted}
"#,
    );
    let harness = contextual_harness_with(
        &source,
        AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
        None,
    )
    .await;
    let mut service = kindless_human_profile_claims();
    service["registry_actor_kind"] = json!("service");
    // Keep the same task grant and agent profile on both sides of delegation.
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let agent = delegated_task_claims(now);
    let mut delegated = agent.clone();
    delegated["act"] = json!({"sub": ACTOR_ID});
    let mut advertised_to = Vec::new();
    for (caller, claims) in [
        ("service", service),
        ("agent", agent),
        ("delegated agent", delegated),
    ] {
        let response = harness
            .send(
                "/openapi.json",
                &[bearer(&harness.signed_token(claims, "JWT"))],
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{caller}");
        let document = body_json(response).await;
        assert!(
            document["paths"]
                .get(registry_platform_oidc::mandate::MANDATE_CHECK_PATH)
                .is_none(),
            "{caller} has no mandate grant"
        );
        let path = document["paths"].get("/v1/acting-for/parties");
        let schema = document["components"]["schemas"].get("BRegActingForPartiesPageV1");
        if let Some(path) = path {
            assert_eq!(path["get"]["operationId"], "acting-for.parties.list");
            assert_eq!(
                path["get"]["responses"]["200"]["content"]["application/json"]["schema"],
                json!({"$ref": "#/components/schemas/BRegActingForPartiesPageV1"}),
                "{caller}"
            );
            let schema = schema.unwrap_or_else(|| {
                panic!("advertised parties path must declare BRegActingForPartiesPageV1 ({caller})")
            });
            assert_eq!(schema["additionalProperties"], false, "{caller}: {schema}");
            assert_eq!(
                schema["required"],
                json!(["register", "parties", "pageInfo"]),
                "{caller}: {schema}"
            );
            assert_eq!(
                schema["properties"]["register"]["type"], "string",
                "{caller}: {schema}"
            );
            assert_eq!(
                schema["properties"]["parties"]["items"]["additionalProperties"], false,
                "{caller}: {schema}"
            );
            for (location, properties) in [
                (
                    "party item",
                    &schema["properties"]["parties"]["items"]["properties"],
                ),
                (
                    "party source",
                    &schema["properties"]["parties"]["items"]["properties"]["sources"]["items"]
                        ["properties"],
                ),
                ("pageInfo", &schema["properties"]["pageInfo"]["properties"]),
            ] {
                let properties = properties.as_object().unwrap_or_else(|| {
                    panic!("{location} properties must be an object ({caller}): {schema}")
                });
                assert!(
                    !properties.contains_key("register"),
                    "register is top-level only, not on {location} ({caller}): {schema}"
                );
            }
            advertised_to.push(caller);
        }
        assert_eq!(schema.is_some(), path.is_some(), "{caller}");
    }
    assert_eq!(advertised_to, ["service", "agent"]);
}

#[tokio::test]
async fn served_openapi_describes_the_mandate_check_for_a_mandate_only_service() {
    use registry_platform_oidc::mandate::{MANDATE_CHECK_PATH, MAX_REQUEST_BYTES};

    let source = include_str!("../../../products/breg/examples/guardian-for-child/registry.yaml")
        .replace(
            "accessProfiles:",
            r#"accessProfiles:
  checker:
    principalClaim: sub
    actorKind: service
    requesterClients: [agent-client]
    requiredScopes: [registry:mandates:check]
    permissions:
      mandateChecks: [guardianship]"#,
        );
    let harness =
        contextual_harness_with(&source, AuthorityClaimConfig::new("sub", None), None).await;
    let mut claims = json!({
        "aud": AUDIENCE, "sub": PRINCIPAL, "azp": "agent-client",
        "registry_actor_kind": "service", "scope": "registry:mandates:check"
    });
    let token = harness.idp.mint_token(claims.clone());
    let response = harness.send("/openapi.json", &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    let served = body_json(response).await;
    assert!(served["paths"]
        .as_object()
        .unwrap()
        .keys()
        .all(|path| !path.starts_with("/v1/records/")));
    let artifact = harness
        .registry
        .artifacts()
        .get("generated/openapi.json")
        .unwrap();
    let generated: Value = serde_json::from_slice(&artifact.bytes).unwrap();
    let operation = &served["paths"][MANDATE_CHECK_PATH]["post"];
    assert_eq!(operation["x-registry-maximumBytes"], MAX_REQUEST_BYTES);
    assert_eq!(operation, &generated["paths"][MANDATE_CHECK_PATH]["post"]);
    assert_eq!(
        served["components"]["schemas"]["Problem"],
        generated["components"]["schemas"]["Problem"]
    );
    for document in [&generated, &served] {
        assert_mandate_schemas(document);
    }

    claims["scope"] = json!("registry.read");
    let missing_scope = harness.idp.mint_token(claims);
    for (path, credential) in [
        ("/openapi.json", &missing_scope),
        ("/openapi.json?accessProfile=registrar", &token),
    ] {
        let response = harness.send(path, &[bearer(credential)], None).await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND, "{path}");
        assert_eq!(body_json(response).await["code"], "resource.not-found");
    }
}

fn assert_mandate_schemas(document: &Value) {
    use registry_platform_oidc::mandate::{
        Mandate, MandateActor, MandateBasis, MandateCheckAnswer, MandateCheckRequest,
        MandateOperation, MANDATE_CHECK_PATH,
    };

    let operation = &document["paths"][MANDATE_CHECK_PATH]["post"];
    let validator = |body: &Value| {
        let mut schema = body["content"]["application/json"]["schema"].clone();
        schema["components"] = document["components"].clone();
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap()
    };
    let request = validator(&operation["requestBody"]);
    let mut check = MandateCheckRequest {
        basis: MandateBasis::PersonContext,
        actor: MandateActor {
            issuer: "urn:synthetic:issuer".to_owned(),
            subject: "guardian".to_owned(),
        },
        party: RECORD_ID.parse().unwrap(),
        mandate_source: registry_platform_yaml::LocalId::new("guardianship").unwrap(),
        operation: MandateOperation::Read,
        context: Some("synthetic.context.value".to_owned()),
    };
    for action in [
        MandateOperation::List,
        MandateOperation::Read,
        MandateOperation::Download,
    ] {
        check.operation = action;
        assert!(request.is_valid(&json!(check)), "{action:?}");
    }
    for (field, value) in [
        ("operation", json!("update")),
        ("party", json!("ABCDEF00-0000-4000-8000-000000000001")),
        ("mandateSource", json!("a".repeat(65))),
        ("extra", json!(true)),
    ] {
        let mut invalid = json!(check);
        invalid[field] = value;
        assert!(!request.is_valid(&invalid), "{field}");
    }
    let mut extra = json!(check);
    extra["actor"]["extra"] = json!(true);
    assert!(!request.is_valid(&extra));
    check.context = None;
    assert!(!request.is_valid(&json!(check)));
    check.basis = MandateBasis::ServiceStated;
    assert!(request.is_valid(&json!(check)));
    check.context = Some("synthetic.context.value".to_owned());
    assert!(!request.is_valid(&json!(check)));

    let answer = validator(&operation["responses"]["200"]);
    let mandate = Mandate {
        source: check.mandate_source,
        record_id: ACTOR_ID.parse().unwrap(),
        revision: 3,
        valid_until: Some("2030-01-01T00:00:00Z".to_owned()),
        copy_age_seconds: Some(2),
    };
    let mut allowed = json!(MandateCheckAnswer::Allowed { mandate });
    assert!(answer.is_valid(&allowed));
    for (field, value) in [
        ("revision", json!(0)),
        ("copyAgeSeconds", json!(-1)),
        ("validUntil", json!("2030-01-01T01:00:00+01:00")),
    ] {
        let mut invalid = allowed.clone();
        invalid["mandate"][field] = value;
        assert!(!answer.is_valid(&invalid), "{field}");
    }
    let mut extra = allowed.clone();
    extra["mandate"]["extra"] = json!(true);
    assert!(!answer.is_valid(&extra));
    let row = allowed["mandate"].as_object_mut().unwrap();
    row.remove("validUntil");
    row.remove("copyAgeSeconds");
    assert!(answer.is_valid(&allowed));
    assert!(answer.is_valid(&json!(MandateCheckAnswer::Refused {})));
    assert!(!answer.is_valid(&json!({"outcome": "allowed"})));
    allowed["outcome"] = json!("refused");
    assert!(!answer.is_valid(&allowed));
}

async fn delegated_read_status(harness: &Harness, token: &str) -> StatusCode {
    harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
            &[bearer(token)],
            None,
        )
        .await
        .status()
}

#[tokio::test]
async fn task_grant_must_name_the_request_principal_and_decides_its_purpose() {
    // The deployment reads the principal from a claim other than `sub` and the
    // direct-token purpose from a claim other than the grant's purpose, and
    // the task profile accepts two purposes. The grant binds only the request
    // that names its own principal, and the request is for the grant's purpose.
    let source = CONTEXTUAL_PROJECT
        .replace("principalClaim: sub", "principalClaim: registry_principal")
        .replace(
            "requiredPurposes: [record-review]\n    taskGrant",
            "requiredPurposes: [record-review, record-audit]\n    taskGrant",
        );
    assert!(source.contains("requiredPurposes: [record-review, record-audit]"));
    let harness = contextual_harness_with(
        &source,
        AuthorityClaimConfig::new("registry_principal", Some("request_purpose".to_owned())),
        None,
    )
    .await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let claims = delegated_task_claims(now);
    let token = harness.signed_token(claims.clone(), "JWT");
    assert_eq!(
        delegated_read_status(&harness, &token).await,
        StatusCode::OK
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    let mut mismatched = claims.clone();
    mismatched["registry_principal"] = json!("another-principal-never-rendered");
    let token = harness.signed_token(mismatched, "JWT");
    assert_eq!(
        delegated_read_status(&harness, &token).await,
        StatusCode::FORBIDDEN,
        "a grant that does not name the request's principal is refused"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    let mut audit = claims;
    audit["registry_purpose"] = json!("record-audit");
    let token = harness.signed_token(audit, "JWT");
    assert_eq!(
        delegated_read_status(&harness, &token).await,
        StatusCode::OK,
        "a grant for another accepted purpose is served for that purpose"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn task_grant_request_purpose_is_the_verified_grant_purpose() {
    // Direct tokens carry their purpose in `request_purpose`. A task-grant
    // request is for the grant's own `registry_purpose`, whatever the
    // configured claim carries or omits. The task profile accepts only
    // `record-review`, and the grant binding compares the grant's purpose
    // with the request purpose, so each served read was for `record-review`.
    let harness = contextual_harness_with(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("request_purpose".to_owned())),
        None,
    )
    .await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut grant = delegated_task_claims(now);
    grant.as_object_mut().unwrap().remove("request_purpose");
    let token = harness.signed_token(grant.clone(), "JWT");
    assert_eq!(
        delegated_read_status(&harness, &token).await,
        StatusCode::OK,
        "a grant token without the configured purpose claim is served"
    );

    for value in [json!("record-audit"), json!(["record-review"])] {
        grant["request_purpose"] = value;
        let token = harness.signed_token(grant.clone(), "JWT");
        assert_eq!(
            delegated_read_status(&harness, &token).await,
            StatusCode::OK,
            "the configured claim on a grant token does not name the request purpose"
        );
    }
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 3);
}

#[tokio::test]
async fn direct_token_purpose_is_read_from_the_configured_claim() {
    let harness = contextual_harness_with(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("request_purpose".to_owned())),
        None,
    )
    .await;
    let path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-human");
    let direct = json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "human",
        "request_purpose": "record-review",
        "registry_purpose": "record-audit",
        "scope": "registry.read",
    });
    let token = harness.signed_token(direct.clone(), "JWT");
    let response = harness.send(&path, &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::OK);

    let mut swapped = direct;
    swapped["request_purpose"] = json!("record-audit");
    swapped["registry_purpose"] = json!("record-review");
    let token = harness.signed_token(swapped, "JWT");
    let response = harness.send(&path, &[bearer(&token)], None).await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a direct token never takes its purpose from `registry_purpose`"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn production_refuses_a_signed_development_task_assertion() {
    let harness = contextual_harness().await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent");
    let mut claims = delegated_task_claims(now);
    let plain = harness.signed_token(claims.clone(), "JWT");
    assert_eq!(
        delegated_read_status(&harness, &plain).await,
        StatusCode::OK
    );

    claims[registry_platform_oidc::POSTURE_CLAIM] = json!("development");
    let development = harness.signed_token(claims, "JWT");
    let response = harness.send(&path, &[bearer(&development)], None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        body_json(response).await["code"],
        "platform.task-grant.development-assertion"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn production_refuses_a_marked_token_without_grant_claims() {
    let harness = contextual_harness().await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-human");
    let mut claims = json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "human",
        "registry_purpose": "record-review",
        "scope": "registry.read",
        "iat": now,
        "exp": now + 600,
    });
    let unmarked = harness.signed_token(claims.clone(), "JWT");
    let response = harness.send(&path, &[bearer(&unmarked)], None).await;
    assert_eq!(response.status(), StatusCode::OK);

    claims[registry_platform_oidc::POSTURE_CLAIM] = json!("development");
    let marked = harness.signed_token(claims, "JWT");
    let response = harness.send(&path, &[bearer(&marked)], None).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(response.headers()["www-authenticate"], "Bearer");
    assert_eq!(
        body_json(response).await["code"],
        "platform.task-grant.development-assertion"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn task_grant_tokens_are_issued_for_at_most_fifteen_minutes() {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let grant = |issued_at: u64, expires_at: u64| {
        let mut claims = delegated_task_claims(now);
        claims["iat"] = json!(issued_at);
        claims["exp"] = json!(expires_at);
        claims
    };
    // Runtime configuration always caps the issued lifetime of every token,
    // at most 7200 s. A task grant needs a shorter token than that ceiling.
    let capped = contextual_harness_with(
        CONTEXTUAL_PROJECT,
        AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
        Some(std::time::Duration::from_secs(7200)),
    )
    .await;
    let fifteen_minutes = capped.signed_token(grant(now, now + 900), "JWT");
    assert_eq!(
        delegated_read_status(&capped, &fifteen_minutes).await,
        StatusCode::OK
    );
    for (issued_at, expires_at) in [(now - 6600, now + 600), (now, now + 901)] {
        let token = capped.signed_token(grant(issued_at, expires_at), "JWT");
        let response = capped
            .send(
                &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
                &[bearer(&token)],
                None,
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::FORBIDDEN,
            "a task grant in a token issued for {} s is refused",
            expires_at - issued_at
        );
        assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    }
    // A task-grant token's `iat` may not be later than now plus the
    // verifier's clock leeway.
    let future_issued = capped.signed_token(grant(now + 86_400, now + 86_400 + 900), "JWT");
    let response = capped
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=delegated-agent"),
            &[bearer(&future_issued)],
            None,
        )
        .await;
    assert_eq!(
        response.status(),
        StatusCode::FORBIDDEN,
        "a task grant in a token issued a day ahead is refused"
    );
    assert_eq!(body_json(response).await["code"], "profile.not-authorized");
    assert_eq!(capped.records.calls.load(Ordering::SeqCst), 1);

    // Tokens without a task grant keep the deployment's ordinary ceiling.
    let ordinary = capped.signed_token(
        json!({
            "aud": AUDIENCE,
            "sub": PRINCIPAL,
            "azp": "agent-client",
            "registry_actor_kind": "human",
            "registry_purpose": "record-review",
            "scope": "registry.read",
            "iat": now - 3000,
            "exp": now + 600
        }),
        "JWT",
    );
    let standing = capped
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-human"),
            &[bearer(&ordinary)],
            None,
        )
        .await;
    assert_eq!(standing.status(), StatusCode::OK);

    // Without a configured ceiling the verifier accepts any lifetime and does
    // not require `iat`; the task-grant bound still holds.
    let uncapped = contextual_harness().await;
    let week = uncapped.signed_token(grant(now - 604_200, now + 600), "JWT");
    assert_eq!(
        delegated_read_status(&uncapped, &week).await,
        StatusCode::FORBIDDEN,
        "a week-long token with ten minutes left is refused"
    );
    let mut without_issued_at = grant(now, now + 600);
    without_issued_at["iss"] = json!(uncapped.idp.issuer());
    without_issued_at["nbf"] = json!(now);
    without_issued_at.as_object_mut().unwrap().remove("iat");
    let token = sign_ed25519_compact_jwt(
        fixtures::ED25519_PRIVATE_JWK,
        "JWT",
        "registry-platform-testing-ed25519-1",
        without_issued_at,
    );
    assert_eq!(
        delegated_read_status(&uncapped, &token).await,
        StatusCode::FORBIDDEN,
        "a task grant in a token without an issue time is refused"
    );
    assert_eq!(uncapped.records.calls.load(Ordering::SeqCst), 0);
}

#[test]
fn task_grant_profile_uses_source_issuer_as_its_only_authority_key() {
    let project = parse_project_yaml(CONTEXTUAL_PROJECT.as_bytes())
        .expect("source-issuer-only task grant parses");
    compile_project(&project, &[], CompileProfile::Authoring)
        .expect("source-issuer-only task grant compiles");

    let retired_authority = CONTEXTUAL_PROJECT.replace(
        "taskGrant: {sourceIssuer: https://casework.example}",
        "taskGrant: {authority: casework-v1, sourceIssuer: https://casework.example}",
    );
    assert!(parse_project_yaml(retired_authority.as_bytes()).is_err());
}

#[tokio::test]
async fn standing_citizen_agent_requires_the_registered_client_actor_pair() {
    let harness = contextual_harness().await;
    let claims = json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "agent",
        "registry_purpose": "citizen-self-service",
        "act": {"sub": ACTOR_ID}
    });
    let accepted = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent"),
            &[bearer(&harness.signed_token(claims.clone(), "JWT"))],
            None,
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    let mut wrong_actor = claims;
    wrong_actor["scope"] = json!("registry.read");
    wrong_actor["act"] = json!({"sub":"00000000-0000-4000-8000-0000000000cc"});
    let refused = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent"),
            &[bearer(&harness.signed_token(wrong_actor, "JWT"))],
            None,
        )
        .await;
    assert_eq!(refused.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        refusal_note(&refused).check,
        registry_platform_authcommon::FailedCheck::Delegation
    );
}

/// A delegated token as a token exchange issues it: no scope, the person's
/// claims, and the actor. Its trusted actor makes it an agent, so it is not
/// identity only.
fn standing_agent_claims(act: Value) -> Value {
    json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "registry_actor_kind": "agent",
        "registry_purpose": "citizen-self-service",
        "act": act
    })
}

#[tokio::test]
async fn standing_agent_actor_may_name_only_the_verified_token_issuer() {
    let harness = contextual_harness().await;
    let path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent");
    let issuer = harness.idp.issuer();
    let accepted = harness
        .send(
            &path,
            &[bearer(&harness.signed_token(
                standing_agent_claims(json!({"sub": ACTOR_ID, "iss": issuer})),
                "JWT",
            ))],
            None,
        )
        .await;
    assert_eq!(accepted.status(), StatusCode::OK);

    for (case, act) in [
        (
            "another issuer",
            json!({"sub": ACTOR_ID, "iss": "https://other-issuer.example"}),
        ),
        ("a non-string issuer", json!({"sub": ACTOR_ID, "iss": 42})),
        (
            "an extra member",
            json!({"sub": ACTOR_ID, "iss": issuer, "client_id": "agent-client"}),
        ),
        (
            "an extra member in place of the issuer",
            json!({"sub": ACTOR_ID, "client_id": "agent-client"}),
        ),
        (
            "a nested actor",
            json!({"sub": ACTOR_ID, "iss": issuer, "act": {"sub": ACTOR_ID}}),
        ),
        ("an issuer without a subject", json!({"iss": issuer})),
    ] {
        let mut claims = standing_agent_claims(act);
        claims["scope"] = json!("registry.read");
        let refused = harness
            .send(&path, &[bearer(&harness.signed_token(claims, "JWT"))], None)
            .await;
        assert_eq!(refused.status(), StatusCode::UNAUTHORIZED, "{case}");
        assert_eq!(
            refusal_note(&refused).check,
            registry_platform_authcommon::FailedCheck::Delegation,
            "{case}"
        );
    }
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn trusted_actor_makes_the_token_an_agent_whatever_kind_it_carries() {
    let harness = contextual_harness().await;
    let agent_path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent");
    let human_path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-human");
    let act = json!({"sub": ACTOR_ID, "iss": harness.idp.issuer()});

    // A token exchange copies the subject's kind into the delegated token.
    let mut copied_kind = standing_agent_claims(act.clone());
    copied_kind["registry_actor_kind"] = json!("human");
    let token = harness.signed_token(copied_kind, "JWT");
    let accepted = harness.send(&agent_path, &[bearer(&token)], None).await;
    assert_eq!(accepted.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    // The same delegation never passes as the human it acts for. Without the
    // actor, the identical claims select the human profile.
    let human = json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "azp": "agent-client",
        "scope": "registry.read",
        "registry_actor_kind": "human",
        "registry_purpose": "record-review"
    });
    let admitted = harness
        .send(
            &human_path,
            &[bearer(&harness.signed_token(human.clone(), "JWT"))],
            None,
        )
        .await;
    assert_eq!(admitted.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);
    let mut delegated_human = human;
    delegated_human["act"] = act;
    let refused = harness
        .send(
            &human_path,
            &[bearer(&harness.signed_token(delegated_human, "JWT"))],
            None,
        )
        .await;
    assert_ne!(refused.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);

    // Without an actor, a claimed agent kind with a scope authenticates as an
    // unbound agent and is still refused by the standing-agent profile.
    let mut unbound = standing_agent_claims(Value::Null);
    let members = unbound
        .as_object_mut()
        .expect("fixture claims are an object");
    members.remove("act");
    members.insert("scope".to_owned(), json!("registry.read"));
    let refused = harness
        .send(
            &agent_path,
            &[bearer(&harness.signed_token(unbound, "JWT"))],
            None,
        )
        .await;
    assert_ne!(refused.status(), StatusCode::OK);
    assert_ne!(
        refused.status(),
        StatusCode::UNAUTHORIZED,
        "a scoped unbound agent reaches profile admission instead of failing as identity-only"
    );
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);
}

/// A token exchange copies the person's kind into the delegated token. Its
/// trusted actor settles it as an agent before the issuer entry's declared
/// kinds, so declaring the agent client's kind, or the issuer's, does not
/// refuse every delegated call.
#[tokio::test]
async fn a_delegated_token_is_an_agent_whatever_kind_its_issuer_entry_declares() {
    let agent_path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent");
    for declared in [
        DeclaredKinds::Clients(BTreeMap::from([(
            "agent-client".to_owned(),
            registry_platform_oidc::ActorKind::Agent,
        )])),
        DeclaredKinds::Issuer(registry_platform_oidc::ActorKind::Agent),
        DeclaredKinds::Issuer(registry_platform_oidc::ActorKind::Service),
    ] {
        let harness = contextual_harness_declaring(
            CONTEXTUAL_PROJECT,
            AuthorityClaimConfig::new("sub", Some("registry_purpose".to_owned())),
            None,
            declared.clone(),
        )
        .await;
        let mut copied_kind =
            standing_agent_claims(json!({"sub": ACTOR_ID, "iss": harness.idp.issuer()}));
        copied_kind["registry_actor_kind"] = json!("human");
        let response = harness
            .send(
                &agent_path,
                &[bearer(&harness.signed_token(copied_kind, "JWT"))],
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK, "{declared:?}");
        assert_eq!(
            harness.records.calls.load(Ordering::SeqCst),
            1,
            "{declared:?}"
        );
    }
}

/// A delegated token from an exchange that grants no scope, or only sign-in
/// scopes, is an agent through its trusted actor, so it is not identity only,
/// whatever kind it copies or none.
#[tokio::test]
async fn a_delegated_token_without_a_scope_is_served_as_an_agent() {
    let harness = contextual_harness().await;
    let agent_path = format!("/v1/records/cases/{RECORD_ID}?accessProfile=standing-agent");
    let mut served = 0;
    for scope in [Value::Null, json!("openid profile email")] {
        for copied_kind in [Value::Null, json!("human"), json!("agent")] {
            let mut claims = standing_agent_claims(json!({"sub": ACTOR_ID}));
            let members = claims
                .as_object_mut()
                .expect("fixture claims are an object");
            for (member, value) in [("scope", &scope), ("registry_actor_kind", &copied_kind)] {
                if value.is_null() {
                    members.remove(member);
                } else {
                    members.insert(member.to_owned(), value.clone());
                }
            }
            let response = harness
                .send(
                    &agent_path,
                    &[bearer(&harness.signed_token(claims, "JWT"))],
                    None,
                )
                .await;
            assert_eq!(response.status(), StatusCode::OK, "{scope} {copied_kind}");
            served += 1;
            assert_eq!(harness.records.calls.load(Ordering::SeqCst), served);
        }
    }
}

#[test]
fn task_profiles_refuse_direct_record_mutation() {
    let direct = CONTEXTUAL_PROJECT.replace(
        "operations: [get]\n          readableFields: [label]\n          rowBoundaries:",
        "operations: [create, get]\n          readableFields: [label]\n          writableFields: [label]\n          rowBoundaries:",
    );
    let project = parse_project_yaml(direct.as_bytes()).expect("direct mutation project parses");
    let failure = compile_project(&project, &[], CompileProfile::Authoring)
        .expect_err("direct target mutation is refused");
    assert!(failure.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "breg.access-profile.task-grant-direct-mutation-forbidden"
    }));
}

fn read_identity() -> ReadRuntimeIdentity {
    ReadRuntimeIdentity {
        package_revision: "package-auth-test".to_owned(),
        schema_fingerprint: "schema-auth-test".to_owned(),
    }
}

fn cursor_codec() -> Arc<CursorCodec> {
    Arc::new(
        CursorCodec::new(
            Zeroizing::new(vec![0x43; 32]),
            std::time::Duration::from_secs(300),
        )
        .expect("test cursor key is valid"),
    )
}

#[tokio::test]
async fn verified_direct_authority_reaches_the_protected_record_service() {
    let harness = Harness::new().await;
    let token = harness.valid_token();
    let response = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let body = body_json(response).await;
    assert_eq!(body["data"]["secret"], "SECRET-RESPONSE-CANARY");
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    let requests = harness.records.requests.lock().expect("record requests");
    let context = &requests[0].context;
    assert_eq!(context.principal(), Some(PRINCIPAL));
    assert_eq!(context.purpose(), Some(PURPOSE));
    assert_eq!(context.row_boundaries().len(), 2);
    assert_eq!(
        context
            .row_boundaries()
            .iter()
            .find(|boundary| boundary.field() == "jurisdiction")
            .expect("jurisdiction boundary")
            .values(),
        &BTreeSet::from([JURISDICTION.to_owned()])
    );
    assert_eq!(
        context
            .row_boundaries()
            .iter()
            .find(|boundary| boundary.field() == "tenant")
            .expect("tenant boundary")
            .values(),
        &BTreeSet::from([TENANT.to_owned()])
    );
}

#[tokio::test]
async fn verified_principal_can_supply_the_exact_scalar_ownership_boundary() {
    for field_type in ["string", "text"] {
        let source = PROJECT
            .replace(
                "field: tenant, claim: tenant, operator: equals",
                "field: tenant, claim: registry_principal, operator: equals",
            )
            .replace(
                "id: tenant, type: string",
                &format!("id: tenant, type: {field_type}"),
            );
        let harness = Harness::with_source(&source).await;
        let mut claims = valid_claims();
        claims.as_object_mut().unwrap().remove("tenant");
        claims["sub"] = json!("different-subject-must-not-be-used");
        let token = harness.idp.mint_token(claims);
        let response = harness
            .send(
                "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
                &[bearer(&token)],
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
        let requests = harness.records.requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let context = &requests[0].context;
        assert_eq!(context.principal(), Some(PRINCIPAL));
        assert_eq!(
            context
                .row_boundaries()
                .iter()
                .find(|boundary| boundary.field() == "tenant")
                .unwrap()
                .values(),
            &BTreeSet::from([PRINCIPAL.to_owned()])
        );
    }
}

#[tokio::test]
async fn reused_principal_still_refuses_missing_malformed_and_out_of_bounds_values() {
    let source = PROJECT.replace(
        "field: tenant, claim: tenant, operator: equals",
        "field: tenant, claim: registry_principal, operator: equals",
    );
    let harness = Harness::with_source(&source).await;
    for value in [
        Value::Null,
        json!([PRINCIPAL]),
        json!({"value": PRINCIPAL}),
        json!(42),
        json!("x".repeat(101)),
    ] {
        let mut claims = valid_claims();
        claims["registry_principal"] = value;
        claims["sub"] = json!(PRINCIPAL);
        let token = harness.idp.mint_token(claims);
        assert_refused_without_record_call(&harness, &token).await;
    }
    let mut claims = valid_claims();
    claims.as_object_mut().unwrap().remove("registry_principal");
    claims["sub"] = json!(PRINCIPAL);
    let token = harness.idp.mint_token(claims);
    assert_refused_without_record_call(&harness, &token).await;
}

#[tokio::test]
async fn principal_reuse_refuses_incompatible_or_colliding_authority_mappings() {
    let idp = MockIdp::start().await;
    for (claim, operator, field_type, expected) in [
        (
            "registry_principal",
            "in",
            "string",
            AuthenticationConfigError::ConflictingClaimExpectation,
        ),
        (
            "registry_principal",
            "equals",
            "int64",
            AuthenticationConfigError::ConflictingClaimExpectation,
        ),
        (
            "purpose",
            "equals",
            "string",
            AuthenticationConfigError::InvalidClaimMapping,
        ),
        (
            "scope",
            "equals",
            "string",
            AuthenticationConfigError::InvalidClaimMapping,
        ),
        // A row claim refuses the protocol and issuer-owned lists.
        (
            "act",
            "equals",
            "string",
            AuthenticationConfigError::InvalidClaimMapping,
        ),
        (
            "identity",
            "equals",
            "string",
            AuthenticationConfigError::InvalidClaimMapping,
        ),
        (
            "registry_grant_extra",
            "equals",
            "string",
            AuthenticationConfigError::InvalidClaimMapping,
        ),
    ] {
        let mut source = PROJECT.replace(
            "field: tenant, claim: tenant, operator: equals",
            &format!("field: tenant, claim: {claim}, operator: {operator}"),
        );
        if field_type != "string" {
            source = source.replace(
                "id: tenant, type: string, required: true, maximumLength: 100",
                &format!("id: tenant, type: {field_type}, required: true"),
            );
        }
        let project = parse_project_yaml(source.as_bytes()).unwrap();
        let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
        assert_eq!(
            authenticator(&registry, &idp, authority_claims()).unwrap_err(),
            expected
        );
    }
    let source = PROJECT
        .replace(
            "field: jurisdiction, claim: jurisdictions, operator: in",
            "field: jurisdiction, claim: registry_principal, operator: equals",
        )
        .replace(
            "field: tenant, claim: tenant, operator: equals",
            "field: tenant, claim: registry_principal, operator: equals",
        )
        .replace("id: tenant, type: string", "id: tenant, type: text");
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    assert_claim_shape_conflict(
        &compile_project(&project, &[], CompileProfile::Authoring).unwrap_err(),
    );
}

/// The compiler refuses a project whose uses of one claim disagree, so the
/// refusal comes before the authenticator is built.
fn assert_claim_shape_conflict(failure: &registry_breg::CompileFailure) {
    assert!(
        failure
            .diagnostics()
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.access.claim-shape-conflict"),
        "{failure:?}"
    );
}

#[tokio::test]
async fn missing_malformed_or_fallback_only_principal_is_refused_before_record_io() {
    let harness = Harness::new().await;
    let mut cases = Vec::new();
    let mut missing = valid_claims();
    missing
        .as_object_mut()
        .unwrap()
        .remove("registry_principal");
    cases.push(harness.signed_token(missing, "JWT"));
    for value in [json!([PRINCIPAL]), json!({"id": PRINCIPAL}), Value::Null] {
        let mut claims = valid_claims();
        claims["registry_principal"] = value;
        cases.push(harness.signed_token(claims, "JWT"));
    }
    let mut fallback_only = valid_claims();
    fallback_only
        .as_object_mut()
        .unwrap()
        .remove("registry_principal");
    fallback_only["sub"] = json!(PRINCIPAL);
    fallback_only["client_id"] = json!(PRINCIPAL);
    fallback_only["azp"] = json!(PRINCIPAL);
    cases.push(harness.signed_token(fallback_only, "JWT"));

    for token in cases {
        assert_refused_without_record_call(&harness, &token).await;
    }
}

#[tokio::test]
async fn malformed_purpose_and_row_boundary_shapes_are_refused_before_record_io() {
    let harness = Harness::new().await;
    let malformed = [
        ("purpose", json!([PURPOSE])),
        ("purpose", Value::Null),
        ("jurisdictions", json!(JURISDICTION)),
        ("jurisdictions", json!([])),
        ("jurisdictions", json!([JURISDICTION, {"id": JURISDICTION}])),
        ("tenant", json!([TENANT])),
        ("tenant", Value::Null),
    ];
    for (name, value) in malformed {
        let mut claims = valid_claims();
        claims[name] = value;
        let token = harness.signed_token(claims, "JWT");
        assert_refused_without_record_call(&harness, &token).await;
    }
}

/// The shape of a row-boundary claim is checked for the token, not for the
/// profile. So one value under `in`, or a list under `equals`, refuses the
/// token also under a profile that never reads the claim. A list of one is fine
/// under `in`, and a profile that does not read the claim admits a token
/// without it.
#[tokio::test]
async fn a_row_boundary_claim_of_the_other_shape_refuses_the_token_under_every_profile() {
    let harness = Harness::new().await;
    let uri = "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=public";
    let mut without = valid_claims();
    without.as_object_mut().unwrap().remove("jurisdictions");
    for (label, claims, status) in [
        ("list of one", valid_claims(), StatusCode::OK),
        ("no claim", without, StatusCode::OK),
        (
            "one value under in",
            with_claim("jurisdictions", json!(JURISDICTION)),
            StatusCode::UNAUTHORIZED,
        ),
        (
            "list under equals",
            with_claim("tenant", json!([TENANT])),
            StatusCode::UNAUTHORIZED,
        ),
    ] {
        let token = harness.signed_token(claims, "JWT");
        let response = harness.send(uri, &[bearer(&token)], None).await;
        assert_eq!(response.status(), status, "{label}");
    }
}

fn with_claim(name: &str, value: Value) -> Value {
    let mut claims = valid_claims();
    claims[name] = value;
    claims
}

/// A multi-valued row-boundary claim that is an empty array is refused as an
/// unauthenticated token on the list, `:current` and `:as-of` reads; a token
/// that omits the claim passes authentication and is concealed at profile
/// admission. Neither reaches the store, so neither can read as "no record in
/// force".
#[tokio::test]
async fn empty_or_missing_row_boundary_claim_refuses_list_current_and_as_of_reads() {
    let source = PROJECT
        .replace(
            "      - {id: tenant, type: string, required: true, maximumLength: 100, classification: internal}\n",
            "      - {id: tenant, type: string, required: true, maximumLength: 100, classification: internal}\n      - {id: valid-from, type: date, required: true, classification: internal}\n      - {id: valid-to, type: date, classification: internal}\n    temporal:\n      startField: valid-from\n      endField: valid-to\n",
        )
        .replace(
            "operations: [get]\n          readableFields: [label, secret]",
            "operations: [get, list]\n          readableFields: [label, secret, valid-from, valid-to]",
        )
        .replace(
            "  canonicalBaseIri: https://authoring.example.test\n",
            "  canonicalBaseIri: https://authoring.example.test\n  timezone: UTC\n",
        );
    let harness = Harness::with_source(&source).await;
    let uris = [
        "/v1/records/cases?accessProfile=caseworker",
        "/v1/records/cases:current?accessProfile=caseworker",
        "/v1/records/cases:as-of?accessProfile=caseworker&asOf=2026-06-05",
    ];

    let control = harness.signed_token(valid_claims(), "JWT");
    for uri in uris {
        let before = harness.records.calls.load(Ordering::SeqCst);
        let response = harness.send(uri, &[bearer(&control)], None).await;
        assert_eq!(response.status(), StatusCode::OK, "control {uri}");
        assert_eq!(
            harness.records.calls.load(Ordering::SeqCst),
            before + 1,
            "control {uri}"
        );
    }

    let mut empty = valid_claims();
    empty["jurisdictions"] = json!([]);
    let empty = harness.signed_token(empty, "JWT");
    let mut missing = valid_claims();
    missing.as_object_mut().unwrap().remove("jurisdictions");
    let missing = harness.signed_token(missing, "JWT");
    for (token, status, code) in [
        (&empty, StatusCode::UNAUTHORIZED, "authentication.refused"),
        (&missing, StatusCode::FORBIDDEN, "profile.not-authorized"),
    ] {
        for uri in uris {
            let before = harness.records.calls.load(Ordering::SeqCst);
            let response = harness.send(uri, &[bearer(token)], None).await;
            assert_eq!(response.status(), status, "{uri}");
            let body = body_json(response).await;
            assert_eq!(body["code"], code, "{uri}");
            assert!(body.get("items").is_none(), "{uri}");
            assert_eq!(
                harness.records.calls.load(Ordering::SeqCst),
                before,
                "{uri} reached the store"
            );
        }
    }
}

/// An identity provider that repeats one value in a multi-valued claim asserts
/// the same authority once, so the repeats collapse instead of refusing the
/// token. The bound on distinct values still applies.
#[tokio::test]
async fn repeated_values_in_a_multi_valued_claim_collapse_to_one_authority() {
    let harness = Harness::new().await;
    let second_jurisdiction = "area-b-never-rendered";
    let mut claims = valid_claims();
    claims["jurisdictions"] = json!([
        JURISDICTION,
        JURISDICTION,
        second_jurisdiction,
        JURISDICTION
    ]);
    let token = harness.signed_token(claims, "JWT");

    let response = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
    {
        let requests = harness.records.requests.lock().expect("record requests");
        let context = &requests[0].context;
        assert_eq!(
            context
                .row_boundaries()
                .iter()
                .find(|boundary| boundary.field() == "jurisdiction")
                .expect("jurisdiction boundary")
                .values(),
            &BTreeSet::from([JURISDICTION.to_owned(), second_jurisdiction.to_owned()])
        );
    }

    let mut repeated_beyond_the_bound = valid_claims();
    repeated_beyond_the_bound["jurisdictions"] = json!(vec![JURISDICTION; 128]);
    let repeated_token = harness.signed_token(repeated_beyond_the_bound, "JWT");
    let response = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            &[bearer(&repeated_token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 2);

    let mut too_many_distinct = valid_claims();
    too_many_distinct["jurisdictions"] = json!((0..65)
        .map(|index| format!("area-{index}-never-rendered"))
        .collect::<Vec<_>>());
    let distinct_token = harness.signed_token(too_many_distinct, "JWT");
    assert_refused_without_record_call(&harness, &distinct_token).await;
}

/// The resource still requires its exact audience, including in a bounded array.
#[tokio::test]
async fn an_array_audience_requires_exact_membership_and_well_formed_bounds() {
    let harness = Harness::new().await;
    for audience in [json!([AUDIENCE]), json!(["urn:example:other", AUDIENCE])] {
        let mut claims = valid_claims();
        claims["aud"] = audience;
        let token = harness.signed_token(claims, "JWT");
        let response = harness
            .send(
                "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
                &[bearer(&token)],
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::OK);
    }
    for audience in [
        json!([]),
        json!(["urn:example:other"]),
        json!([AUDIENCE, ""]),
        json!([AUDIENCE, "  "]),
        json!([AUDIENCE, AUDIENCE]),
        json!([AUDIENCE, 4]),
        json!((0..17)
            .map(|index| if index == 0 {
                AUDIENCE.to_owned()
            } else {
                format!("urn:aud:{index}")
            })
            .collect::<Vec<_>>()),
    ] {
        let mut claims = valid_claims();
        claims["aud"] = audience;
        let token = harness.signed_token(claims, "JWT");
        let calls = harness.records.calls.load(Ordering::SeqCst);
        let response = harness
            .send(
                "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
                &[bearer(&token)],
                None,
            )
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(harness.records.calls.load(Ordering::SeqCst), calls);
    }
}

#[tokio::test]
async fn canonical_id_row_boundary_uses_the_compiled_uuid_claim_type() {
    let project = parse_project_yaml(CANONICAL_ID_BOUNDARY_PROJECT.as_bytes())
        .expect("canonical-id boundary project parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("canonical-id boundary project compiles");
    let idp = MockIdp::start().await;
    let authenticator = service_authenticator(
        &registry,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .expect("the canonical-id boundary binds to its compiled UUID type");

    let token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "scope": "registry.read",
        "registry_actor_kind": "service",
        "registry_principal": PRINCIPAL,
        "record_id": RECORD_ID,
    }));
    authenticator
        .authenticate(&token)
        .await
        .expect("a canonical UUID claim is accepted");

    let invalid_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": PRINCIPAL,
        "record_id": "invalid-uuid-claim-never-rendered",
    }));
    let error = authenticator
        .authenticate(&invalid_token)
        .await
        .expect_err("a malformed canonical-id claim is refused");
    assert_eq!(error, AuthenticationError::InvalidClaims);
    assert!(!format!("{error:?}").contains("invalid-uuid-claim-never-rendered"));
}

#[tokio::test]
async fn issuer_audience_algorithm_token_type_and_signature_are_all_verified() {
    let harness = Harness::new().await;
    let mut wrong_issuer = valid_claims();
    wrong_issuer["iss"] = json!("https://issuer.invalid/URL-CREDENTIAL-CANARY");
    let wrong_issuer = harness.signed_token(wrong_issuer, "JWT");

    let mut wrong_audience = valid_claims();
    wrong_audience["iss"] = json!(harness.idp.issuer());
    wrong_audience["aud"] = json!("urn:wrong:AUDIENCE-CANARY");
    let wrong_audience = harness.signed_token(wrong_audience, "JWT");

    let mut correctly_issued = valid_claims();
    correctly_issued["iss"] = json!(harness.idp.issuer());
    let wrong_type = harness.signed_token(correctly_issued.clone(), "id_token");
    let signed = harness.signed_token(correctly_issued, "JWT");
    let wrong_algorithm = format!(
        "{}.{}",
        "eyJhbGciOiJSUzI1NiIsImtpZCI6InJlZ2lzdHJ5LXBsYXRmb3JtLXRlc3RpbmctZWQyNTUxOS0xIiwidHlwIjoiSldUIn0",
        signed.split_once('.').expect("compact token").1
    );
    let mut wrong_signature = signed;
    let signature_start = wrong_signature.rfind('.').expect("signature separator") + 1;
    let replacement = if wrong_signature.as_bytes()[signature_start] == b'A' {
        "B"
    } else {
        "A"
    };
    wrong_signature.replace_range(signature_start..=signature_start, replacement);

    let verifier = token_verifier(&harness.idp);
    verifier
        .key_source()
        .ensure_key_set()
        .await
        .expect("MockIdP JWKS is reachable before verifier-negative assertions");
    assert_platform_refusal(&verifier, &wrong_issuer, |error| {
        matches!(error, OidcError::IssuerMismatch { .. })
    })
    .await;
    assert_platform_refusal(&verifier, &wrong_audience, |error| {
        matches!(error, OidcError::AudienceMismatch)
    })
    .await;
    assert_platform_refusal(&verifier, &wrong_algorithm, |error| {
        matches!(error, OidcError::AlgorithmNotAllowed)
    })
    .await;
    assert_platform_refusal(&verifier, &wrong_type, |error| {
        matches!(error, OidcError::TokenTypeNotAllowed)
    })
    .await;
    assert_platform_refusal(&verifier, &wrong_signature, |error| {
        matches!(error, OidcError::SignatureInvalid)
    })
    .await;

    for token in [
        wrong_issuer,
        wrong_audience,
        wrong_algorithm,
        wrong_type,
        wrong_signature,
    ] {
        assert_refused_without_record_call(&harness, &token).await;
    }
}

#[tokio::test]
async fn the_rfc9068_typ_pair_admits_both_spellings_as_one_token_type() {
    let harness = Harness::new().await;
    let mut claims = valid_claims();
    claims["iss"] = json!(harness.idp.issuer());
    let short_form = harness.signed_token(claims.clone(), "at+jwt");
    let full_form = harness.signed_token(claims.clone(), "application/at+jwt");
    let legacy_type = harness.signed_token(claims, "JWT");

    for configured in ["at+jwt", "application/at+jwt"] {
        let mut config = verifier_config(&harness.idp);
        config.allowed_typ = access_token_typ_set(configured);
        let authenticator = authenticator_with_verifier(
            &harness.registry,
            &harness.idp,
            config,
            authority_claims(),
        )
        .expect("the RFC 9068 spellings configure one admitted token type");
        for token in [&short_form, &full_form] {
            authenticator
                .authenticate(token)
                .await
                .expect("either RFC 9068 spelling of the media type is accepted");
        }
        let error = authenticator
            .authenticate(&legacy_type)
            .await
            .expect_err("a different token type is still refused");
        assert_eq!(error, AuthenticationError::VerificationRefused);
    }

    let verifier = TokenVerifier::new(
        {
            let mut config = verifier_config(&harness.idp);
            config.allowed_typ = access_token_typ_set("at+jwt");
            config
        },
        key_source(&harness.idp),
    );
    verifier
        .key_source()
        .ensure_key_set()
        .await
        .expect("MockIdP JWKS is reachable before verifier assertions");
    assert_platform_refusal(&verifier, &legacy_type, |error| {
        matches!(error, OidcError::TokenTypeNotAllowed)
    })
    .await;
}

#[tokio::test]
async fn static_jwks_key_refusal_is_bounded_and_repinning_restores_authentication() {
    let harness = Harness::new().await;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut claims = valid_claims();
    claims["iss"] = json!(harness.idp.issuer());
    claims["iat"] = json!(now);
    claims["nbf"] = json!(now);
    claims["exp"] = json!(now + 900);

    let pinned_key_source = |jwk: &str| {
        let document = jwks_from_private_jwk(&PrivateJwk::parse(jwk).expect("JWK parses"));
        let jwk_set = serde_json::from_value::<jsonwebtoken::jwk::JwkSet>(document)
            .expect("static JWKS document parses");
        Arc::new(JwksFetcher::new_static(
            jwk_set,
            JwksFetcherConfig::defaults(),
        ))
    };
    let authenticator = RegistryAuthenticator::new(
        &harness.registry,
        verifier_config(&harness.idp),
        pinned_key_source(fixtures::ED25519_PRIVATE_JWK),
        authority_claims(),
    )
    .expect("a static JWKS pin builds an authenticator");

    let original = sign_ed25519_compact_jwt(
        fixtures::ED25519_PRIVATE_JWK,
        "JWT",
        "registry-platform-testing-ed25519-1",
        claims.clone(),
    );
    authenticator
        .authenticate(&original)
        .await
        .expect("a token from the pinned key is accepted");

    // Provider-side rotation: the IdP now signs with its second key.
    harness.idp.rotate_key();
    let rotated = sign_ed25519_compact_jwt(
        fixtures::ED25519_ROTATED_PRIVATE_JWK,
        "JWT",
        "registry-platform-testing-ed25519-2",
        claims,
    );

    let captured = CapturedLogs::default();
    // Keeps a parallel test thread without a subscriber from disabling a
    // callsite this capture has yet to see.
    let _ = registry_platform_testing::CapturedDiagnosticLogs::default().subscriber();
    let subscriber = tracing_subscriber::fmt()
        .json()
        .with_target(false)
        .with_current_span(false)
        .with_span_list(false)
        .with_writer(captured.clone())
        .with_max_level(tracing::Level::WARN)
        .finish();
    let capture = tracing::subscriber::set_default(subscriber);
    let error = authenticator
        .authenticate(&rotated)
        .await
        .expect_err("a token from the rotated key is refused");
    for index in 0..16 {
        let arbitrary = sign_ed25519_compact_jwt(
            fixtures::ED25519_PRIVATE_JWK,
            "JWT",
            &format!("untrusted-key-canary-{index}"),
            valid_claims(),
        );
        assert_eq!(
            authenticator.authenticate(&arbitrary).await,
            Err(AuthenticationError::VerificationRefused)
        );
    }
    drop(capture);
    assert_eq!(error, AuthenticationError::VerificationRefused);
    let logs =
        String::from_utf8_lossy(&captured.0.lock().expect("captured log buffer")).into_owned();
    assert!(
        logs.contains("unknown or disallowed key identifier"),
        "the refusal names only the known condition; captured: {logs}"
    );
    assert_eq!(
        logs.matches("unknown or disallowed key identifier").count(),
        1
    );
    let event: Value = serde_json::from_str(logs.trim()).expect("production-shaped JSON log");
    assert!(event.get("target").is_none());
    assert!(event["fields"]["message"]
        .as_str()
        .expect("message field")
        .contains("unknown or disallowed key identifier"));
    assert!(logs.contains("does not establish provider key rotation"));
    for value in [
        &rotated,
        PRINCIPAL,
        "untrusted-key-canary",
        "registry-platform-testing-ed25519-2",
    ] {
        assert!(!logs.contains(value), "diagnostics must remain value-free");
    }

    // Re-pin: replace the static document with the provider's current
    // keys and rebuild, as a restart with the refreshed secret does.
    let repinned = RegistryAuthenticator::new(
        &harness.registry,
        verifier_config(&harness.idp),
        pinned_key_source(fixtures::ED25519_ROTATED_PRIVATE_JWK),
        authority_claims(),
    )
    .expect("a re-pinned JWKS builds an authenticator");
    repinned
        .authenticate(&rotated)
        .await
        .expect("the re-pinned document accepts the rotated key");
    let stale = repinned
        .authenticate(&original)
        .await
        .expect_err("a token from the removed key stays refused");
    assert_eq!(stale, AuthenticationError::VerificationRefused);
}

#[tokio::test]
async fn discovery_key_misses_and_denied_keys_do_not_diagnose_rotation() {
    let harness = Harness::new().await;
    let source = key_source(&harness.idp);
    source
        .ensure_key_set()
        .await
        .expect("fixture JWKS is reachable");
    for denied in [false, true] {
        let mut config = verifier_config(&harness.idp);
        let kid = if denied {
            "registry-platform-testing-ed25519-1"
        } else {
            "untrusted-key-canary"
        };
        if denied {
            config.denied_kids.insert(kid.to_owned());
        }
        let authenticator = RegistryAuthenticator::new(
            &harness.registry,
            config,
            source.clone(),
            authority_claims(),
        )
        .expect("discovery verifier is valid");
        let mut claims = valid_claims();
        claims["iss"] = json!(harness.idp.issuer());
        let token = sign_ed25519_compact_jwt(fixtures::ED25519_PRIVATE_JWK, "JWT", kid, claims);
        let captured = registry_platform_testing::CapturedDiagnosticLogs::default();
        let capture = tracing::dispatcher::set_default(
            &captured.subscriber_with_max_level(tracing::Level::WARN),
        );
        for _ in 0..4 {
            assert_eq!(
                authenticator.authenticate(&token).await,
                Err(AuthenticationError::VerificationRefused)
            );
        }
        drop(capture);
        let logs = captured.text();
        assert_eq!(
            logs.matches("unknown or disallowed key identifier").count(),
            1
        );
        assert!(logs.contains("does not establish provider key rotation"));
        assert!(!logs.contains("re-pin"));
        for value in [&token, kid, PRINCIPAL] {
            assert!(!logs.contains(value), "diagnostics must remain value-free");
        }
    }
}

#[tokio::test]
async fn malformed_or_duplicate_bearer_is_refused_before_record_io() {
    use registry_platform_testing::CapturedDiagnosticLogs;
    use tracing::instrument::WithSubscriber;
    for values in [
        vec![],
        vec![HeaderValue::from_static("Bearer canary-not-compact")],
        vec![HeaderValue::from_static("Bearer  canary-double-space")],
        vec![
            HeaderValue::from_static("Bearer canary-one.two.three"),
            HeaderValue::from_static("Bearer canary-four.five.six"),
        ],
    ] {
        let harness = Harness::new().await;
        let captured = CapturedDiagnosticLogs::default();
        let subscriber = captured.subscriber();
        let before = harness.records.calls.load(Ordering::SeqCst);
        let response = harness
            .send(
                "/v1/records/cases/00000000-0000-4000-8000-000000000001",
                &values,
                None,
            )
            .with_subscriber(subscriber)
            .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(response).await["code"], "authentication.refused");
        assert_eq!(harness.records.calls.load(Ordering::SeqCst), before);
        let rendered = captured.text();
        // The process-wide recorder admits a bounded number of lines per
        // check, and other tests in this process spend that budget, so the
        // exact line count is asserted in `tests/authentication_refusals.rs`.
        let refusals = rendered
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).expect("JSON log line"))
            .filter(|event| event["fields"]["message"] == "request refused")
            .collect::<Vec<_>>();
        assert!(refusals.len() <= 1);
        for refusal in &refusals {
            assert!(
                matches!(
                    refusal["fields"]["failed_check"].as_str(),
                    Some("credential-missing" | "credential-malformed")
                ),
                "{refusal}"
            );
        }
        assert!(!rendered.contains("canary"));
        assert!(!rendered.contains("Bearer"));
    }
}

#[tokio::test]
async fn a_request_without_a_bearer_is_refused_on_every_registry_route() {
    let harness = Harness::new().await;
    let injected = VerifiedRequestClaims::authenticated(
        "registry_principal",
        PRINCIPAL,
        BTreeSet::from(["registry.read".to_owned()]),
        Some(PURPOSE.to_owned()),
        BTreeMap::new(),
    )
    .expect("low-level fixture claims");
    for path in [
        "/openapi.json",
        "/v1/registry",
        "/v1/schemas/case",
        "/v1/records/cases/00000000-0000-4000-8000-000000000001",
        "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
        "/v1/records/cases",
        "/v1/not-a-route",
        "/healthz",
    ] {
        for injected in [None, Some(injected.clone())] {
            let before = harness.records.calls.load(Ordering::SeqCst);
            let response = harness.send(path, &[], injected).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{path}");
            assert_eq!(body_json(response).await["code"], "authentication.refused");
            assert_eq!(harness.records.calls.load(Ordering::SeqCst), before);
        }
    }
    for probe in ["/health", "/ready"] {
        let response = harness.send(probe, &[], None).await;
        assert_eq!(response.status(), StatusCode::OK, "{probe}");
    }
}

#[tokio::test]
async fn refusals_and_debug_output_are_value_free() {
    let harness = Harness::new().await;
    let mut claims = valid_claims();
    claims["iss"] = json!(harness.idp.issuer());
    claims["registry_principal"] = json!({"value": PRINCIPAL});
    let token = harness.signed_token(claims, "JWT");
    let error = harness
        .authenticator
        .authenticate(&token)
        .await
        .expect_err("malformed authority claim is refused");
    assert_eq!(error, AuthenticationError::InvalidClaims);
    let error_debug = format!("{error:?}");
    let authenticator_debug = format!("{:?}", harness.authenticator);

    let before = harness.records.calls.load(Ordering::SeqCst);
    let response = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-000000000001",
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_json(response).await.to_string();
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), before);
    for canary in [
        PRINCIPAL,
        PURPOSE,
        JURISDICTION,
        TENANT,
        AUDIENCE,
        harness.idp.issuer().as_str(),
        token.as_str(),
        "URL-CREDENTIAL-CANARY",
    ] {
        assert!(!body.contains(canary), "problem body exposed {canary}");
        assert!(
            !error_debug.contains(canary),
            "error Debug exposed {canary}"
        );
        assert!(
            !authenticator_debug.contains(canary),
            "authenticator Debug exposed {canary}"
        );
    }
}

fn action_only_claim_source() -> Value {
    let mut source = action_source::project();
    source["accessProfiles"]["registrar"]["requiredPurposes"] = json!([PURPOSE]);
    source["accessProfiles"]["registrar"]["permissions"]["actions"][0]["targets"][0]
        ["rowBoundaries"][0] =
        json!({"field": "zone", "claim": "allowed_owners", "operator": "in"});
    source
}

fn compile_action_claim_source(source: &Value) -> CompiledRegistry {
    let project =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    compile_project(&project, &[], CompileProfile::Authoring).unwrap()
}

#[tokio::test]
async fn action_only_target_claims_are_mapped_without_crud_grants() {
    let registry = compile_action_claim_source(&action_only_claim_source());
    assert!(registry
        .entities()
        .values()
        .all(|entity| entity.access_profiles.is_empty()));
    let idp = MockIdp::start().await;
    let authenticator = authenticator(&registry, &idp, authority_claims()).unwrap();
    let mut token_claims = valid_claims();
    token_claims["scope"] = json!("registry:register registry:parent:process");
    token_claims["allowed_owners"] = json!(["zone-a", "zone-b", "zone-a"]);
    let token = idp.mint_token(token_claims.clone());
    let expected = |direct| {
        VerifiedRequestClaims::authenticated_with_actor_kind(
            "registry_principal",
            PRINCIPAL,
            BTreeSet::from([
                "registry:register".to_owned(),
                "registry:parent:process".to_owned(),
            ]),
            Some(PURPOSE.to_owned()),
            direct,
            ActorKind::Service,
        )
        .unwrap()
    };
    assert_eq!(
        authenticator.authenticate(&token).await.unwrap(),
        expected(BTreeMap::from([(
            "allowed_owners".to_owned(),
            VerifiedClaimValue::direct_string_set(BTreeSet::from([
                "zone-a".to_owned(),
                "zone-b".to_owned()
            ]))
            .unwrap()
        )]))
    );
    for value in [
        Value::Null,
        json!("zone-a"),
        json!([]),
        json!([42]),
        json!({"values": ["zone-a"]}),
    ] {
        token_claims["allowed_owners"] = value;
        let token = idp.mint_token(token_claims.clone());
        assert_eq!(
            authenticator.authenticate(&token).await.unwrap_err(),
            AuthenticationError::InvalidClaims
        );
    }
    token_claims
        .as_object_mut()
        .unwrap()
        .remove("allowed_owners");
    let token = idp.mint_token(token_claims);
    // Claims are mapped globally but required by the selected route. Absence
    // supplies no target authority; it cannot be filled from another claim.
    assert_eq!(
        authenticator.authenticate(&token).await.unwrap(),
        expected(BTreeMap::new())
    );
}

#[tokio::test]
async fn action_only_principal_purpose_and_claim_shape_conflicts_are_checked() {
    let idp = MockIdp::start().await;
    let source = action_only_claim_source();
    let registry = compile_action_claim_source(&source);
    assert_eq!(
        authenticator(
            &registry,
            &idp,
            AuthorityClaimConfig::new("wrong_principal", Some("purpose".to_owned()))
        )
        .unwrap_err(),
        AuthenticationConfigError::PrincipalClaimMismatch
    );
    assert_eq!(
        authenticator(
            &registry,
            &idp,
            AuthorityClaimConfig::new("registry_principal", None)
        )
        .unwrap_err(),
        AuthenticationConfigError::PurposeClaimMismatch
    );
    let mut conflicting = source;
    conflicting["accessProfiles"].as_object_mut().unwrap().insert("reader".to_owned(), json!({"principalClaim": "registry_principal", "requiredScopes": ["registry:parent:process"],
        "permissions": {"records": [{"recordType": "parent", "operations": ["get"], "readableFields": ["status"], "rowBoundaries": [{"field": "zone", "claim": "allowed_owners", "operator": "equals"}]}]}
    }));
    let project =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(&conflicting).unwrap())
            .unwrap();
    assert_claim_shape_conflict(
        &compile_project(&project, &[], CompileProfile::Authoring).unwrap_err(),
    );
}

#[tokio::test]
async fn constructor_rejects_empty_duplicate_reserved_and_incomplete_mappings() {
    let harness = Harness::new().await;
    let invalid = [
        AuthorityClaimConfig::new("", Some("purpose".to_owned())),
        AuthorityClaimConfig::new("client_id", Some("purpose".to_owned())),
        AuthorityClaimConfig::new("registry_principal", Some("registry_principal".to_owned())),
    ];
    for claims in invalid {
        let error = authenticator(&harness.registry, &harness.idp, claims)
            .expect_err("unsafe claim mapping is refused");
        assert_eq!(error, AuthenticationConfigError::InvalidClaimMapping);
    }

    for (claims, expected) in [
        (
            AuthorityClaimConfig::new("registry_principal", None),
            AuthenticationConfigError::PurposeClaimMismatch,
        ),
        (
            AuthorityClaimConfig::new("wrong_principal", Some("purpose".to_owned())),
            AuthenticationConfigError::PrincipalClaimMismatch,
        ),
    ] {
        let error = authenticator(&harness.registry, &harness.idp, claims)
            .expect_err("incomplete compiled authority mapping is refused");
        assert_eq!(error, expected);
    }
}

#[tokio::test]
async fn constructor_refuses_protocol_and_issuer_owned_claims_as_authority() {
    let harness = Harness::new().await;
    // Another scope claim, so `scope` is refused as a protocol claim rather
    // than as the configured scope claim.
    let mut verifier = verifier_config(&harness.idp);
    verifier.scope_claim = "registry_scopes".to_owned();
    for name in [
        "act",
        "may_act",
        "scope",
        "nonce",
        "sid",
        "identity",
        "registry_grant_extra",
    ] {
        for claims in [
            AuthorityClaimConfig::new(name, Some("purpose".to_owned())),
            AuthorityClaimConfig::new("registry_principal", Some(name.to_owned())),
        ] {
            let error = authenticator_with_verifier(
                &harness.registry,
                &harness.idp,
                verifier.clone(),
                claims,
            )
            .expect_err("a protocol or issuer-owned claim carries no authority");
            assert_eq!(
                error,
                AuthenticationConfigError::InvalidClaimMapping,
                "{name}"
            );
        }
    }
    authenticator_with_verifier(
        &harness.registry,
        &harness.idp,
        verifier,
        AuthorityClaimConfig::new("registry_principal", Some("acr".to_owned())),
    )
    .expect("an assurance claim may carry the purpose");
}

#[tokio::test]
async fn constructor_rejects_claims_that_shadow_the_fixed_contextual_names() {
    let harness = Harness::new().await;
    let principal_collision =
        AuthorityClaimConfig::new("registry_actor_kind", Some("purpose".to_owned()));
    let purpose_collision =
        AuthorityClaimConfig::new("registry_principal", Some("registry_grant_id".to_owned()));

    for (claims, scope_claim) in [
        (principal_collision, "scope"),
        (purpose_collision, "scope"),
        (authority_claims(), "registry_actor_kind"),
    ] {
        let mut verifier = verifier_config(&harness.idp);
        verifier.scope_claim = scope_claim.to_owned();
        let error = authenticator_with_verifier(&harness.registry, &harness.idp, verifier, claims)
            .expect_err("one claim cannot supply two authority roles");
        assert_eq!(error, AuthenticationConfigError::ConflictingClaimMapping);
        assert!(error.to_string().contains("overlaps"), "{error}");
    }

    let shared_purpose =
        AuthorityClaimConfig::new("registry_principal", Some("registry_purpose".to_owned()));
    authenticator(&harness.registry, &harness.idp, shared_purpose)
        .expect("the contextual purpose may share the configured purpose role");
}

/// The construction refusal is what an operator reads at startup, so each
/// compiled-authority check reports itself. The message still carries no
/// configured claim name or claim value.
#[tokio::test]
async fn compiled_authority_refusals_name_the_check_that_failed_without_values() {
    let harness = Harness::new().await;
    let principal = authenticator(
        &harness.registry,
        &harness.idp,
        AuthorityClaimConfig::new("wrong_principal", Some("purpose".to_owned())),
    )
    .expect_err("a principal claim the compiled profile does not name is refused");
    let purpose = authenticator(
        &harness.registry,
        &harness.idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .expect_err("a compiled purpose requirement without a purpose claim is refused");

    let conflicting_source = PROJECT.replace(
        "          - {field: tenant, claim: tenant, operator: equals}",
        "          - {field: tenant, claim: registry_principal, operator: in}",
    );
    let conflicting_project =
        parse_project_yaml(conflicting_source.as_bytes()).expect("conflicting project parses");
    let conflicting_registry =
        compile_project(&conflicting_project, &[], CompileProfile::Authoring)
            .expect("conflicting project compiles");
    let conflicting = authenticator(&conflicting_registry, &harness.idp, authority_claims())
        .expect_err("the principal claim cannot carry a set of values");

    assert_eq!(principal, AuthenticationConfigError::PrincipalClaimMismatch);
    assert_eq!(purpose, AuthenticationConfigError::PurposeClaimMismatch);
    assert_eq!(
        conflicting,
        AuthenticationConfigError::ConflictingClaimExpectation
    );
    let messages = [
        principal.to_string(),
        purpose.to_string(),
        conflicting.to_string(),
    ];
    assert_eq!(
        messages.iter().collect::<BTreeSet<_>>().len(),
        messages.len(),
        "each compiled authority check reports itself: {messages:?}"
    );
    assert!(messages[0].contains("principal claim"), "{}", messages[0]);
    assert!(messages[1].contains("purpose"), "{}", messages[1]);
    for error in [principal, purpose, conflicting] {
        let rendered = format!("{error} {error:?}");
        for canary in [
            PRINCIPAL,
            PURPOSE,
            JURISDICTION,
            TENANT,
            AUDIENCE,
            "wrong_principal",
            "registry_principal",
        ] {
            assert!(!rendered.contains(canary), "refusal exposed {canary}");
        }
    }
}

#[tokio::test]
async fn constructor_requires_one_exact_bounded_verifier_profile() {
    let harness = Harness::new().await;
    let mut empty_issuer = verifier_config(&harness.idp);
    empty_issuer.issuer = " ".to_owned();
    let mut duplicate_audience = verifier_config(&harness.idp);
    duplicate_audience.audiences.push(AUDIENCE.to_owned());
    let mut duplicate_algorithm = verifier_config(&harness.idp);
    duplicate_algorithm
        .allowed_algorithms
        .push(duplicate_algorithm.allowed_algorithms[0]);
    let mut duplicate_type = verifier_config(&harness.idp);
    duplicate_type.allowed_typ.push("at+jwt".to_owned());
    let mut pair_plus_extra_type = verifier_config(&harness.idp);
    pair_plus_extra_type.allowed_typ = access_token_typ_set("at+jwt");
    pair_plus_extra_type.allowed_typ.push("JWT".to_owned());
    let mut blank_type = verifier_config(&harness.idp);
    blank_type.allowed_typ = vec![" ".to_owned()];
    let mut reserved_scope = verifier_config(&harness.idp);
    reserved_scope.scope_claim = "sub".to_owned();

    for verifier in [
        empty_issuer,
        duplicate_audience,
        duplicate_algorithm,
        duplicate_type,
        pair_plus_extra_type,
        blank_type,
        reserved_scope,
    ] {
        let error = authenticator_with_verifier(
            &harness.registry,
            &harness.idp,
            verifier,
            authority_claims(),
        )
        .expect_err("ambiguous verifier profile is refused");
        assert_eq!(error, AuthenticationConfigError::InvalidVerifierProfile);
    }
}

#[tokio::test]
async fn constructor_accepts_the_compiled_canonical_id_as_a_row_boundary() {
    let source = PROJECT.replace(
        "          rowBoundaries:\n            - {field: jurisdiction, claim: jurisdictions, operator: in}",
        "          rowBoundaries:\n            - {field: id, claim: case_id, operator: equals}\n            - {field: jurisdiction, claim: jurisdictions, operator: in}",
    );
    let project = parse_project_yaml(source.as_bytes()).expect("canonical id project parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .expect("canonical id boundary compiles");
    let idp = MockIdp::start().await;
    authenticator(&registry, &idp, authority_claims())
        .expect("canonical UUID authority is derived from the compiled id field");
}

async fn assert_refused_without_record_call(harness: &Harness, token: &str) {
    let before = harness.records.calls.load(Ordering::SeqCst);
    let response = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker",
            &[bearer(token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let body = body_json(response).await;
    assert_eq!(body["code"], "authentication.refused");
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), before);
}

async fn assert_platform_refusal(
    verifier: &TokenVerifier,
    token: &str,
    expected: impl FnOnce(&OidcError) -> bool,
) {
    let error = verifier
        .verify(token)
        .await
        .expect_err("platform verifier refused token");
    assert!(expected(&error), "unexpected platform verifier refusal");
}

fn authenticator(
    registry: &CompiledRegistry,
    idp: &MockIdp,
    claims: AuthorityClaimConfig,
) -> Result<RegistryAuthenticator, AuthenticationConfigError> {
    authenticator_with_verifier(registry, idp, verifier_config(idp), claims)
}

fn authenticator_with_verifier(
    registry: &CompiledRegistry,
    idp: &MockIdp,
    verifier: TokenVerifierConfig,
    claims: AuthorityClaimConfig,
) -> Result<RegistryAuthenticator, AuthenticationConfigError> {
    let key_source = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    RegistryAuthenticator::new(registry, verifier, key_source, claims)
}

/// [`authenticator`] whose issuer declares every token a service's, so a
/// token that grants no scope is not refused as identity only.
fn service_authenticator(
    registry: &CompiledRegistry,
    idp: &MockIdp,
    claims: AuthorityClaimConfig,
) -> Result<RegistryAuthenticator, AuthenticationConfigError> {
    RegistryAuthenticator::with_issuers(
        registry,
        vec![
            AuthenticatorIssuer::new("issuer", verifier_config(idp), key_source(idp))
                .with_declared_kinds(DeclaredKinds::Issuer(ActorKind::Service)),
        ],
        claims,
    )
}

fn token_verifier(idp: &MockIdp) -> TokenVerifier {
    TokenVerifier::new(verifier_config(idp), key_source(idp))
}

fn key_source(idp: &MockIdp) -> Arc<JwksFetcher> {
    Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ))
}

fn verifier_config(idp: &MockIdp) -> TokenVerifierConfig {
    oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()])
}

fn authority_claims() -> AuthorityClaimConfig {
    AuthorityClaimConfig::new("registry_principal", Some("purpose".to_owned()))
}

#[derive(Clone, Default)]
struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0
            .lock()
            .expect("captured log buffer")
            .extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

fn valid_claims() -> Value {
    json!({
        "aud": AUDIENCE,
        "registry_actor_kind": "service",
        "registry_principal": PRINCIPAL,
        "scope": "registry.read",
        "purpose": PURPOSE,
        "jurisdictions": [JURISDICTION],
        "tenant": TENANT,
    })
}

fn bearer(token: &str) -> HeaderValue {
    format!("Bearer {token}").parse().expect("bearer header")
}

async fn body_json(response: axum::response::Response) -> Value {
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .expect("response body");
    serde_json::from_slice(&bytes).expect("JSON response")
}

#[tokio::test]
async fn explicitly_selected_subject_can_also_supply_scalar_ownership_without_fallback() {
    let source = CANONICAL_ID_BOUNDARY_PROJECT
        .replace("principalClaim: registry_principal", "principalClaim: sub")
        .replace("claim: record_id", "claim: sub");
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let idp = MockIdp::start().await;
    let auth =
        service_authenticator(&registry, &idp, AuthorityClaimConfig::new("sub", None)).unwrap();
    let token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": RECORD_ID,
        "registry_actor_kind": "service"
    }));
    let actual = auth.authenticate(&token).await.unwrap();
    let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        RECORD_ID,
        BTreeSet::<String>::new(),
        None,
        BTreeMap::from([(
            "sub".to_owned(),
            VerifiedClaimValue::direct_string(RECORD_ID).unwrap(),
        )]),
        ActorKind::Service,
    )
    .unwrap();
    assert_eq!(actual, expected);
    for payload in [
        json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": RECORD_ID, "client_id": RECORD_ID, "azp": RECORD_ID}),
        json!({"aud": AUDIENCE, "registry_actor_kind": "service", "sub": "not-a-uuid"}),
        json!({"aud": AUDIENCE, "registry_actor_kind": "service", "sub": [RECORD_ID]}),
    ] {
        assert!(auth.authenticate(&idp.mint_token(payload)).await.is_err());
    }
    let custom = source
        .replace("principalClaim: sub", "principalClaim: registry_principal")
        .replace("claim: sub", "claim: registry_principal");
    let project = parse_project_yaml(custom.as_bytes()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let auth = service_authenticator(
        &registry,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .unwrap();
    assert!(auth
        .authenticate(&idp.mint_token(json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": RECORD_ID})))
        .await
        .is_ok());
    assert!(auth
        .authenticate(&idp.mint_token(
            json!({"aud": AUDIENCE, "registry_actor_kind": "service", "sub": RECORD_ID})
        ))
        .await
        .is_err());

    // Principal reuse preserves the exact selected string. Every string-encoded
    // scalar field applies its ordinary validation, without an identifier whitelist.
    let dated = CANONICAL_ID_BOUNDARY_PROJECT
        .replace(
            "type: string, required: true, maximumLength: 100",
            "type: date, required: true",
        )
        .replace(
            "field: id, claim: record_id",
            "field: label, claim: registry_principal",
        );
    let project = parse_project_yaml(dated.as_bytes()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let auth = service_authenticator(
        &registry,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .unwrap();
    let date_principal = "2026-09-05";
    let actual = auth
        .authenticate(
            &idp.mint_token(json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": date_principal})),
        )
        .await
        .unwrap();
    let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        date_principal,
        BTreeSet::<String>::new(),
        None,
        BTreeMap::from([(
            "registry_principal".to_owned(),
            VerifiedClaimValue::direct_string(date_principal).unwrap(),
        )]),
        ActorKind::Service,
    )
    .unwrap();
    assert_eq!(actual, expected);
    for malformed in ["2026-02-30", "2026-09-05T00:00:00Z", "not-a-date"] {
        assert_eq!(
            auth.authenticate(
                &idp.mint_token(json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": malformed}))
            )
            .await
            .unwrap_err(),
            AuthenticationError::InvalidClaims,
        );
    }
}

#[tokio::test]
async fn action_only_purpose_and_target_claims_are_discovered_from_signed_tokens() {
    let project =
        parse_project_yaml(include_bytes!("fixtures/action-authority-mapping.yaml")).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    assert!(registry
        .entities()
        .values()
        .all(|entity| entity.access_profiles.is_empty()));
    let idp = MockIdp::start().await;
    let auth = authenticator(&registry, &idp, authority_claims()).unwrap();
    let base = json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": PRINCIPAL, "scope": "case.rename", "purpose": "case-management", "regions": ["north"]});
    let actual = auth
        .authenticate(&idp.mint_token(base.clone()))
        .await
        .unwrap();
    let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        PRINCIPAL,
        BTreeSet::from(["case.rename".to_owned()]),
        Some("case-management".to_owned()),
        BTreeMap::from([(
            "regions".to_owned(),
            VerifiedClaimValue::direct_string_set(["north"]).unwrap(),
        )]),
        ActorKind::Service,
    )
    .unwrap();
    assert_eq!(actual, expected);
    let mut missing = base.clone();
    missing.as_object_mut().unwrap().remove("regions");
    let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        PRINCIPAL,
        BTreeSet::from(["case.rename".to_owned()]),
        Some("case-management".to_owned()),
        BTreeMap::new(),
        ActorKind::Service,
    )
    .unwrap();
    assert_eq!(
        auth.authenticate(&idp.mint_token(missing)).await.unwrap(),
        expected
    );
    for value in [json!("north"), json!([17]), json!([])] {
        let mut wrong = base.clone();
        wrong["regions"] = value;
        assert_eq!(
            auth.authenticate(&idp.mint_token(wrong)).await.unwrap_err(),
            AuthenticationError::InvalidClaims
        );
    }
}

#[tokio::test]
async fn nested_application_and_lookup_claims_are_mapped_without_requiring_unrelated_claims() {
    let project = parse_project_yaml(include_bytes!("fixtures/authority-mapping.yaml")).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let inventory = registry_breg::authority::authority_inventory(&registry).unwrap();
    assert_eq!(
        inventory
            .direct_claims
            .keys()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["apply_label", "lookup_label", "presence_label"]
    );
    let idp = MockIdp::start().await;
    let auth = service_authenticator(
        &registry,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .unwrap();
    let base = json!({"aud": AUDIENCE, "registry_actor_kind": "service", "registry_principal": PRINCIPAL,
        "apply_label": "A", "lookup_label": "L", "presence_label": "P"});
    let direct = BTreeMap::from([
        (
            "apply_label".to_owned(),
            VerifiedClaimValue::direct_string("A").unwrap(),
        ),
        (
            "lookup_label".to_owned(),
            VerifiedClaimValue::direct_string("L").unwrap(),
        ),
        (
            "presence_label".to_owned(),
            VerifiedClaimValue::direct_string("P").unwrap(),
        ),
    ]);
    let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
        "registry_principal",
        PRINCIPAL,
        BTreeSet::<String>::new(),
        None,
        direct.clone(),
        ActorKind::Service,
    )
    .unwrap();
    assert_eq!(
        auth.authenticate(&idp.mint_token(base.clone()))
            .await
            .unwrap(),
        expected
    );
    for name in direct.keys() {
        let mut missing = base.clone();
        missing.as_object_mut().unwrap().remove(name);
        let mut expected_direct = direct.clone();
        expected_direct.remove(name);
        let expected = VerifiedRequestClaims::authenticated_with_actor_kind(
            "registry_principal",
            PRINCIPAL,
            BTreeSet::<String>::new(),
            None,
            expected_direct,
            ActorKind::Service,
        )
        .unwrap();
        assert_eq!(
            auth.authenticate(&idp.mint_token(missing)).await.unwrap(),
            expected
        );
        let mut wrong = base.clone();
        wrong[name] = json!(27);
        assert_eq!(
            auth.authenticate(&idp.mint_token(wrong)).await.unwrap_err(),
            AuthenticationError::InvalidClaims
        );
    }
}

#[tokio::test]
async fn set_valued_principal_reuse_is_refused_at_startup() {
    let idp = MockIdp::start().await;
    let conflicting = CANONICAL_ID_BOUNDARY_PROJECT.replace(
        "claim: record_id, operator: equals",
        "claim: registry_principal, operator: in",
    );
    let project = parse_project_yaml(conflicting.as_bytes()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let error = authenticator(
        &registry,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .unwrap_err();
    assert_eq!(
        error,
        AuthenticationConfigError::ConflictingClaimExpectation
    );
}

#[tokio::test]
async fn an_ambiguous_route_answers_400_with_the_admitted_profile_ids() {
    let source = PROJECT.replace("    default: true\n", "");
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    assert!(registry
        .access()
        .entries
        .iter()
        .all(|entry| entry.default_profile_id.is_none()));
    let harness = Harness::with_registry_and_posture(
        registry,
        registry_platform_config::Posture::Development,
    )
    .await;
    let token = harness.valid_token();
    let path = "/v1/records/cases/00000000-0000-4000-8000-000000000001";
    let response = harness.send(path, &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert!(
        response
            .extensions()
            .get::<registry_platform_authcommon::RefusalNote>()
            .is_none(),
        "ambiguity is not counted as an authority refusal"
    );
    let body = body_json(response).await;
    let document: Value = serde_json::from_str(include_str!(
        "../../../products/breg/generated/facility/generated/openapi.json"
    ))
    .unwrap();
    let problem = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&document["components"]["schemas"]["Problem"])
        .unwrap();
    assert!(body.get("failedCheck").is_none());
    assert!(problem.is_valid(&body), "{body}");
    let mut incorrectly_tagged = body.clone();
    incorrectly_tagged["failedCheck"] = json!("access-profile");
    assert!(!problem.is_valid(&incorrectly_tagged));
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(
        body["type"],
        "https://id.registrystack.org/problems/registry-breg/access-profile/ambiguous"
    );
    assert_eq!(body["status"], 400);
    assert_eq!(body["accessProfiles"], json!(["caseworker", "public"]));
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);

    // The same ambiguity answer is returned for a missing record ID.
    let missing_path = "/v1/records/cases/00000000-0000-4000-8000-0000000000ff";
    let missing = harness.send(missing_path, &[bearer(&token)], None).await;
    assert_eq!(missing.status(), StatusCode::BAD_REQUEST);
    let mut missing_body = body_json(missing).await;
    let mut existing_body = body;
    missing_body.as_object_mut().unwrap().remove("traceId");
    existing_body.as_object_mut().unwrap().remove("traceId");
    assert_eq!(missing_body, existing_body);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);

    // Explicit selection still resolves each profile.
    let response = harness
        .send(
            &format!("{path}?accessProfile=caseworker"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let response = harness
        .send(
            &format!("{path}?accessProfile=public"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
}

#[tokio::test]
async fn a_route_where_one_profile_admits_is_served_without_a_selector() {
    let source = PROJECT.replace("    default: true\n", "");
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let harness = Harness::with_registry(registry).await;
    // Token satisfies `public` only (wrong purpose for `caseworker`).
    let mut claims = valid_claims();
    claims["purpose"] = json!("other-purpose");
    let token = harness.idp.mint_token(claims);
    let path = format!("/v1/records/cases/{RECORD_ID}");

    let response = harness.send(&path, &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);
    assert_eq!(
        harness
            .records
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .context
            .selected_profile(),
        "public"
    );

    // `/v1/registry` reports both `accessProfile` and `accessProfiles`.
    let meta = harness.send("/v1/registry", &[bearer(&token)], None).await;
    assert_eq!(meta.status(), StatusCode::OK);
    let meta = body_json(meta).await;
    let get_op = meta["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["id"] == "records.case.get")
        .expect("records.case.get operation");
    assert_eq!(get_op["accessProfile"], "public");
    assert_eq!(get_op["accessProfiles"], json!(["public"]));
}

#[tokio::test]
async fn the_default_profile_wins_when_it_is_among_several_that_admit() {
    let harness = Harness::new().await;
    let token = harness.valid_token();
    let path = format!("/v1/records/cases/{RECORD_ID}");

    // Both `public` (default: true) and `caseworker` admit this token.
    let response = harness.send(&path, &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        harness
            .records
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .context
            .selected_profile(),
        "public"
    );

    // `/v1/registry` keeps `accessProfile: "public"` and lists all admitting IDs.
    let meta = harness.send("/v1/registry", &[bearer(&token)], None).await;
    assert_eq!(meta.status(), StatusCode::OK);
    let meta = body_json(meta).await;
    let get_op = meta["operations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|op| op["id"] == "records.case.get")
        .expect("records.case.get operation");
    assert_eq!(get_op["accessProfile"], "public");
    assert_eq!(get_op["accessProfiles"], json!(["caseworker", "public"]));
}

#[tokio::test]
async fn the_ambiguity_answer_names_only_profiles_the_token_admits() {
    let source = format!(
        "{}\n  auditor:\n    principalClaim: registry_principal\n    requiredScopes: [audit.read]\n    permissions:\n      records:\n        - recordType: case\n          operations: [get]\n          rowBoundaries: unrestricted\n          readableFields: [label]\n",
        PROJECT.replace("    default: true\n", "")
    );
    let project = parse_project_yaml(source.as_bytes()).unwrap();
    let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
    let harness = Harness::with_registry(registry).await;
    // Token satisfies `caseworker` and `public`, not `auditor`.
    let token = harness.valid_token();
    let path = format!("/v1/records/cases/{RECORD_ID}");
    let response = harness.send(&path, &[bearer(&token)], None).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    let body = body_json(response).await;
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(body["accessProfiles"], json!(["caseworker", "public"]));
    assert!(!body.to_string().contains("auditor"));
}

#[tokio::test]
async fn record_admission_failure_is_byte_identical_for_existing_and_unknown_ids() {
    let harness = Harness::new().await;
    let mut claims = valid_claims();
    claims["scope"] = json!("wrong.scope");
    let token = harness.idp.mint_token(claims);

    let existing = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=caseworker"),
            &[bearer(&token)],
            None,
        )
        .await;
    let unknown = harness
        .send(
            "/v1/records/cases/00000000-0000-4000-8000-0000000000ff?accessProfile=caseworker",
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(existing.status(), StatusCode::FORBIDDEN);
    assert_eq!(unknown.status(), StatusCode::FORBIDDEN);
    let mut existing_body = body_json(existing).await;
    let mut unknown_body = body_json(unknown).await;
    existing_body.as_object_mut().unwrap().remove("traceId");
    unknown_body.as_object_mut().unwrap().remove("traceId");
    assert_eq!(existing_body, unknown_body);
    assert_eq!(existing_body["code"], "profile.not-authorized");
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 0);
}

fn dataset_only_claim_source() -> Value {
    json!({"apiVersion":"id.registrystack.org/formats/breg/project/v1", "kind":"BRegProject",
        "project":{"id":"dataset-auth", "version":"1", "defaultLanguage":"en", "canonicalBaseIri":"https://statistics.example.test", "timezone":"UTC"},
        "datasets":{"records": {}},
        "recordTypes":{"record": { "primaryDataset":"records", "route":"records", "mutationMode":"mutable",
            "fields":[{"id":"active", "type":"boolean", "required":true, "classification":"internal"},
                {"id":"occurred-on", "type":"date", "required":true, "classification":"internal"}]}},
        "accessProfiles":{
            "publisher": { "principalClaim":"registry_principal", "requiredScopes":"unrestricted", "permissions":{
                "records":[{"recordType":"record", "operations":["list"], "rowBoundaries":"unrestricted", "allowCount":true,
                    "readableFields":["active","occurred-on"], "filterableFields":["active","occurred-on"]}],
                "datasets":[{"dataset":"counts", "operations":["publish","read-releases"]}]}},
            "reader": { "principalClaim":"registry_principal", "requiredScopes":["statistics:read"], "requiredPurposes":[PURPOSE],
                "permissions":{"datasets":[{"dataset":"counts", "operations":["read-releases"]}]}}
        },
        "statisticalDatasets":{"counts": {"recordType":"record", "population":{"field":"active","equals":true},
            "period":{"type":"flow", "field":"occurred-on", "granularity":"month", "firstPeriod":"2025-01"},
            "dimensions":["active"], "disclosure":{"type":"minimum-count-and-rounding","minimumCount":5,"roundingBase":5,"contributor":{"type":"each-record"}}}}
    })
}

#[tokio::test]
async fn dataset_only_principal_and_purpose_mapping_are_checked_at_construction() {
    let idp = MockIdp::start().await;
    let source = dataset_only_claim_source();
    let registry = compile_action_claim_source(&source);
    assert!(!registry.entities()["record"]
        .access_profiles
        .contains_key("reader"));
    let inventory = registry_breg::authority::authority_inventory(&registry).unwrap();
    assert!(inventory.purpose_required);
    assert_eq!(
        inventory.principal_claims,
        BTreeSet::from(["registry_principal".to_owned()])
    );
    assert_eq!(
        authenticator(
            &registry,
            &idp,
            AuthorityClaimConfig::new("registry_principal", None)
        )
        .unwrap_err(),
        AuthenticationConfigError::PurposeClaimMismatch
    );
    authenticator(&registry, &idp, authority_claims())
        .expect("a purpose used only by the dataset reader is mapped");

    let mut mismatched = source.clone();
    mismatched["accessProfiles"]["reader"]["principalClaim"] = json!("dataset_principal");
    let mismatched = compile_action_claim_source(&mismatched);
    assert_eq!(
        authenticator(&mismatched, &idp, authority_claims()).unwrap_err(),
        AuthenticationConfigError::PrincipalClaimMismatch
    );

    let mut without_purpose = source;
    without_purpose["accessProfiles"]["reader"]
        .as_object_mut()
        .unwrap()
        .remove("requiredPurposes");
    let without_purpose = compile_action_claim_source(&without_purpose);
    authenticator(
        &without_purpose,
        &idp,
        AuthorityClaimConfig::new("registry_principal", None),
    )
    .expect("no purpose mapping is required when no grant requires one");
    assert_eq!(
        authenticator(&without_purpose, &idp, authority_claims()).unwrap_err(),
        AuthenticationConfigError::PurposeClaimMismatch
    );
    assert!(
        registry.statistical_datasets()["counts"].access_profiles["reader"]
            .operations
            .is_empty(),
        "authority inventory creates no Record type operations for a dataset-only reader"
    );
}

#[tokio::test]
async fn dataset_only_client_and_standing_actor_mapping_are_checked_at_construction() {
    let idp = MockIdp::start().await;
    let mut source = dataset_only_claim_source();
    source["accessProfiles"]["reader"]["actorKind"] = json!("service");
    source["accessProfiles"]["reader"]["requesterClients"] = json!(["statistics-reader-client"]);
    let registry = compile_action_claim_source(&source);
    let mut verifier = verifier_config(&idp);
    verifier.allowed_clients = vec!["another-client".into()];
    assert_eq!(
        authenticator_with_verifier(&registry, &idp, verifier.clone(), authority_claims())
            .unwrap_err(),
        AuthenticationConfigError::NamedClientNotListed
    );
    verifier.allowed_clients = vec!["statistics-reader-client".into()];
    authenticator_with_verifier(&registry, &idp, verifier.clone(), authority_claims())
        .expect("the dataset-only service client is explicitly admitted");

    source["accessProfiles"]["reader"]["actorKind"] = json!("agent");
    let registry = compile_action_claim_source(&source);
    assert_eq!(
        authenticator_with_verifier(&registry, &idp, verifier.clone(), authority_claims())
            .unwrap_err(),
        AuthenticationConfigError::InvalidClaimMapping
    );
    let claims = authority_claims().with_trusted_actors(BTreeMap::from([(
        "statistics-reader-client".into(),
        ACTOR_ID.into(),
    )]));
    authenticator_with_verifier(&registry, &idp, verifier, claims)
        .expect("the dataset-only standing agent has an exact trusted actor mapping");
}

#[tokio::test]
async fn requester_clients_must_be_listed_by_an_issuer_that_reaches_their_profile() {
    let first = MockIdp::start().await;
    let second = MockIdp::start().await;
    let mut source = dataset_only_claim_source();
    for (profile, client) in [
        ("publisher", "publisher-client"),
        ("reader", "reader-client"),
    ] {
        source["accessProfiles"][profile]["actorKind"] = json!("service");
        source["accessProfiles"][profile]["requesterClients"] = json!([client]);
    }
    let registry = compile_action_claim_source(&source);
    let entry = |id, idp: &MockIdp, profile: &str, clients: &[&str]| {
        let mut verifier = verifier_config(idp);
        verifier.allowed_clients = clients.iter().map(|client| (*client).to_owned()).collect();
        AuthenticatorIssuer::new(id, verifier, key_source(idp))
            .with_access_profiles([profile.to_owned()])
    };
    let publisher = |clients: &[&str]| entry("first", &first, "publisher", clients);
    let reader = |clients: &[&str]| entry("second", &second, "reader", clients);

    let unreachable = RegistryAuthenticator::with_issuers(
        &registry,
        vec![publisher(&["publisher-client"])],
        authority_claims(),
    );
    let misplaced = RegistryAuthenticator::with_issuers(
        &registry,
        vec![
            publisher(&["publisher-client", "reader-client"]),
            reader(&["other-client"]),
        ],
        authority_claims(),
    );
    let disjoint = RegistryAuthenticator::with_issuers(
        &registry,
        vec![publisher(&["publisher-client"]), reader(&["reader-client"])],
        authority_claims(),
    );
    assert!(
        unreachable.is_ok()
            && matches!(
                misplaced,
                Err(AuthenticationConfigError::NamedClientNotListed)
            )
            && disjoint.is_ok(),
        "unreachable={unreachable:?}, misplaced={misplaced:?}, disjoint={disjoint:?}"
    );
    assert!(misplaced
        .unwrap_err()
        .to_string()
        .contains("entry that reaches its profile"));
}

#[tokio::test]
async fn action_and_proposal_only_clients_are_checked_at_construction() {
    let idp = MockIdp::start().await;
    let mut action_source = action_only_claim_source();
    action_source["accessProfiles"]["registrar"]["actorKind"] = json!("service");
    action_source["accessProfiles"]["registrar"]["requesterClients"] = json!(["workflow-client"]);
    let action_registry = compile_action_claim_source(&action_source);
    assert!(action_registry
        .entities()
        .values()
        .all(|entity| entity.access_profiles.is_empty()));
    assert!(action_registry.actions().actions[0].permissions[0]
        .requester_clients
        .contains("workflow-client"));

    let mut verifier = verifier_config(&idp);
    verifier.allowed_clients = vec!["another-client".into()];
    assert_eq!(
        authenticator_with_verifier(&action_registry, &idp, verifier.clone(), authority_claims())
            .unwrap_err(),
        AuthenticationConfigError::NamedClientNotListed
    );
    verifier.allowed_clients = vec!["workflow-client".into()];
    authenticator_with_verifier(&action_registry, &idp, verifier.clone(), authority_claims())
        .expect("the admitted action-only service client is accepted");

    let mut proposal_source = action_source;
    proposal_source["accessProfiles"]["registrar"]["actorKind"] = json!("agent");
    proposal_source["actions"]["register-child"]["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": {"type": "none"},
            "application": {"mode": "manual"},
            "retention": {"mode": "retain"}
        }
    });
    let mut starter = proposal_source["accessProfiles"]["registrar"].clone();
    starter
        .as_object_mut()
        .expect("the starter profile is an object")
        .remove("actorKind");
    starter
        .as_object_mut()
        .expect("the starter profile is an object")
        .remove("requesterClients");
    starter["permissions"]["actions"][0]["operations"] = json!(["start"]);
    proposal_source["accessProfiles"]["registrar"]["permissions"] = json!({
        "proposals": [{
            "action": "register-child",
            "operations": ["edit"],
            "party": "owner",
            "targets": [
                {"recordType": "parent", "rowBoundaries": "unrestricted"},
                {"recordType": "child", "rowBoundaries": "unrestricted"}
            ]
        }]
    });
    proposal_source["accessProfiles"]
        .as_object_mut()
        .expect("access profiles are a map")
        .insert("starter".to_owned(), starter);
    let proposal_registry = compile_action_claim_source(&proposal_source);
    assert!(proposal_registry.actions().actions[0]
        .permissions
        .iter()
        .all(|profile| profile.profile_id != "registrar"));
    let proposal = match &proposal_registry.actions().actions[0].execution {
        registry_breg::model::CompiledActionExecution::Proposal { proposal } => proposal,
        registry_breg::model::CompiledActionExecution::Immediate => {
            panic!("the fixture compiles as a Proposal")
        }
    };
    assert!(proposal
        .permissions
        .iter()
        .any(|profile| profile.profile_id == "registrar"
            && profile.requester_clients.contains("workflow-client")));

    verifier.allowed_clients = vec!["another-client".into()];
    assert_eq!(
        authenticator_with_verifier(
            &proposal_registry,
            &idp,
            verifier.clone(),
            authority_claims()
        )
        .unwrap_err(),
        AuthenticationConfigError::NamedClientNotListed
    );
    verifier.allowed_clients = vec!["workflow-client".into()];
    authenticator_with_verifier(
        &proposal_registry,
        &idp,
        verifier.clone(),
        authority_claims(),
    )
    .expect("an admitted Proposal-only standing agent needs no trusted actor mapping");

    proposal_source["actions"]["register-child"]["execution"]["proposal"]["reviewContext"] = json!({
        "id": "casework-context",
        "fields": {
            "proposedLabel": {"type": "input", "input": "label"}
        }
    });
    proposal_source["accessProfiles"]["registrar"]["permissions"] = json!({
        "proposals": [{
            "action": "register-child",
            "operations": ["get-review-context"],
            "readableContextFields": ["proposedLabel"],
            "targets": [
                {"recordType": "parent", "rowBoundaries": "unrestricted"},
                {"recordType": "child", "rowBoundaries": "unrestricted"}
            ]
        }]
    });
    let delegated_read_registry = compile_action_claim_source(&proposal_source);
    assert_eq!(
        authenticator_with_verifier(
            &delegated_read_registry,
            &idp,
            verifier.clone(),
            authority_claims(),
        )
        .unwrap_err(),
        AuthenticationConfigError::InvalidClaimMapping,
        "a delegated standing-agent disclosure client must have an exact trusted actor mapping"
    );
    let claims = authority_claims().with_trusted_actors(BTreeMap::from([(
        "workflow-client".into(),
        ACTOR_ID.into(),
    )]));
    authenticator_with_verifier(&delegated_read_registry, &idp, verifier, claims)
        .expect("the delegated source reader has an exact trusted actor mapping");
}

const PARTNER_AUDIENCE: &str = "urn:example:breg-partners";
const CASE_READ: &str =
    "/v1/records/cases/00000000-0000-4000-8000-000000000001?accessProfile=caseworker";

/// An authenticator that accepts tokens from two issuers. `first` signs with
/// the fixture key and admits `JWT`-typed tokens for `AUDIENCE`. `partner`
/// signs with the rotated fixture key and admits `at+jwt` tokens for
/// `PARTNER_AUDIENCE`. Each publishes only its own key.
struct TwoIssuers {
    app: axum::Router,
    records: Arc<RecordingReadService>,
    first: MockIdp,
    partner: MockIdp,
}

impl TwoIssuers {
    async fn new() -> Self {
        Self::with_ids("first", "partner", None).await
    }

    /// The two entries under the ids `first_id` and `partner_id`, given to
    /// the authenticator in id order, as the runtime file lists them.
    async fn with_ids(
        first_id: &str,
        partner_id: &str,
        verifier: Option<CallContextVerifier>,
    ) -> Self {
        Self::with_source_and_profiles(PROJECT, first_id, partner_id, None, None, verifier).await
    }

    async fn with_source_and_profiles(
        source: &str,
        first_id: &str,
        partner_id: &str,
        first_profiles: Option<&[&str]>,
        partner_profiles: Option<&[&str]>,
        verifier: Option<CallContextVerifier>,
    ) -> Self {
        let project = parse_project_yaml(source.as_bytes()).expect("project parses");
        let registry = Arc::new(
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
        );
        let first = MockIdp::start().await;
        let partner = MockIdp::start().await;
        partner.rotate_key();
        let mut partner_verifier =
            oidc_verifier_config(partner.issuer(), vec![PARTNER_AUDIENCE.to_owned()]);
        partner_verifier.allowed_typ = access_token_typ_set("at+jwt");
        let mut first_entry =
            AuthenticatorIssuer::new(first_id, verifier_config(&first), key_source(&first));
        if let Some(profiles) = first_profiles {
            first_entry =
                first_entry.with_access_profiles(profiles.iter().copied().map(str::to_owned));
        }
        let mut partner_entry =
            AuthenticatorIssuer::new(partner_id, partner_verifier, key_source(&partner));
        if let Some(profiles) = partner_profiles {
            partner_entry =
                partner_entry.with_access_profiles(profiles.iter().copied().map(str::to_owned));
        }
        let authenticator = RegistryAuthenticator::with_issuers(
            &registry,
            {
                let mut entries = vec![first_entry, partner_entry];
                if partner_id < first_id {
                    entries.reverse();
                }
                entries
            },
            authority_claims(),
        )
        .expect("two issuer entries build one authenticator")
        .with_call_context_verifier(verifier);
        let records = Arc::new(RecordingReadService::default());
        let service = Arc::new(HttpService::new(
            Arc::clone(&registry),
            read_identity(),
            records.clone(),
            Arc::new(Ready),
            cursor_codec(),
        ));
        Self {
            app: authenticated_router(service, Arc::new(authenticator)),
            records,
            first,
            partner,
        }
    }

    async fn get(&self, uri: &str, token: &str) -> axum::response::Response {
        self.send_with_context(Request::get(uri), token, &[]).await
    }

    async fn read(&self, token: &str) -> axum::response::Response {
        self.read_with_context(token, &[], None).await
    }

    async fn read_with_context(
        &self,
        token: &str,
        contexts: &[&str],
        party: Option<&str>,
    ) -> axum::response::Response {
        let mut request = Request::get(CASE_READ);
        if let Some(party) = party {
            request = request.header(ACTING_FOR_HEADER, party);
        }
        self.send_with_context(request, token, contexts).await
    }

    // The missing '=' reaches query validation only if admission lets the
    // statement through. An ordinary grant would itself refuse the statement.
    async fn statement_with_invalid_query(
        &self,
        token: &str,
        party: &str,
        context: Option<&str>,
    ) -> axum::response::Response {
        let request = Request::get(format!("{CASE_READ}&select"))
            .header(ACTING_FOR_HEADER, party)
            .header(ACTING_FOR_ACTOR_HEADER, ACTOR_ID);
        let response = self
            .send_with_context(request, token, context.as_slice())
            .await;
        assert_eq!(self.reads(), 0);
        response
    }

    async fn send_with_context(
        &self,
        request: axum::http::request::Builder,
        token: &str,
        contexts: &[&str],
    ) -> axum::response::Response {
        let mut request = request.header(AUTHORIZATION, bearer(token));
        for context in contexts {
            request = request.header(TXN_TOKEN_HEADER, *context);
        }
        self.app
            .clone()
            .oneshot(request.body(Body::empty()).expect("request"))
            .await
            .expect("router responds")
    }

    async fn assert_invalid_context(
        &self,
        token: &str,
        contexts: &[&str],
        party: Option<&str>,
        expected: CallContextVerificationError,
    ) {
        let response = self.read_with_context(token, contexts, party).await;
        self.assert_context_refusal(response, expected).await;
    }

    async fn assert_context_refusal(
        &self,
        response: axum::response::Response,
        expected: CallContextVerificationError,
    ) {
        assert_eq!(
            (response.status(), self.reads()),
            (StatusCode::BAD_REQUEST, 0)
        );
        let note = refusal_note(&response);
        assert_eq!(note.check, expected.failed_check());
        assert_eq!(note.remedy, Some(expected.reason()));
        assert_eq!(body_json(response).await["code"], "call-context.invalid");
    }

    fn reads(&self) -> usize {
        self.records.calls.load(Ordering::SeqCst)
    }
}

/// `valid_claims` from `issuer` for `audience`, signed with `private_jwk`
/// under `kid` and typed `typ`.
fn issued_token(issuer: &str, audience: &str, typ: &str, private_jwk: &str, kid: &str) -> String {
    issued_token_with(issuer, audience, typ, private_jwk, kid, json!({}))
}

const FIRST_KID: &str = "registry-platform-testing-ed25519-1";
const PARTNER_KID: &str = "registry-platform-testing-ed25519-2";

fn first_token(harness: &TwoIssuers, audience: &str, typ: &str) -> String {
    issued_token(
        &harness.first.issuer(),
        audience,
        typ,
        fixtures::ED25519_PRIVATE_JWK,
        FIRST_KID,
    )
}

fn partner_token(harness: &TwoIssuers, audience: &str, typ: &str) -> String {
    issued_token(
        &harness.partner.issuer(),
        audience,
        typ,
        fixtures::ED25519_ROTATED_PRIVATE_JWK,
        PARTNER_KID,
    )
}

fn refusal_note(response: &axum::response::Response) -> registry_platform_authcommon::RefusalNote {
    *response
        .extensions()
        .get::<registry_platform_authcommon::RefusalNote>()
        .expect("a refusal carries its note to the recording layer")
}

#[tokio::test]
async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
    let harness = TwoIssuers::new().await;

    let first = harness.read(&first_token(&harness, AUDIENCE, "JWT")).await;
    assert_eq!(first.status(), StatusCode::OK);
    let partner = harness
        .read(&partner_token(&harness, PARTNER_AUDIENCE, "at+jwt"))
        .await;
    assert_eq!(partner.status(), StatusCode::OK);
    assert_eq!(harness.reads(), 2);

    // Each entry holds a token to its own audience and token type only.
    for token in [
        first_token(&harness, PARTNER_AUDIENCE, "JWT"),
        first_token(&harness, AUDIENCE, "at+jwt"),
        partner_token(&harness, AUDIENCE, "at+jwt"),
        partner_token(&harness, PARTNER_AUDIENCE, "JWT"),
    ] {
        let response = harness.read(&token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_json(response).await["code"], "authentication.refused");
    }
    assert_eq!(harness.reads(), 2, "a refused token reads nothing");
}

/// With more than one issuer entry, the request a handler serves names the
/// issuer of the entry that verified its token, whichever entry it is, so
/// each caller's keys, proposals, runs and audit pseudonyms are recorded
/// under its own issuer. The entry ids and their order do not change it.
/// With one entry no request names an issuer (see the single-entry tests,
/// which compare against claims built without one).
#[tokio::test]
async fn with_two_issuer_entries_each_caller_carries_its_own_issuer_into_the_request() {
    for (first_id, partner_id) in [("first", "partner"), ("zeta", "alpha")] {
        let harness = TwoIssuers::with_ids(first_id, partner_id, None).await;
        let first = harness.read(&first_token(&harness, AUDIENCE, "JWT")).await;
        assert_eq!(first.status(), StatusCode::OK);
        let partner = harness
            .read(&partner_token(&harness, PARTNER_AUDIENCE, "at+jwt"))
            .await;
        assert_eq!(partner.status(), StatusCode::OK);
        let requests = harness.records.requests.lock().expect("record requests");
        let issuers = requests
            .iter()
            .map(|request| request.context.caller_issuer().map(str::to_owned))
            .collect::<Vec<_>>();
        assert_eq!(
            issuers,
            [
                Some(harness.first.issuer().to_owned()),
                Some(harness.partner.issuer().to_owned())
            ],
            "entry ids {first_id} and {partner_id}"
        );
        assert_ne!(harness.first.issuer(), harness.partner.issuer());
    }
}

#[tokio::test]
async fn compiled_openapi_describes_the_empty_parties_page_without_membership_sources() {
    let harness = Harness::new().await;
    assert!(harness
        .registry
        .entities()
        .values()
        .all(|entity| entity.membership.is_none()));

    let path = "/v1/acting-for/parties";
    let response = harness
        .send(path, &[bearer(&harness.valid_token())], None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        body_json(response).await,
        json!({
            "register": AUDIENCE,
            "parties": [],
            "pageInfo": {"hasMore": false, "nextCursor": null},
        })
    );

    // The compiled contract lists mounted routes. GET /openapi.json filters by caller.
    let document: Value = serde_json::from_slice(
        &harness
            .registry
            .artifacts()
            .get("generated/openapi.json")
            .expect("compiled OpenAPI artifact")
            .bytes,
    )
    .expect("compiled OpenAPI parses");
    let operation = &document["paths"][path]["get"];
    assert_eq!(operation["operationId"], "acting-for.parties.list");
    assert_eq!(operation["security"], json!([{"bearerAuth": []}]));
    assert_eq!(
        operation["responses"]["200"]["content"]["application/json"]["schema"],
        json!({"$ref": "#/components/schemas/BRegActingForPartiesPageV1"})
    );
    let page = &document["components"]["schemas"]["BRegActingForPartiesPageV1"];
    assert_eq!(page["required"], json!(["register", "parties", "pageInfo"]));
    assert_eq!(page["properties"]["register"]["type"], "string");
    assert_eq!(page["properties"]["parties"]["type"], "array");
    let info = &page["properties"]["pageInfo"];
    assert_eq!(info["required"], json!(["hasMore", "nextCursor"]));
    assert_eq!(info["properties"]["hasMore"]["type"], "boolean");
    assert_eq!(
        info["properties"]["nextCursor"]["type"],
        json!(["string", "null"])
    );
}

/// `GET /v1/acting-for/parties` names the audience of the issuer rule that
/// accepted the bearer token, even on an empty page and regardless of the
/// issuer entries' ids or order.
#[tokio::test]
async fn parties_list_names_the_register_the_bearer_was_accepted_for() {
    let source = project_with_membership(PROJECT, &["public", "caseworker"]);
    for (first_id, partner_id) in [("first", "partner"), ("zeta", "alpha")] {
        let harness = TwoIssuers::with_source_and_profiles(
            &source,
            first_id,
            partner_id,
            Some(&["public"]),
            Some(&["caseworker"]),
            None,
        )
        .await;

        let mut registers = Vec::new();
        for (label, token, expected_register) in [
            ("first", first_token(&harness, AUDIENCE, "JWT"), AUDIENCE),
            (
                "partner",
                partner_token(&harness, PARTNER_AUDIENCE, "at+jwt"),
                PARTNER_AUDIENCE,
            ),
        ] {
            let response = harness.get("/v1/acting-for/parties", &token).await;
            assert_eq!(
                response.status(),
                StatusCode::OK,
                "{label} ({first_id}, {partner_id})"
            );
            let body = body_json(response).await;
            assert_eq!(
                body,
                json!({
                    "register": expected_register,
                    "parties": [],
                    "pageInfo": {"hasMore": false, "nextCursor": null},
                }),
                "{label} ({first_id}, {partner_id}): {body}"
            );
            registers.push(body["register"].clone());
        }
        assert_ne!(registers[0], registers[1]);

        // Cross-audience bearers are refused by the real verifier before
        // `list_acting_for_parties` runs.
        for token in [
            first_token(&harness, PARTNER_AUDIENCE, "JWT"),
            partner_token(&harness, AUDIENCE, "at+jwt"),
        ] {
            let response = harness.get("/v1/acting-for/parties", &token).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(body_json(response).await["code"], "authentication.refused");
        }
        assert_eq!(
            harness.reads(),
            2,
            "only the two accepted bearers reach the parties service ({first_id}, {partner_id})"
        );
    }
}

/// Populated and paginated `GET /v1/acting-for/parties` responses carry
/// top-level `register` from the verifying issuer rule only (never on party
/// items or `pageInfo`), and requests with bare injected
/// `VerifiedRequestClaims` fail closed without reaching the read service.
#[tokio::test]
async fn parties_list_names_register_on_populated_pages_and_refuses_bare_claims() {
    struct PopulatedPartiesService {
        calls: AtomicUsize,
        party: uuid::Uuid,
    }

    impl RecordReadService for PopulatedPartiesService {
        fn get(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }

        fn list(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
            Box::pin(async { Ok(held(json!({"items": []}))) })
        }

        fn list_acting_for_parties(
            &self,
            _request: ActingForPartiesRequest,
        ) -> ServiceFuture<'_, Result<ActingForPartiesPage, ReadServiceError>> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let party = self.party;
            Box::pin(async move {
                Ok(ActingForPartiesPage {
                    parties: vec![ActingForParty {
                        party,
                        record_type: "case".to_owned(),
                        sources: vec![ActingForPartySource {
                            record_type: "membership".to_owned(),
                            profiles: vec!["public".to_owned()],
                            valid_from: None,
                            valid_until: None,
                        }],
                    }],
                    page_info: ActingForPartiesPageInfo {
                        has_more: true,
                        next_cursor: Some("opaque-next-cursor".to_owned()),
                    },
                })
            })
        }

        fn lookup(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }
    }

    let source = project_with_membership(PROJECT, &["public", "caseworker"]);
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let first = MockIdp::start().await;
    let partner = MockIdp::start().await;
    partner.rotate_key();
    let mut partner_verifier =
        oidc_verifier_config(partner.issuer(), vec![PARTNER_AUDIENCE.to_owned()]);
    partner_verifier.allowed_typ = access_token_typ_set("at+jwt");
    let authenticator = Arc::new(
        RegistryAuthenticator::with_issuers(
            &registry,
            vec![
                AuthenticatorIssuer::new("first", verifier_config(&first), key_source(&first))
                    .with_access_profiles(["public".to_owned()]),
                AuthenticatorIssuer::new("partner", partner_verifier, key_source(&partner))
                    .with_access_profiles(["caseworker".to_owned()]),
            ],
            authority_claims(),
        )
        .expect("two issuer entries build one authenticator"),
    );
    let party = uuid::Uuid::parse_str("00000000-0000-4000-8000-0000000000aa").unwrap();
    let records = Arc::new(PopulatedPartiesService {
        calls: AtomicUsize::new(0),
        party,
    });
    let service = Arc::new(HttpService::new(
        Arc::clone(&registry),
        read_identity(),
        records.clone(),
        Arc::new(Ready),
        cursor_codec(),
    ));
    let auth_app = authenticated_router(Arc::clone(&service), authenticator);

    for (label, token, expected_register) in [
        (
            "first",
            issued_token(
                &first.issuer(),
                AUDIENCE,
                "JWT",
                fixtures::ED25519_PRIVATE_JWK,
                FIRST_KID,
            ),
            AUDIENCE,
        ),
        (
            "partner",
            issued_token(
                &partner.issuer(),
                PARTNER_AUDIENCE,
                "at+jwt",
                fixtures::ED25519_ROTATED_PRIVATE_JWK,
                PARTNER_KID,
            ),
            PARTNER_AUDIENCE,
        ),
    ] {
        let request = Request::builder()
            .uri("/v1/acting-for/parties?limit=1")
            .header(AUTHORIZATION, bearer(&token))
            .body(Body::empty())
            .expect("request");
        let response = auth_app
            .clone()
            .oneshot(request)
            .await
            .expect("router responds");
        assert_eq!(response.status(), StatusCode::OK, "{label}");
        let body = body_json(response).await;
        assert_eq!(
            body,
            json!({
                "register": expected_register,
                "parties": [{
                    "party": party.to_string(),
                    "recordType": "case",
                    "sources": [{
                        "recordType": "membership",
                        "profiles": ["public"]
                    }]
                }],
                "pageInfo": {
                    "hasMore": true,
                    "nextCursor": "opaque-next-cursor"
                }
            }),
            "{label}: {body}"
        );
    }
    assert_eq!(records.calls.load(Ordering::SeqCst), 2);

    // Bare injected VerifiedRequestClaims must fail closed on both the
    // authenticated router (stripped by middleware) and the low-level router
    // (missing VerifiedBearer).
    let injected = VerifiedRequestClaims::authenticated(
        "registry_principal",
        PRINCIPAL,
        BTreeSet::from(["registry.read".to_owned()]),
        Some(PURPOSE.to_owned()),
        BTreeMap::new(),
    )
    .expect("low-level claims");
    let unauthenticated_app = router(Arc::clone(&service));
    for (label, app) in [
        ("authenticated_router", auth_app),
        ("low_level_router", unauthenticated_app),
    ] {
        let mut request = Request::builder()
            .uri("/v1/acting-for/parties")
            .body(Body::empty())
            .expect("request");
        request.extensions_mut().insert(injected.clone());
        let response = app.oneshot(request).await.expect("router responds");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{label}");
        assert_eq!(
            body_json(response).await["code"],
            "authentication.refused",
            "{label}"
        );
    }
    assert_eq!(
        records.calls.load(Ordering::SeqCst),
        2,
        "bare claims must never reach list_acting_for_parties"
    );
}

// The partner accepts the second audience. The first is also configured,
// but only for the other issuer.
fn partner_service_token(harness: &TwoIssuers, jti: &str) -> String {
    issued_token_with(
        &harness.partner.issuer(),
        PARTNER_AUDIENCE,
        "at+jwt",
        fixtures::ED25519_ROTATED_PRIVATE_JWK,
        PARTNER_KID,
        json!({"aud": [AUDIENCE, PARTNER_AUDIENCE], "sub": "case-service", "jti": jti}),
    )
}

async fn context_harness() -> (TwoIssuers, CallContextSigner) {
    let signer = CallContextSigner::from_private_jwk(
        "https://session.example.test",
        registry_platform_testing::access_token_test_key(Algorithm::ES256),
    )
    .unwrap();
    let keys = serde_json::to_vec(&json!({"keys": [signer.public_jwk()]})).unwrap();
    let verifier = CallContextVerifier::from_jwks_bytes(signer.trust_domain(), &keys).unwrap();
    let harness = TwoIssuers::with_ids("first", "partner", Some(verifier)).await;
    (harness, signer)
}

async fn service_swap(audience: &str) -> (TwoIssuers, String, SignedCallContext) {
    let (harness, signer) = context_harness().await;
    let token = partner_service_token(&harness, "original");
    let input = CallContextSigningInput {
        call_id: uuid::Uuid::new_v4().simple().to_string(),
        audience: audience.to_owned(),
        call: CallContextCall::PersonFunction {
            person: CallContextPerson {
                sign_in_issuer: harness.first.issuer(),
                subject: "signed-in-person".to_owned(),
                sign_in: "citizen".to_owned(),
            },
            function: CallContextFunction {
                function: "read-case".to_owned(),
                service: "portal".to_owned(),
                declaration_digest: format!("sha256:{}", "a".repeat(64)),
            },
            service_role: Some("reader".to_owned()),
            acting_for: None,
        },
    };
    let context = signer.sign(&input, &token, 60).await.unwrap();
    (harness, token, context)
}

#[tokio::test]
async fn direct_context_for_a_person_keeps_the_service_bearers_principal_and_issuer() {
    let (harness, token, context) = service_swap(PARTNER_AUDIENCE).await;
    assert_eq!(harness.read(&token).await.status(), StatusCode::OK);
    let response = harness
        .read_with_context(&token, &[context.as_str()], None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.read(&token).await.status(), StatusCode::OK);
    let requests = harness.records.requests.lock().expect("record requests");
    assert_eq!(requests.len(), 3);
    let bare = &requests[0].context;
    let signed = &requests[1].context;
    assert!(signed != bare, "the signed read lost its audit context");
    assert!(
        bare == &requests[2].context,
        "the next read inherited context"
    );
    assert!(signed.principal() == Some(PRINCIPAL));
    assert!(signed.caller_issuer() == Some(harness.partner.issuer().as_str()));
    assert!(signed.selected_profile() == bare.selected_profile());
    assert!(signed.purpose() == bare.purpose());
    assert!(signed.row_boundaries() == bare.row_boundaries());
    assert!(signed.acting_for().is_none());
    assert!(signed.task_grant().is_none());
}

#[tokio::test]
async fn context_binds_to_the_audience_of_the_verifying_issuer_entry() {
    let (harness, token, context) = service_swap(AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str()],
            None,
            CallContextVerificationError::TargetAudienceMismatch,
        )
        .await;
}

#[tokio::test]
async fn direct_context_binds_to_the_exact_bearer_even_for_the_same_service() {
    let (harness, _, context) = service_swap(PARTNER_AUDIENCE).await;
    let other = partner_service_token(&harness, "replacement");
    harness
        .assert_invalid_context(
            &other,
            &[context.as_str()],
            None,
            CallContextVerificationError::AccessTokenHashMismatch,
        )
        .await;
}

#[tokio::test]
async fn direct_context_refuses_duplicate_headers_even_when_identical() {
    let (harness, token, context) = service_swap(PARTNER_AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str(), context.as_str()],
            None,
            CallContextVerificationError::DuplicateHeader,
        )
        .await;
}

#[tokio::test]
async fn direct_context_refuses_a_malformed_token_with_a_verifier() {
    let (harness, token, _) = service_swap(PARTNER_AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &["malformed"],
            None,
            CallContextVerificationError::MalformedToken,
        )
        .await;
}

#[tokio::test]
async fn direct_context_is_ignored_without_a_verifier() {
    let harness = TwoIssuers::new().await;
    let token = partner_service_token(&harness, "original");
    let response = harness
        .read_with_context(&token, &["malformed"], None)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.reads(), 1);
}

const PARTY: &str = "00000000-0000-4000-8000-0000000000bb";

async fn page_party(register: &str) -> (TwoIssuers, String, SignedCallContext) {
    let (harness, signer) = context_harness().await;
    let token = issued_token_with(
        &harness.partner.issuer(),
        PARTNER_AUDIENCE,
        "at+jwt",
        fixtures::ED25519_ROTATED_PRIVATE_JWK,
        PARTNER_KID,
        json!({"sub": PRINCIPAL, "registry_actor_kind": "human"}),
    );
    let input = CallContextSigningInput {
        call_id: uuid::Uuid::new_v4().simple().to_string(),
        audience: PARTNER_AUDIENCE.to_owned(),
        call: CallContextCall::DirectPageParty {
            person: CallContextPerson {
                sign_in_issuer: harness.partner.issuer(),
                subject: PRINCIPAL.to_owned(),
                sign_in: "citizen".to_owned(),
            },
            acting_for: ActingForContext {
                register: register.to_owned(),
                party: PARTY.to_owned(),
            },
        },
    };
    let context = signer.sign(&input, &token, 60).await.unwrap();
    (harness, token, context)
}

#[tokio::test]
async fn a_statement_with_a_verified_context_is_not_accepted() {
    let (harness, token, context) = page_party(PARTNER_AUDIENCE).await;
    let response = harness
        .statement_with_invalid_query(&token, PARTY, Some(context.as_str()))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["code"],
        "request.acting-for-statement-not-accepted"
    );
}

#[tokio::test]
async fn a_statement_whose_party_differs_from_the_signed_party_is_an_invalid_context() {
    let (harness, token, context) = page_party(PARTNER_AUDIENCE).await;
    let response = harness
        .statement_with_invalid_query(&token, RECORD_ID, Some(context.as_str()))
        .await;
    harness
        .assert_context_refusal(
            response,
            CallContextVerificationError::ActingForPartyMismatch,
        )
        .await;
}

#[tokio::test]
async fn a_statement_with_a_malformed_context_checks_the_bearer_first() {
    let (harness, _) = context_harness().await;
    let response = harness
        .statement_with_invalid_query("invalid", PARTY, Some("malformed"))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(body_json(response).await["code"], "authentication.refused");

    let token = partner_service_token(&harness, "original");
    let response = harness
        .statement_with_invalid_query(&token, PARTY, Some("malformed"))
        .await;
    harness
        .assert_context_refusal(response, CallContextVerificationError::MalformedToken)
        .await;
}

#[tokio::test]
async fn a_statement_without_a_context_key_ignores_the_txn_token() {
    let harness = TwoIssuers::new().await;
    let token = partner_service_token(&harness, "original");
    for context in [None, Some("malformed")] {
        let response = harness
            .statement_with_invalid_query(&token, PARTY, context)
            .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(body_json(response).await["code"], "query.invalid");
    }
}

// The caseworker grant has no membership boundary. Passing context verification
// must still leave the route to refuse a party under that grant.
#[tokio::test]
async fn breg_bare_party_header_keeps_0_59_path_with_context_key_configured() {
    let (harness, _) = context_harness().await;
    let token = partner_token(&harness, PARTNER_AUDIENCE, "at+jwt");
    let response = harness.read_with_context(&token, &[], Some(PARTY)).await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["code"],
        "request.acting-for-not-applicable"
    );
    assert_eq!(harness.reads(), 0);
}

#[tokio::test]
async fn breg_context_without_party_but_header_present_is_invalid() {
    let (harness, token, context) = service_swap(PARTNER_AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str()],
            Some(PARTY),
            CallContextVerificationError::UnexpectedActingForHeader,
        )
        .await;
}

#[tokio::test]
async fn breg_context_party_requires_the_matching_header() {
    let (harness, token, context) = page_party(PARTNER_AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str()],
            None,
            CallContextVerificationError::MissingActingForHeader,
        )
        .await;
}

#[tokio::test]
async fn breg_context_party_must_match_the_header_uuid() {
    let (harness, token, context) = page_party(PARTNER_AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str()],
            Some(RECORD_ID),
            CallContextVerificationError::ActingForPartyMismatch,
        )
        .await;
}

#[tokio::test]
async fn breg_context_party_register_must_match_the_verifying_issuer_audience() {
    let (harness, token, context) = page_party(AUDIENCE).await;
    harness
        .assert_invalid_context(
            &token,
            &[context.as_str()],
            Some(PARTY),
            CallContextVerificationError::ActingForRegisterMismatch,
        )
        .await;
}

#[tokio::test]
async fn breg_context_matching_party_still_requires_an_applicable_grant() {
    let (harness, token, context) = page_party(PARTNER_AUDIENCE).await;
    let response = harness
        .read_with_context(&token, &[context.as_str()], Some(PARTY))
        .await;
    assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    assert_eq!(
        body_json(response).await["code"],
        "request.acting-for-not-applicable"
    );
    assert_eq!(harness.reads(), 0);
}
/// Two issuers with one id would leave one of them checked under the
/// other's rules, so the authenticator refuses them.
#[tokio::test]
async fn two_issuers_with_one_id_are_refused() {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let first = MockIdp::start().await;
    let partner = MockIdp::start().await;
    let refused = RegistryAuthenticator::with_issuers(
        &registry,
        vec![
            AuthenticatorIssuer::new("first", verifier_config(&first), key_source(&first)),
            AuthenticatorIssuer::new(
                "first",
                oidc_verifier_config(partner.issuer(), vec![PARTNER_AUDIENCE.to_owned()]),
                key_source(&partner),
            ),
        ],
        authority_claims(),
    );
    assert!(
        matches!(
            refused,
            Err(AuthenticationConfigError::InvalidVerifierProfile)
        ),
        "{:?}",
        refused.err()
    );
}

#[tokio::test]
async fn a_token_naming_one_issuer_signed_by_the_other_is_refused() {
    let harness = TwoIssuers::new().await;
    for token in [
        issued_token(
            &harness.first.issuer(),
            AUDIENCE,
            "JWT",
            fixtures::ED25519_ROTATED_PRIVATE_JWK,
            PARTNER_KID,
        ),
        issued_token(
            &harness.partner.issuer(),
            PARTNER_AUDIENCE,
            "at+jwt",
            fixtures::ED25519_PRIVATE_JWK,
            FIRST_KID,
        ),
    ] {
        let response = harness.read(&token).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            refusal_note(&response).check,
            registry_platform_authcommon::FailedCheck::TokenKey
        );
    }
    assert_eq!(harness.reads(), 0);
}

#[tokio::test]
async fn a_token_from_an_unconfigured_issuer_is_refused() {
    let harness = TwoIssuers::new().await;
    let response = harness
        .read(&issued_token(
            "https://elsewhere.example",
            AUDIENCE,
            "JWT",
            fixtures::ED25519_PRIVATE_JWK,
            FIRST_KID,
        ))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        refusal_note(&response).check,
        registry_platform_authcommon::FailedCheck::TokenIssuer
    );
    assert_eq!(body_json(response).await["code"], "authentication.refused");
    assert_eq!(harness.reads(), 0);
}

#[tokio::test]
async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    let harness = TwoIssuers::new().await;
    let response = harness
        .read(&partner_token(&harness, PARTNER_AUDIENCE, "JWT"))
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let note = refusal_note(&response);
    assert_eq!(
        note.check,
        registry_platform_authcommon::FailedCheck::TokenType
    );
    let remedy = note
        .remedy
        .expect("the refusal names the setting to change");
    assert!(remedy.contains("accessTokenType"), "{remedy}");
    let body = body_json(response).await;
    assert_eq!(body["code"], "authentication.refused");
    assert!(
        !body.to_string().contains("accessTokenType"),
        "the remedy stays in the operator's log: {body}"
    );
    assert_eq!(harness.reads(), 0);
}

#[tokio::test]
async fn a_401_carries_a_bearer_challenge() {
    let harness = TwoIssuers::new().await;
    // No credential, a credential in another scheme, and a refused token.
    let refused_token = format!(
        "Bearer {}",
        partner_token(&harness, PARTNER_AUDIENCE, "JWT")
    );
    for authorization in [
        None,
        Some("Basic dXNlcjpwYXNz"),
        Some(refused_token.as_str()),
    ] {
        let mut request = Request::builder()
            .uri(CASE_READ)
            .body(Body::empty())
            .expect("request");
        if let Some(value) = authorization {
            request.headers_mut().insert(
                AUTHORIZATION,
                HeaderValue::from_str(value).expect("header value"),
            );
        }
        let response = harness
            .app
            .clone()
            .oneshot(request)
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let challenges = response
            .headers()
            .get_all(axum::http::header::WWW_AUTHENTICATE)
            .iter()
            .collect::<Vec<_>>();
        assert_eq!(challenges, ["Bearer"], "{authorization:?}");
    }
    assert_eq!(harness.reads(), 0);
}

#[tokio::test]
async fn the_development_body_names_the_failed_check_and_production_does_not() {
    let registry = Arc::new(
        compile_project(
            &parse_project_yaml(PROJECT.as_bytes()).expect("project parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("project compiles"),
    );
    let idp = MockIdp::start().await;
    let authenticator = Arc::new(
        authenticator(&registry, &idp, authority_claims()).expect("authentication config"),
    );
    // A purpose the `caseworker` profile does not admit: the concealed answer.
    let mut wrong_purpose = valid_claims();
    wrong_purpose["purpose"] = json!("another-purpose");
    let wrong_purpose = idp.mint_token(wrong_purpose);
    let requests = [
        (
            "/v1/records/cases/{RECORD_ID}",
            None,
            401,
            "credential-missing",
        ),
        (
            "/v1/records/cases/{RECORD_ID}?accessProfile=caseworker",
            Some(wrong_purpose.as_str()),
            403,
            "purpose",
        ),
    ];

    for posture in [
        registry_platform_config::Posture::Development,
        registry_platform_config::Posture::Production,
    ] {
        let service = Arc::new(
            HttpService::new(
                Arc::clone(&registry),
                read_identity(),
                Arc::new(RecordingReadService::default()),
                Arc::new(Ready),
                cursor_codec(),
            )
            .with_declared_posture_for_test(
                registry_platform_config::DeclaredPosture {
                    posture,
                    source: registry_platform_config::PostureSource::Default,
                },
            ),
        );
        let router = authenticated_router(service, Arc::clone(&authenticator));
        // The router alone, and the router as startup serves it, where the
        // request-timeout boundary renders the final body.
        let served = registry_breg::startup::serving_router_for_test(
            router.clone(),
            std::time::Duration::from_secs(5),
            posture,
        );
        for (app, (path, token, status, check)) in [router, served]
            .into_iter()
            .flat_map(|app| requests.map(|request| (app.clone(), request)))
        {
            let mut request = Request::builder()
                .uri(path.replace("{RECORD_ID}", RECORD_ID))
                .body(Body::empty())
                .expect("request");
            if let Some(token) = token {
                request.headers_mut().insert(AUTHORIZATION, bearer(token));
            }
            let response = app.clone().oneshot(request).await.expect("response");
            assert_eq!(response.status().as_u16(), status, "{posture:?} {path}");
            let body = body_json(response).await;
            match posture {
                registry_platform_config::Posture::Development => {
                    assert_eq!(body["failedCheck"], check, "{body}");
                }
                registry_platform_config::Posture::Production => {
                    assert!(body.get("failedCheck").is_none(), "{body}");
                }
            }
            assert!(
                !body.to_string().contains("purpose\":\"another"),
                "the member names the check, never a claim value: {body}"
            );
        }
    }
}

#[tokio::test]
async fn the_same_token_reaches_the_same_profile_in_both_postures() {
    let registry = Arc::new(
        compile_project(
            &parse_project_yaml(PROJECT.as_bytes()).expect("project parses"),
            &[],
            CompileProfile::Authoring,
        )
        .expect("project compiles"),
    );
    let idp = MockIdp::start().await;
    let authenticator = Arc::new(
        authenticator(&registry, &idp, authority_claims()).expect("authentication config"),
    );
    let mut without_kind = valid_claims();
    without_kind
        .as_object_mut()
        .expect("claims are an object")
        .remove("registry_actor_kind");
    // A purpose the `caseworker` profile does not admit.
    let mut other_purpose = valid_claims();
    other_purpose["purpose"] = json!("another-purpose");
    let tokens = [
        idp.mint_token(valid_claims()),
        idp.mint_token(without_kind),
        idp.mint_token(other_purpose),
    ];
    let paths = [
        format!("/v1/records/cases/{RECORD_ID}"),
        format!("/v1/records/cases/{RECORD_ID}?accessProfile=public"),
        format!("/v1/records/cases/{RECORD_ID}?accessProfile=caseworker"),
    ];

    let mut reached = Vec::new();
    for posture in [
        registry_platform_config::Posture::Development,
        registry_platform_config::Posture::Production,
    ] {
        let records = Arc::new(RecordingReadService::default());
        let service = Arc::new(
            HttpService::new(
                Arc::clone(&registry),
                read_identity(),
                records.clone(),
                Arc::new(Ready),
                cursor_codec(),
            )
            .with_declared_posture_for_test(
                registry_platform_config::DeclaredPosture {
                    posture,
                    source: registry_platform_config::PostureSource::Default,
                },
            ),
        );
        let app = authenticated_router(service, Arc::clone(&authenticator));
        let mut outcomes = Vec::new();
        for token in &tokens {
            for path in &paths {
                let request = Request::builder()
                    .uri(path)
                    .header(AUTHORIZATION, bearer(token))
                    .body(Body::empty())
                    .expect("request");
                let response = app.clone().oneshot(request).await.expect("response");
                let profile = records
                    .requests
                    .lock()
                    .expect("record requests")
                    .drain(..)
                    .map(|request| request.context.selected_profile().to_owned())
                    .collect::<Vec<_>>();
                outcomes.push((path.clone(), response.status(), profile));
            }
        }
        reached.push(outcomes);
    }

    let [development, production] = reached.as_slice() else {
        panic!("two postures were served");
    };
    assert_eq!(development, production);
    assert!(
        production
            .iter()
            .any(|(_, status, profile)| *status == StatusCode::OK && profile == &["public"]),
        "a token reached a profile: {production:?}"
    );
    assert!(
        production
            .iter()
            .any(|(_, status, profile)| { *status == StatusCode::FORBIDDEN && profile.is_empty() }),
        "a profile the token does not fit was refused: {production:?}"
    );
}

#[tokio::test]
async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
    let harness = TwoIssuers::new().await;
    let response = harness.read(&first_token(&harness, AUDIENCE, "JWT")).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.reads(), 1);
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    let harness = TwoIssuers::new().await;
    // Every ID-token marker the platform names, so a BReg path that skipped
    // the platform check would fail here.
    for marker in [
        json!({"nonce": "n-0S6_WzA2Mj"}),
        json!({"at_hash": "77QmUPtjPfzWtF2AnpK9RQ"}),
        json!({"c_hash": "LDktKdoQak3Pk0cnXxCltA"}),
        json!({"s_hash": "R2hEp0BHGXXcpfMGh3lVfQ"}),
        json!({"typ": "ID"}),
    ] {
        for (token, admits_jwt) in [
            (
                issued_token_with(
                    &harness.first.issuer(),
                    AUDIENCE,
                    "JWT",
                    fixtures::ED25519_PRIVATE_JWK,
                    FIRST_KID,
                    marker.clone(),
                ),
                true,
            ),
            (
                issued_token_with(
                    &harness.partner.issuer(),
                    PARTNER_AUDIENCE,
                    "JWT",
                    fixtures::ED25519_ROTATED_PRIVATE_JWK,
                    PARTNER_KID,
                    marker.clone(),
                ),
                false,
            ),
        ] {
            let response = harness.read(&token).await;
            assert_eq!(
                response.status(),
                StatusCode::UNAUTHORIZED,
                "{marker} {admits_jwt}"
            );
            assert_eq!(
                refusal_note(&response).check,
                registry_platform_authcommon::FailedCheck::TokenType,
                "{marker} {admits_jwt}"
            );
        }
    }
    assert_eq!(harness.reads(), 0);
}

/// [`issued_token`] with `extra` members added to the claims.
fn issued_token_with(
    issuer: &str,
    audience: &str,
    typ: &str,
    private_jwk: &str,
    kid: &str,
    extra: Value,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs();
    let mut claims = valid_claims();
    let members = claims
        .as_object_mut()
        .expect("fixture claims are an object");
    members.insert("iss".to_owned(), json!(issuer));
    members.insert("aud".to_owned(), json!(audience));
    members.insert("iat".to_owned(), json!(now));
    members.insert("nbf".to_owned(), json!(now));
    members.insert("exp".to_owned(), json!(now + 300));
    for (name, value) in extra.as_object().expect("extra claims are an object") {
        members.insert(name.clone(), value.clone());
    }
    sign_ed25519_compact_jwt(private_jwk, typ, kid, claims)
}

fn two_issuer_runtime_yaml(first_extra: &str, second_extra: &str) -> String {
    format!(
        r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
logLevel: info
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: test-registry-1
  databaseId: test-registry-db-1
secretProviders:
  file:
    root: /replace/me/secrets
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 8
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: /replace/me/packages/build-1/package
authentication:
  authorityClaims:
    principal: registry_principal
    purpose: purpose
  oidc:
    issuers:
      first:
        issuer: https://first.example.invalid
        audience: urn:example:breg
        jwksSource:
          type: discovery
        allowedAlgorithm: EdDSA
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [client-a]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 1000
{first_extra}
      second:
        issuer: https://second.example.invalid
        audience: urn:example:breg
        jwksSource:
          type: discovery
        allowedAlgorithm: EdDSA
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [client-b]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 1000
{second_extra}
audit:
  hashKeyRef: secret:file/audit-key
  destination: file
  path: /var/lib/breg/audit/audit.jsonl
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
destinations:
  hooks: {{}}
"#
    )
}

#[test]
fn a_profile_reading_the_principal_reachable_from_two_issuers_refuses_at_startup() {
    let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: principal-two-issuers
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.test
  timezone: UTC
datasets:
  cases: {}
recordTypes:
  case:
    primaryDataset: cases
    route: cases
    mutationMode: mutable
    fields:
      - {id: owner, type: string, required: true, maximumLength: 128, classification: internal}
      - {id: label, type: string, required: true, maximumLength: 128, classification: public}
accessProfiles:
  self-service:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    permissions:
      records:
        - recordType: case
          operations: [get, list]
          rowBoundaries:
            - {field: owner, operator: equals, claim: sub}
          readableFields: [owner, label]
"#;
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    std::fs::write(&path, two_issuer_runtime_yaml("", "")).expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    let diag = check
        .diagnostics
        .iter()
        .find(|d| d.code == "breg.runtime.principal-across-issuers")
        .unwrap_or_else(|| panic!("expected principal-across-issuers: {:?}", check.diagnostics));
    assert_eq!(diag.path, "/authentication/oidc/issuers/second");
    assert_eq!(diag.related.len(), 1, "{diag:?}");
    assert_eq!(diag.related[0].path, "/authentication/oidc/issuers/first");
    assert!(
        !diag.message.contains("self-service")
            && !diag.message.contains("first")
            && !diag.message.contains("second"),
        "diagnostic message must be value-free: {}",
        diag.message
    );
}

#[test]
fn a_profile_naming_requester_clients_reachable_from_two_issuers_refuses_at_startup() {
    let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: client-two-issuers
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.test
  timezone: UTC
datasets:
  cases: {}
recordTypes:
  case:
    primaryDataset: cases
    route: cases
    mutationMode: mutable
    fields:
      - {id: label, type: string, required: true, maximumLength: 128, classification: public}
accessProfiles:
  partner-api:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [case-management]
    requesterClients: [client-a]
    permissions:
      records:
        - recordType: case
          operations: [get]
          rowBoundaries: unrestricted
          readableFields: [label]
"#;
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    std::fs::write(&path, two_issuer_runtime_yaml("", "")).expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    let diag = check
        .diagnostics
        .iter()
        .find(|d| d.code == "breg.runtime.principal-across-issuers")
        .unwrap_or_else(|| panic!("expected principal-across-issuers: {:?}", check.diagnostics));
    assert_eq!(diag.path, "/authentication/oidc/issuers/second");
    assert_eq!(diag.related.len(), 1, "{diag:?}");
    assert_eq!(diag.related[0].path, "/authentication/oidc/issuers/first");
    assert!(
        !diag.message.contains("partner-api")
            && !diag.message.contains("client-a")
            && !diag.message.contains("first")
            && !diag.message.contains("second"),
        "diagnostic message must be value-free: {}",
        diag.message
    );
}

#[test]
fn a_membership_profile_reachable_from_two_issuers_refuses_at_startup() {
    // `lister` carries no membership or principal row boundary of its own.
    // A profile listed in `membership.profiles` still reads the principal:
    // the party list finds the caller's membership rows by it.
    let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: membership-two-issuers
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.test
  timezone: UTC
datasets:
  cases: {}
recordTypes:
  organization:
    primaryDataset: cases
    route: organizations
    mutationMode: mutable
    fields:
      - {id: name, type: string, required: true, maximumLength: 80, classification: internal}
  membership:
    membership:
      key: organization
      principal: principal
      active: active
      profiles: [member, lister]
    primaryDataset: cases
    route: memberships
    mutationMode: mutable
    classification: restricted
    fields:
      - {id: organization, type: reference, target: organization, required: true, classification: internal}
      - {id: principal, type: string, required: true, maximumLength: 80, classification: restricted}
      - {id: active, type: boolean, required: true, classification: internal}
    indexes:
      - id: membership-principal-key
        fields: [principal, organization, active]
  facility:
    primaryDataset: cases
    route: facilities
    mutationMode: mutable
    fields:
      - {id: organization, type: reference, target: organization, required: true, classification: internal}
      - {id: label, type: string, required: true, maximumLength: 80, classification: internal}
accessProfiles:
  member:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: facility
          operations: [get]
          rowBoundaries:
            - {field: organization, membership: membership}
          readableFields: [label]
  lister:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    permissions:
      records:
        - recordType: organization
          operations: [get]
          rowBoundaries: unrestricted
          readableFields: [name]
"#;
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    // The second issuer entry reaches only `lister`; `member` reads the
    // principal through its membership boundary and stays with one issuer.
    std::fs::write(
        &path,
        two_issuer_runtime_yaml("", "        accessProfiles: [lister]"),
    )
    .expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    let refusals = check
        .diagnostics
        .iter()
        .filter(|d| d.code == "breg.runtime.principal-across-issuers")
        .collect::<Vec<_>>();
    assert_eq!(refusals.len(), 1, "{:?}", check.diagnostics);
    assert_eq!(refusals[0].path, "/authentication/oidc/issuers/second");
    assert_eq!(refusals[0].related.len(), 1, "{:?}", refusals[0]);
    assert_eq!(
        refusals[0].related[0].path,
        "/authentication/oidc/issuers/first"
    );
}

#[test]
fn a_profile_without_principal_or_client_rules_may_be_reached_from_two_issuers() {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    std::fs::write(&path, two_issuer_runtime_yaml("", "")).expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    assert!(
        check
            .diagnostics
            .iter()
            .all(|d| d.code != "breg.runtime.principal-across-issuers"),
        "profiles without principal or client rules may be reached from two issuers: {:?}",
        check.diagnostics
    );
}

#[test]
fn an_unknown_access_profile_on_an_issuer_entry_is_refused() {
    let project = parse_project_yaml(PROJECT.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    std::fs::write(
        &path,
        two_issuer_runtime_yaml("        accessProfiles: [does-not-exist]", ""),
    )
    .expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    let diag = check
        .diagnostics
        .iter()
        .find(|d| d.code == "breg.runtime.unknown-access-profile")
        .unwrap_or_else(|| panic!("expected unknown-access-profile: {:?}", check.diagnostics));
    assert_eq!(
        diag.path,
        "/authentication/oidc/issuers/first/accessProfiles/0"
    );
    assert!(diag
        .suggested_action
        .contains("exclude profiles reserved for proposing Record hooks"));
}

#[test]
fn an_issuer_entry_cannot_explicitly_reach_a_proposing_hook_profile() {
    let project =
        parse_project_yaml(PROPOSING_HOOK_PROFILE_PROJECT.as_bytes()).expect("hook project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("hook project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    std::fs::write(
        &path,
        two_issuer_runtime_yaml(
            "        accessProfiles: [hook-worker]",
            "        accessProfiles: [ordinary-reader]",
        ),
    )
    .expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    let diag = check
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.runtime.hook-profile-http-reachable")
        .unwrap_or_else(|| panic!("expected hook-profile refusal: {:?}", check.diagnostics));
    assert_eq!(
        diag.path,
        "/authentication/oidc/issuers/first/accessProfiles/0"
    );
    assert!(
        !diag.message.contains("hook-worker"),
        "the diagnostic stays value-free: {}",
        diag.message
    );
}

#[tokio::test]
async fn authenticator_construction_refuses_an_explicit_proposing_hook_profile() {
    let project =
        parse_project_yaml(PROPOSING_HOOK_PROFILE_PROJECT.as_bytes()).expect("hook project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("hook project compiles");
    let idp = MockIdp::start().await;

    let Err(error) = RegistryAuthenticator::with_issuers(
        &registry,
        vec![
            AuthenticatorIssuer::new("issuer", verifier_config(&idp), key_source(&idp))
                .with_access_profiles(["hook-worker".to_owned()]),
        ],
        authority_claims(),
    ) else {
        panic!("an HTTP issuer must not reach internal hook authority");
    };

    assert_eq!(error, AuthenticationConfigError::HookProfileHttpReachable);
}

#[tokio::test]
async fn an_omitted_issuer_profile_list_keeps_hook_authority_off_http_routes() {
    let harness = Harness::with_source(PROPOSING_HOOK_PROFILE_PROJECT).await;
    let mut ordinary_claims = valid_claims();
    ordinary_claims["registry_principal"] = json!(RECORD_ID);
    let ordinary = harness.idp.mint_token(ordinary_claims);
    let response = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}"),
            &[bearer(&ordinary)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(harness.records.calls.load(Ordering::SeqCst), 1);

    let hook_token = harness.signed_token(
        json!({
            "aud": AUDIENCE,
            "registry_actor_kind": "service",
            "registry_principal": RECORD_ID,
            "scope": "hook.invoke",
            "purpose": "hook-response"
        }),
        "JWT",
    );
    let denied = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=hook-worker"),
            &[bearer(&hook_token)],
            None,
        )
        .await;
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(denied).await["code"], "profile.not-authorized");
    assert_eq!(
        harness.records.calls.load(Ordering::SeqCst),
        1,
        "the hook profile is denied before the read service despite its Record grant"
    );
}

#[tokio::test]
async fn an_issuer_reaches_only_the_profiles_it_names() {
    let source = PROJECT.replace("    default: true\n", "");
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let first = MockIdp::start().await;
    let partner = MockIdp::start().await;
    partner.rotate_key();
    let mut partner_verifier =
        oidc_verifier_config(partner.issuer(), vec![PARTNER_AUDIENCE.to_owned()]);
    partner_verifier.allowed_typ = access_token_typ_set("at+jwt");
    let authenticator = RegistryAuthenticator::with_issuers(
        &registry,
        vec![
            AuthenticatorIssuer::new("first", verifier_config(&first), key_source(&first))
                .with_access_profiles(["public".to_owned()]),
            AuthenticatorIssuer::new("partner", partner_verifier, key_source(&partner))
                .with_access_profiles(["caseworker".to_owned()]),
        ],
        authority_claims(),
    )
    .expect("disjoint issuer reach builds");
    let records = Arc::new(RecordingReadService::default());
    let service = Arc::new(HttpService::new(
        Arc::clone(&registry),
        read_identity(),
        records.clone(),
        Arc::new(Ready),
        cursor_codec(),
    ));
    let app = authenticated_router(service, Arc::new(authenticator));

    let first_tok = issued_token(
        &first.issuer(),
        AUDIENCE,
        "JWT",
        fixtures::ED25519_PRIVATE_JWK,
        FIRST_KID,
    );
    let partner_tok = issued_token(
        &partner.issuer(),
        PARTNER_AUDIENCE,
        "at+jwt",
        fixtures::ED25519_ROTATED_PRIVATE_JWK,
        PARTNER_KID,
    );

    let bare_read = format!("/v1/records/cases/{RECORD_ID}");
    // Without selector on a no-default route, each issuer selects its sole
    // reachable profile instead of answering 400 ambiguous.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&bare_read)
                .header(AUTHORIZATION, bearer(&first_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        records
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .context
            .selected_profile(),
        "public"
    );

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(&bare_read)
                .header(AUTHORIZATION, bearer(&partner_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        records
            .requests
            .lock()
            .unwrap()
            .last()
            .unwrap()
            .context
            .selected_profile(),
        "caseworker"
    );

    // Explicit `accessProfile` outside the issuer entry's reach answers 403.
    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{bare_read}?accessProfile=caseworker"))
                .header(AUTHORIZATION, bearer(&first_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(denied).await["code"], "profile.not-authorized");

    let denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("{bare_read}?accessProfile=public"))
                .header(AUTHORIZATION, bearer(&partner_tok))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(body_json(denied).await["code"], "profile.not-authorized");
}

#[test]
fn a_profile_without_a_subject_rule_admitting_scopeless_tokens_is_listed_as_explicit() {
    let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: scopeless-posture
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.test
  timezone: UTC
datasets:
  cases: {}
recordTypes:
  case:
    primaryDataset: cases
    route: cases
    mutationMode: mutable
    fields:
      - {id: owner, type: string, required: true, maximumLength: 128, classification: internal}
      - {id: label, type: string, required: true, maximumLength: 128, classification: public}
accessProfiles:
  open-human:
    principalClaim: sub
    actorKind: human
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: case
          operations: [get, list]
          rowBoundaries: unrestricted
          readableFields: [label]
  self-human:
    principalClaim: sub
    actorKind: human
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: case
          operations: [get, list]
          rowBoundaries:
            - {field: owner, operator: equals, claim: sub}
          readableFields: [owner, label]
"#;
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
    let scratch = tempfile::tempdir().expect("tempdir");
    let path = scratch.path().join("runtime.yaml");
    let runtime_yaml = r#"apiVersion: id.registrystack.org/formats/breg/runtime/v1
kind: BRegRuntimeConfig
logLevel: info
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: local
  instanceId: test-registry-1
  databaseId: test-registry-db-1
secretProviders:
  file:
    root: /replace/me/secrets
database:
  runtimeUrlRef: secret:file/runtime-database-url
  migrationUrlRef: secret:file/migration-database-url
  pool:
    maximumConnections: 8
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: /replace/me/packages/build-1/package
authentication:
  authorityClaims:
    principal: sub
  oidc:
    issuers:
      citizens:
        issuer: https://citizens.example.invalid
        audience: urn:example:breg
        jwksSource:
          type: discovery
        allowedAlgorithm: EdDSA
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: unrestricted
        actorKind: human
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 1000
audit:
  hashKeyRef: secret:file/audit-key
  destination: file
  path: /var/lib/breg/audit/audit.jsonl
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
destinations:
  hooks: {}
"#;
    std::fs::write(&path, runtime_yaml).expect("write runtime");

    let check = registry_breg::runtime_config::check_runtime_config(
        &path,
        false,
        Some(&registry),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Production,
            source: registry_platform_config::PostureSource::Default,
        },
    );
    assert!(
        check.diagnostics.is_empty(),
        "combination posture setting is never refused: {:?}",
        check.diagnostics
    );
    let found = check
        .explicit_settings
        .iter()
        .filter(|entry| entry.setting.code == "breg.posture.scopeless-without-subject-rule")
        .collect::<Vec<_>>();
    assert_eq!(found.len(), 1, "{:?}", check.explicit_settings);
    assert_eq!(
        found[0].setting.summary,
        "A profile admits declared-kind tokens with no scope and no row rule keyed on the subject"
    );
    assert_eq!(
        found[0].origin,
        registry_platform_config::SettingOrigin::Combination
    );
    assert_eq!(
        found[0].pointer.as_deref(),
        Some("/accessProfiles/open-human")
    );
}

#[tokio::test]
async fn a_row_boundary_reads_only_the_claim_it_names() {
    let source = PROJECT.replace("claim: jurisdictions", "claim: regionCode");
    let project = parse_project_yaml(source.as_bytes()).expect("project parses");
    let registry = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );
    let harness = Harness::with_registry(registry).await;
    let mut claims = valid_claims();
    claims.as_object_mut().unwrap().remove("jurisdictions");
    claims["regionCode"] = json!(["north"]);
    claims["jurisdiction"] = json!("south");
    let token = harness.idp.mint_token(claims);

    let response = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}?accessProfile=caseworker"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let request = harness
        .records
        .requests
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .clone();
    let jurisdiction = request
        .context
        .row_boundaries()
        .iter()
        .find(|boundary| boundary.field() == "jurisdiction")
        .expect("jurisdiction row boundary");
    assert_eq!(jurisdiction.values(), &BTreeSet::from(["north".to_owned()]));
}

#[tokio::test]
async fn development_assertion_precedes_actor_kind_refusal() {
    let harness = Harness::new().await;
    // A development-marked token that also lacks both `registry_actor_kind` and
    // `scope` (an identity-only token) must be refused as `401
    // platform.task-grant.development-assertion` (`task-grant-claims`), never
    // `403 profile.not-authorized` (`actor-kind`).
    let mut claims = valid_claims();
    for claim in ["registry_actor_kind", "scope"] {
        claims
            .as_object_mut()
            .expect("claims are an object")
            .remove(claim);
    }
    claims[registry_platform_oidc::POSTURE_CLAIM] = json!("development");
    let token = harness.idp.mint_token(claims);

    let response = harness
        .send(
            &format!("/v1/records/cases/{RECORD_ID}"),
            &[bearer(&token)],
            None,
        )
        .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        response
            .headers()
            .get(axum::http::header::WWW_AUTHENTICATE)
            .and_then(|value| value.to_str().ok()),
        Some("Bearer")
    );
    assert_eq!(
        refusal_note(&response).check,
        registry_platform_authcommon::FailedCheck::TaskGrantClaims
    );
    let body = body_json(response).await;
    assert_eq!(
        body["code"],
        registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
    );
    assert!(
        body.get("failedCheck").is_none(),
        "production refusal body must not carry failedCheck: {body}"
    );
}

#[tokio::test]
async fn blank_principal_claim_is_refused_at_authentication() {
    let harness = Harness::new().await;
    for (label, value) in [
        ("empty", ""),
        ("spaces", "   "),
        ("unicode-whitespace", "\u{00A0}"),
    ] {
        let mut claims = valid_claims();
        claims["registry_principal"] = json!(value);
        let token = harness.idp.mint_token(claims);

        let response = harness
            .send(
                &format!("/v1/records/cases/{RECORD_ID}"),
                &[bearer(&token)],
                None,
            )
            .await;
        assert_eq!(
            response.status(),
            StatusCode::UNAUTHORIZED,
            "{label} principal must be refused before any route handler"
        );
        assert_eq!(
            refusal_note(&response).check,
            registry_platform_authcommon::FailedCheck::TokenClaims,
            "{label} principal check"
        );
        let body = body_json(response).await;
        assert_eq!(body["code"], "authentication.refused", "{label}: {body}");
    }
    assert!(
        harness.records.requests.lock().unwrap().is_empty(),
        "blank principals must never reach the record read service"
    );
}
