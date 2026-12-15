// SPDX-License-Identifier: Apache-2.0

//! Tests for multi-issuer caller verification, token type, declared kinds,
//! client allowlists, and development refusal details in the MCP edge.

use std::{collections::BTreeMap, io, sync::Arc};

use async_trait::async_trait;
use axum::{
    body::{to_bytes, Body},
    http::{header, Request, StatusCode},
    routing::post,
    Router,
};
use base64::Engine as _;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_config::{
    DeclaredPosture, Posture, PostureReport, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
    SecretProvidersConfig,
};
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::client::StaticToken;
use registry_platform_testing::CapturedDiagnosticLogs;
use rmcp::model::Tool;
use serde::Deserialize;
use serde_json::{json, Value};
use tower::ServiceExt as _;
use tracing::instrument::WithSubscriber as _;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    config::ResourceServerConfig, inbound::require_caller, router, AuditOptions, EffectCertainty,
    FixedAuthorizationFactory, GatewayCore, GatewayInfo, Invocation, Provider,
    ProviderAuthorization, ProviderBinding, ProviderFailure, ProviderOutcome, RateLimitOptions,
    ResolvedTool, ResourceServer, ResourceServerError, ServerOptions, TokenBucketOptions,
    ToolAuditLog, VerifiedCaller,
};

const RESOURCE: &str = "https://gateway.example.test/mcp";
const HOST: &str = "gateway.example.test";
const STAFF_ISSUER: &str = "https://staff.example.test";
const PARTNER_ISSUER: &str = "https://partner.example.test";
const SCOPE: &str = "records:read";

const ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: "id.registrystack.org/formats/platform/edge-test/v1alpha1",
    kind: "EdgeTestConfig",
};

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct TestDoc {
    secret_providers: SecretProvidersConfig,
    resource_server: ResourceServerConfig,
}

struct UnusedProvider;

#[async_trait]
impl Provider for UnusedProvider {
    fn resolve_tool(&self, name: &str) -> Option<ResolvedTool> {
        (name == "unused")
            .then(|| ResolvedTool::new("unused", "test", "unused", "v1").expect("identity"))
    }

    async fn list_tools(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        _: Option<&TraceContext>,
    ) -> Result<Vec<Tool>, ProviderFailure> {
        Ok(Vec::new())
    }

    async fn invoke(
        &self,
        _: &VerifiedCaller,
        _: ProviderAuthorization,
        _: Invocation<'_>,
    ) -> ProviderOutcome {
        ProviderOutcome::failure(ProviderFailure::new(
            "unused",
            "Unused.",
            EffectCertainty::NoEffect,
        ))
    }
}

fn gateway_core() -> Arc<GatewayCore> {
    let token = StaticToken::new("test-only-static-token").expect("token");
    let binding = ProviderBinding::new(
        Arc::new(UnusedProvider),
        Arc::new(FixedAuthorizationFactory::new(Arc::new(token))),
        ["unused".to_owned()],
    )
    .expect("binding");
    let audit = ToolAuditLog::new(AuditWriter::from_line_sink(
        Box::new(io::sink()),
        Posture::Production,
    ));
    Arc::new(
        GatewayCore::new(
            [binding],
            audit,
            AuditOptions::new("registry-test-mcp.tool-call/v1", "test_mcp.tool_call")
                .expect("audit"),
            GatewayInfo::new("test-mcp", "Test", "Test").expect("info"),
        )
        .expect("core"),
    )
}

struct ScratchDir(std::path::PathBuf);

impl ScratchDir {
    fn new() -> Self {
        let dir = std::env::temp_dir()
            .canonicalize()
            .expect("canonical temp dir")
            .join(format!("registry-mcp-edge-test-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).expect("create scratch dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for ScratchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Deployment {
    _scratch: ScratchDir,
    home: std::path::PathBuf,
    keys: BTreeMap<&'static str, PrivateJwk>,
}

impl Deployment {
    fn new(names: &[&'static str]) -> Self {
        use std::os::unix::fs::PermissionsExt as _;
        let scratch = ScratchDir::new();
        let home = scratch.path().to_path_buf();
        let mut keys = BTreeMap::new();
        for name in names {
            let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
            let file = home.join(format!("jwks-{name}.json"));
            std::fs::write(&file, json!({"keys": [key.public()]}).to_string())
                .expect("write key set");
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
                .expect("owner-only key file");
            keys.insert(*name, key);
        }
        Self {
            _scratch: scratch,
            home,
            keys,
        }
    }

    fn entry(&self, name: &str, issuer: &str, audience: &str, extra: &str) -> String {
        format!(
            "    {name}:\n      issuer: {issuer}\n      audience: {audience}\n      jwksSource:\n        type: static\n        documentRef: secret:file/jwks-{name}.json\n      algorithms: [ES256]\n{extra}"
        )
    }

    fn load(&self, issuers_yaml: &str, posture: Posture) -> TestDoc {
        let yaml = format!(
            "apiVersion: {}\nkind: {}\nsecretProviders:\n  file:\n    root: {}\nresourceServer:\n  resource: {RESOURCE}\n  requiredScopes: [{SCOPE}]\n  issuers:\n{issuers_yaml}",
            ENVELOPE.api_version,
            ENVELOPE.kind,
            self.home.display(),
        );
        RuntimeConfigLoader::new(
            ENVELOPE,
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        )
        .parse_str::<TestDoc>(&yaml, |_| None)
        .unwrap_or_else(|error| panic!("loads: {:?}", error.diagnostics()))
        .config
    }

    async fn server(&self, issuers_yaml: &str) -> Result<Arc<ResourceServer>, ResourceServerError> {
        self.server_with_posture(issuers_yaml, Posture::Production)
            .await
    }

    async fn server_with_posture(
        &self,
        issuers_yaml: &str,
        posture: Posture,
    ) -> Result<Arc<ResourceServer>, ResourceServerError> {
        let doc = self.load(issuers_yaml, posture);
        let secrets = doc
            .secret_providers
            .resolver(None)
            .expect("secret resolver");
        let entries = doc
            .resource_server
            .build_issuer_entries(&secrets, None)
            .await
            .expect("issuer entries build");
        let options = doc
            .resource_server
            .options(None, "Test", "test-principal-v1", "test-client-v1")
            .expect("options");
        let hasher = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32]))
            .expect("profile")
            .key_hasher();
        let bucket = TokenBucketOptions {
            requests_per_minute: 60,
            burst: 100,
        };
        ResourceServer::new_with_posture(
            &options,
            entries,
            hasher,
            RateLimitOptions {
                per_principal: bucket,
                per_client: bucket,
            },
            posture,
        )
        .map(Arc::new)
    }

    async fn router_with_posture(&self, issuers_yaml: &str, posture: Posture) -> Router {
        let server = self
            .server_with_posture(issuers_yaml, posture)
            .await
            .expect("resource server");
        router(
            gateway_core(),
            server,
            &ServerOptions {
                resource: Url::parse(RESOURCE).expect("resource URL"),
                maximum_request_bytes: 4096,
                hsts: false,
                posture: PostureReport::new(DeclaredPosture {
                    posture,
                    source: PostureSource::Flag,
                }),
            },
        )
    }

    async fn protected_router(&self, issuers_yaml: &str) -> Router {
        self.protected_router_with_posture(issuers_yaml, Posture::Production)
            .await
    }

    async fn protected_router_with_posture(&self, issuers_yaml: &str, posture: Posture) -> Router {
        let server = self
            .server_with_posture(issuers_yaml, posture)
            .await
            .expect("resource server");
        Router::new()
            .route("/mcp", post(|| async { "ok" }))
            .layer(axum::middleware::from_fn_with_state(server, require_caller))
    }

    fn token(&self, signing_key: &str, typ: &str, claims: Value) -> String {
        let key = &self.keys[signing_key];
        let now = i64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_secs(),
        )
        .expect("time fits");
        let mut payload = json!({
            "sub": "principal-1",
            "iat": now,
            "exp": now + 300,
        });
        payload
            .as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        let header = json!({"alg": "ES256", "kid": key.kid, "typ": typ});
        let encode = |value: &Value| {
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(serde_json::to_vec(value).unwrap())
        };
        let input = format!("{}.{}", encode(&header), encode(&payload));
        let sig = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(sign(input.as_bytes(), key).unwrap());
        format!("{input}.{sig}")
    }
}

async fn send(router: &Router, token: &str) -> axum::response::Response {
    router
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::HOST, HOST)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .header(header::AUTHORIZATION, format!("Bearer {token}"))
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response")
}

#[tokio::test]
async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
    let deployment = Deployment::new(&["staff", "partner"]);
    let issuers = format!(
        "{}{}",
        deployment.entry(
            "staff",
            STAFF_ISSUER,
            RESOURCE,
            "      allowedClients: [staff-chat]\n",
        ),
        deployment.entry(
            "partner",
            PARTNER_ISSUER,
            "api://partner-gateway",
            "      accessTokenType: JWT\n      scopeClaim: scp\n      allowedClients: [partner-chat]\n",
        ),
    );
    let app = deployment.protected_router(&issuers).await;

    let staff_token = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(send(&app, &staff_token).await.status(), StatusCode::OK);

    let partner_token = deployment.token(
        "partner",
        "JWT",
        json!({
            "iss": PARTNER_ISSUER,
            "aud": "api://partner-gateway",
            "azp": "partner-chat",
            "scp": SCOPE,
        }),
    );
    assert_eq!(send(&app, &partner_token).await.status(), StatusCode::OK);

    // A token from staff carrying partner's audience or client is refused under staff's rules.
    let wrong_client = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "partner-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(
        send(&app, &wrong_client).await.status(),
        StatusCode::FORBIDDEN
    );
}

#[tokio::test]
async fn a_token_naming_one_issuer_signed_by_the_other_is_refused() {
    let deployment = Deployment::new(&["staff", "partner"]);
    let issuers = format!(
        "{}{}",
        deployment.entry(
            "staff",
            STAFF_ISSUER,
            RESOURCE,
            "      allowedClients: [staff-chat]\n",
        ),
        deployment.entry(
            "partner",
            PARTNER_ISSUER,
            RESOURCE,
            "      allowedClients: [partner-chat]\n",
        ),
    );
    let app = deployment.protected_router(&issuers).await;

    let forged = deployment.token(
        "partner",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(send(&app, &forged).await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_token_from_an_unconfigured_issuer_is_refused() {
    let deployment = Deployment::new(&["staff", "stranger"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let app = deployment.protected_router(&issuers).await;

    let unknown = deployment.token(
        "stranger",
        "at+jwt",
        json!({
            "iss": "https://stranger.example.test",
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(
        send(&app, &unknown).await.status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn two_issuers_with_the_same_iss_refuse_at_startup() {
    let deployment = Deployment::new(&["first", "second"]);
    let issuers = format!(
        "{}{}",
        deployment.entry(
            "first",
            STAFF_ISSUER,
            RESOURCE,
            "      allowedClients: [staff-chat]\n",
        ),
        deployment.entry(
            "second",
            STAFF_ISSUER,
            RESOURCE,
            "      allowedClients: [partner-chat]\n",
        ),
    );
    let result = deployment.server(&issuers).await;
    assert_eq!(result.err(), Some(ResourceServerError::DuplicateIssuer));
}

#[tokio::test(flavor = "current_thread")]
async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let app = deployment.protected_router(&issuers).await;
    let token = deployment.token(
        "staff",
        "JWT",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    let logs = CapturedDiagnosticLogs::default();
    let response = send(&app, &token).with_subscriber(logs.subscriber()).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let text = logs.text();
    assert!(text.contains("\"failed_check\":\"token-type\""), "{text}");
    assert!(text.contains("accessTokenType"), "{text}");
}

#[tokio::test]
async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      accessTokenType: JWT\n      allowedClients: [staff-chat]\n",
    );
    let app = deployment.protected_router(&issuers).await;
    let token = deployment.token(
        "staff",
        "JWT",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(send(&app, &token).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    let deployment = Deployment::new(&["staff"]);
    for extra in [
        "      allowedClients: [staff-chat]\n",
        "      accessTokenType: JWT\n      allowedClients: [staff-chat]\n",
    ] {
        let issuers = deployment.entry("staff", STAFF_ISSUER, RESOURCE, extra);
        let app = deployment.protected_router(&issuers).await;
        // An ID token carries `nonce` (OIDC Core) and is typed JWT.
        let id_token = deployment.token(
            "staff",
            "JWT",
            json!({
                "iss": STAFF_ISSUER,
                "aud": RESOURCE,
                "azp": "staff-chat",
                "nonce": "oidc-login-nonce",
                "scope": SCOPE,
            }),
        );
        assert_eq!(
            send(&app, &id_token).await.status(),
            StatusCode::UNAUTHORIZED,
            "{extra}"
        );
    }
}

#[tokio::test]
async fn an_identity_only_token_is_refused_without_a_declared_kind() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let app = deployment
        .router_with_posture(&issuers, Posture::Development)
        .await;
    let token = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": "openid profile",
        }),
    );
    let response = send(&app, &token).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "forbidden");
    assert_eq!(body["failedCheck"], "actor-kind");
}

#[tokio::test]
async fn a_declared_client_kind_admits_a_token_without_a_kind() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n      clientActorKinds:\n        staff-chat: human\n",
    );
    let app = deployment
        .router_with_posture(&issuers, Posture::Development)
        .await;
    // With a declared kind, an identity-only token passes authentication and reaches the scope check (403).
    let no_scope = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": "openid",
        }),
    );
    let forbidden = send(&app, &no_scope).await;
    assert_eq!(forbidden.status(), StatusCode::FORBIDDEN);
    let bytes = to_bytes(forbidden.into_body(), 65_536).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["failedCheck"], "scope");

    // And a token carrying the required scope and no actor-kind claim is admitted.
    let protected = deployment.protected_router(&issuers).await;
    let scoped = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );
    assert_eq!(send(&protected, &scoped).await.status(), StatusCode::OK);
}

#[tokio::test]
async fn an_unlisted_client_is_refused() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let app = deployment
        .router_with_posture(&issuers, Posture::Development)
        .await;
    let token = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "unlisted-chat",
            "scope": SCOPE,
        }),
    );
    let response = send(&app, &token).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    let bytes = to_bytes(response.into_body(), 65_536).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["code"], "forbidden");
    assert_eq!(body["failedCheck"], "token-client");
}

#[tokio::test]
async fn a_kind_conflict_answers_403_while_anonymous_keeps_401() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n      actorKind: service\n",
    );
    let app = deployment
        .router_with_posture(&issuers, Posture::Production)
        .await;
    let conflict = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
            "registry_actor_kind": "human",
        }),
    );
    let response = send(&app, &conflict).await;
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(body["code"], "forbidden");

    let anonymous = app
        .oneshot(
            Request::post("/mcp")
                .header(header::HOST, HOST)
                .header(header::ACCEPT, "application/json, text/event-stream")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(anonymous.status(), StatusCode::UNAUTHORIZED);
    assert!(anonymous.headers().get(header::WWW_AUTHENTICATE).is_some());
}

#[tokio::test]
async fn development_refusal_body_names_failed_check_and_production_omits_it() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let jwt_token = deployment.token(
        "staff",
        "JWT",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
        }),
    );

    let dev_app = deployment
        .router_with_posture(&issuers, Posture::Development)
        .await;
    let dev_response = send(&dev_app, &jwt_token).await;
    assert_eq!(dev_response.status(), StatusCode::UNAUTHORIZED);
    let dev_body: Value =
        serde_json::from_slice(&to_bytes(dev_response.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(dev_body["failedCheck"], "token-type");
    assert!(
        !dev_body.to_string().contains("accessTokenType"),
        "remedy stays in logs, never in body: {dev_body}"
    );

    let prod_app = deployment
        .router_with_posture(&issuers, Posture::Production)
        .await;
    let prod_response = send(&prod_app, &jwt_token).await;
    assert_eq!(prod_response.status(), StatusCode::UNAUTHORIZED);
    let prod_body: Value =
        serde_json::from_slice(&to_bytes(prod_response.into_body(), 65_536).await.unwrap())
            .unwrap();
    assert!(
        prod_body.get("failedCheck").is_none(),
        "production omits failedCheck: {prod_body}"
    );
}

#[tokio::test]
async fn production_refuses_a_development_marked_access_token() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let token = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
            registry_platform_oidc::POSTURE_CLAIM: "development",
        }),
    );

    let prod_app = deployment
        .router_with_posture(&issuers, Posture::Production)
        .await;
    let response = send(&prod_app, &token).await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    let challenge = response
        .headers()
        .get(header::WWW_AUTHENTICATE)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("");
    assert!(
        challenge.contains("error=\"invalid_token\""),
        "unexpected challenge: {challenge}"
    );
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65_536).await.unwrap()).unwrap();
    assert_eq!(
        body["code"],
        registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
    );
    assert!(
        body.get("failedCheck").is_none(),
        "production omits failedCheck: {body}"
    );
}

#[tokio::test]
async fn development_accepts_a_development_marked_access_token() {
    let deployment = Deployment::new(&["staff"]);
    let issuers = deployment.entry(
        "staff",
        STAFF_ISSUER,
        RESOURCE,
        "      allowedClients: [staff-chat]\n",
    );
    let token = deployment.token(
        "staff",
        "at+jwt",
        json!({
            "iss": STAFF_ISSUER,
            "aud": RESOURCE,
            "client_id": "staff-chat",
            "scope": SCOPE,
            registry_platform_oidc::POSTURE_CLAIM: "development",
        }),
    );

    let dev_app = deployment
        .protected_router_with_posture(&issuers, Posture::Development)
        .await;
    let response = send(&dev_app, &token).await;
    assert_eq!(response.status(), StatusCode::OK);
}
