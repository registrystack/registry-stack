// SPDX-License-Identifier: Apache-2.0

//! Every refusal the edge answers, driven through the real router. The golden
//! file freezes the status, the headers a client can read and the body of each
//! answer.

use std::{collections::BTreeMap, io, sync::Arc, time::Duration};

use async_trait::async_trait;
use axum::{
    body::Body,
    http::{header, HeaderName, HeaderValue, Request, StatusCode},
    Router,
};
use base64::Engine as _;
use registry_platform_audit::{AuditProfile, AuditWriter};
use registry_platform_authcommon::FailedCheck;
use registry_platform_config::{
    AccessTokenType, DeclaredPosture, Posture, PostureReport, PostureSource,
};
use registry_platform_crypto::{generate_private_jwk, sign, GeneratedKeyAlgorithm, PrivateJwk};
use registry_platform_httpsec::TraceContext;
use registry_platform_httputil::{client::StaticToken, FetchUrlPolicy};
use registry_platform_oidc::{parse_static_jwks, DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use rmcp::model::Tool;
use serde_json::{json, Value};
use tower::ServiceExt;
use url::Url;
use zeroize::Zeroizing;

use crate::{
    issuer_entry, router, AccessTokenAlgorithm, AuditOptions, EffectCertainty,
    FixedAuthorizationFactory, GatewayCore, GatewayInfo, Invocation, Provider,
    ProviderAuthorization, ProviderBinding, ProviderFailure, ProviderOutcome, RateLimitOptions,
    ResolvedTool, ResourceServer, ResourceServerIssuerOptions, ResourceServerOptions,
    ServerOptions, TokenBucketOptions, ToolAuditLog, VerifiedCaller,
};

const RESOURCE: &str = "https://gateway.example.test/mcp";
const HOST: &str = "gateway.example.test";
const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "chat-host";
const SCOPE: &str = "test:read";
const GOLDEN: &str = include_str!("../../tests/golden/refusals.json");
const GOLDEN_PATH: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden/refusals.json");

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
        registry_platform_config::Posture::Production,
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

fn now() -> i64 {
    i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("clock")
            .as_secs(),
    )
    .expect("time fits")
}

struct TestIssuer {
    key: PrivateJwk,
    fetcher: Arc<JwksFetcher>,
}

impl TestIssuer {
    fn new() -> Self {
        let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).expect("ES256 key");
        let jwks_json = json!({"keys": [key.public()]}).to_string();
        let keys = parse_static_jwks(jwks_json.as_bytes()).expect("static key set");
        let fetcher = Arc::new(JwksFetcher::new_static(keys, JwksFetcherConfig::defaults()));
        Self { key, fetcher }
    }

    fn issue(&self, extra_claims: Value) -> String {
        let now = now();
        let mut payload = json!({
            "iss": ISSUER,
            "sub": "citizen-a",
            "aud": RESOURCE,
            "client_id": CLIENT,
            "scope": SCOPE,
            "iat": now,
            "exp": now + 300,
        });
        payload
            .as_object_mut()
            .expect("payload object")
            .extend(extra_claims.as_object().expect("claims object").clone());
        let header = json!({
            "alg": "ES256",
            "typ": "at+jwt",
            "kid": self.key.kid,
        });
        let engine = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let signing_input = format!(
            "{}.{}",
            engine.encode(serde_json::to_vec(&header).expect("header")),
            engine.encode(serde_json::to_vec(&payload).expect("payload")),
        );
        let signature = sign(signing_input.as_bytes(), &self.key).expect("sign");
        format!("{signing_input}.{}", engine.encode(signature))
    }

    fn issue_access_token(
        &self,
        client: &str,
        subject: &str,
        audience: &str,
        scope: &str,
        exp: i64,
    ) -> String {
        let iat = exp.min(now());
        self.issue(json!({
            "client_id": client,
            "sub": subject,
            "aud": audience,
            "scope": scope,
            "iat": iat,
            "exp": exp,
        }))
    }
}

/// The real edge router over a verifier using `fetcher`, with matching
/// resource-server and HTTP-layer posture.
fn application(
    fetcher: Arc<JwksFetcher>,
    burst: u32,
    posture: Posture,
) -> (Router, Arc<ResourceServer>) {
    let issuer_options = ResourceServerIssuerOptions {
        id: "main".to_owned(),
        issuer: ISSUER.to_owned(),
        audience: RESOURCE.to_owned(),
        allow_insecure_http: false,
        access_token_type: AccessTokenType::AtJwt,
        algorithms: vec![AccessTokenAlgorithm::ES256],
        allowed_clients: vec![CLIENT.to_owned()],
        scope_claim: "scope".to_owned(),
        maximum_token_lifetime: Duration::from_secs(300),
        declared_kinds: DeclaredKinds::None,
    };
    let options = ResourceServerOptions {
        resource: RESOURCE.to_owned(),
        issuers: vec![issuer_options.clone()],
        required_scopes: vec![SCOPE.to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    let profile =
        AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).expect("profile");
    let bucket = TokenBucketOptions {
        requests_per_minute: 1,
        burst,
    };
    let resource_server = Arc::new(
        ResourceServer::new_with_posture(
            &options,
            vec![issuer_entry(&issuer_options, fetcher)],
            profile.key_hasher(),
            RateLimitOptions {
                per_principal: bucket,
                per_client: bucket,
            },
            posture,
        )
        .expect("resource server"),
    );
    let source = match posture {
        Posture::Production => PostureSource::Default,
        Posture::Development => PostureSource::Flag,
    };
    let app = router(
        gateway_core(),
        Arc::clone(&resource_server),
        &ServerOptions {
            resource: Url::parse(RESOURCE).expect("resource URL"),
            maximum_request_bytes: 4096,
            hsts: false,
            posture: PostureReport::new(DeclaredPosture { posture, source }),
        },
    );
    (app, resource_server)
}

pub(super) type Headers = Vec<(HeaderName, HeaderValue)>;

pub(super) fn request(headers: Headers) -> Request<Body> {
    let mut request = Request::post("/mcp")
        .header(header::HOST, HOST)
        .header(header::ACCEPT, "application/json, text/event-stream");
    for (name, value) in headers {
        request = request.header(name, value);
    }
    request.body(Body::empty()).expect("request")
}

pub(super) fn authorization_header(value: &str) -> (HeaderName, HeaderValue) {
    (
        header::AUTHORIZATION,
        HeaderValue::from_str(value).expect("header value"),
    )
}

pub(super) fn bearer(token: &str) -> Headers {
    vec![authorization_header(&format!("Bearer {token}"))]
}

/// The answers and, per case, the checks its refusal counted.
#[derive(Default)]
struct Run {
    answers: BTreeMap<&'static str, Value>,
    counted: BTreeMap<&'static str, BTreeMap<&'static str, u64>>,
}

impl Run {
    /// Sends one request to a server that has served nothing else, so the
    /// counter holds this request's refusal alone.
    async fn observe(
        &mut self,
        name: &'static str,
        (app, server): &(Router, Arc<ResourceServer>),
        headers: Headers,
    ) {
        let mut answer = summarise(
            app.clone()
                .oneshot(request(headers))
                .await
                .expect("response"),
        )
        .await;
        settle_retry_after(&mut answer);
        self.record(name, server, answer);
    }

    fn record(&mut self, name: &'static str, server: &ResourceServer, answer: Value) {
        let counted = FailedCheck::shared()
            .filter_map(|check| {
                let count = server
                    .refusal_recorder()
                    .counter()
                    .get(&[check.as_str()])
                    .expect("every check is a declared series");
                (count > 0).then_some((check.as_str(), count))
            })
            .collect();
        self.answers.insert(name, answer);
        self.counted.insert(name, counted);
    }
}

/// The limiter holds one request per minute, so the delay it advertises is
/// the minute less however long the fixture took between its two requests,
/// rounded up. Any delay from one to sixty seconds is recorded as sixty so a
/// slow runner does not change the frozen answer.
fn settle_retry_after(answer: &mut Value) {
    let Some(header) = answer["headers"].get_mut("retry-after") else {
        return;
    };
    let seconds: u64 = header
        .as_str()
        .and_then(|text| text.parse().ok())
        .expect("retry-after is whole seconds");
    assert!((1..=60).contains(&seconds), "retry-after {seconds}");
    *header = Value::from("60");
}

/// One name per refusal the edge can answer, with the answer it gives.
async fn drive(posture: Posture) -> Run {
    let auth = TestIssuer::new();
    let fresh = || application(Arc::clone(&auth.fetcher), 100, posture);
    let issue = |client: &str, audience: &str, scope: &str, exp: i64| {
        auth.issue_access_token(client, "citizen-a", audience, scope, exp)
    };
    let mut run = Run::default();

    run.observe("no-authorization-header", &fresh(), vec![])
        .await;
    run.observe(
        "non-bearer-scheme",
        &fresh(),
        vec![authorization_header("Basic abc")],
    )
    .await;
    run.observe(
        "bearer-without-token",
        &fresh(),
        vec![authorization_header("Bearer")],
    )
    .await;
    run.observe(
        "bearer-with-two-spaces",
        &fresh(),
        vec![authorization_header("Bearer  a")],
    )
    .await;
    run.observe(
        "repeated-authorization-header",
        &fresh(),
        vec![
            authorization_header("Bearer a"),
            authorization_header("Bearer b"),
        ],
    )
    .await;
    run.observe(
        "unreadable-authorization-header",
        &fresh(),
        vec![(
            header::AUTHORIZATION,
            HeaderValue::from_bytes(b"Bearer \xff").expect("opaque header"),
        )],
    )
    .await;
    run.observe("not-a-jwt", &fresh(), bearer("not-a-compact-token"))
        .await;
    run.observe(
        "wrong-audience",
        &fresh(),
        bearer(&issue(CLIENT, "urn:elsewhere", SCOPE, now() + 300)),
    )
    .await;
    run.observe(
        "client-not-allowed",
        &fresh(),
        bearer(&issue("another-host", RESOURCE, SCOPE, now() + 300)),
    )
    .await;
    run.observe(
        "empty-subject",
        &fresh(),
        bearer(&auth.issue_access_token(CLIENT, "", RESOURCE, SCOPE, now() + 300)),
    )
    .await;
    run.observe(
        "expired",
        &fresh(),
        bearer(&issue(CLIENT, RESOURCE, SCOPE, now() - 120)),
    )
    .await;
    run.observe(
        "scope-missing",
        &fresh(),
        bearer(&issue(CLIENT, RESOURCE, "other:read", now() + 300)),
    )
    .await;
    run.observe(
        "actor-kind-malformed",
        &fresh(),
        bearer(&auth.issue(json!({"registry_actor_kind": "not-a-kind"}))),
    )
    .await;
    if posture == Posture::Production {
        run.observe(
            "development-marked-token",
            &fresh(),
            bearer(&auth.issue(json!({registry_platform_oidc::POSTURE_CLAIM: "development"}))),
        )
        .await;
    }

    let (app, server) = fresh();
    let response = app
        .clone()
        .oneshot(
            Request::post("/mcp")
                .header(header::HOST, "attacker.example.test")
                .body(Body::empty())
                .expect("request"),
        )
        .await
        .expect("response");
    run.record("host-not-admitted", &server, summarise(response).await);
    run.observe(
        "origin-present",
        &fresh(),
        vec![(
            header::ORIGIN,
            HeaderValue::from_static("https://elsewhere.example.test"),
        )],
    )
    .await;

    let token = issue(CLIENT, RESOURCE, SCOPE, now() + 300);
    let limited = application(Arc::clone(&auth.fetcher), 1, posture);
    let first = limited
        .0
        .clone()
        .oneshot(request(bearer(&token)))
        .await
        .expect("response");
    assert_ne!(first.status(), StatusCode::TOO_MANY_REQUESTS);
    run.observe("rate-limited", &limited, bearer(&token)).await;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let closed = format!(
        "http://{}/jwks.json",
        listener.local_addr().expect("address")
    );
    drop(listener);
    let unreachable_fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        closed,
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    run.observe(
        "key-set-unreachable",
        &application(unreachable_fetcher, 100, posture),
        bearer(&token),
    )
    .await;
    run
}

async fn summarise(response: axum::response::Response) -> Value {
    let status = response.status();
    let mut readable = BTreeMap::new();
    for name in [
        header::CONTENT_TYPE,
        header::CACHE_CONTROL,
        header::WWW_AUTHENTICATE,
        header::RETRY_AFTER,
    ] {
        if let Some(value) = response.headers().get(&name) {
            readable.insert(
                name.as_str().to_owned(),
                value.to_str().expect("ASCII header").to_owned(),
            );
        }
    }
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let body: Value = serde_json::from_slice(&bytes).expect("a problem document");
    json!({"status": status.as_u16(), "headers": readable, "body": body})
}

#[tokio::test(flavor = "current_thread")]
async fn every_refusal_answers_exactly_as_the_golden_file_records() {
    let answers =
        serde_json::to_value(drive(Posture::Production).await.answers).expect("answers serialize");
    if std::env::var_os("REGISTRY_MCP_EDGE_WRITE_GOLDEN").is_some() {
        let mut text = serde_json::to_string_pretty(&answers).expect("golden text");
        text.push('\n');
        std::fs::write(GOLDEN_PATH, text).expect("the golden file is written");
    }
    let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file is JSON");
    assert_eq!(answers, golden);
}

#[tokio::test(flavor = "current_thread")]
async fn every_development_refusal_names_its_failed_check() {
    let golden: Value = serde_json::from_str(GOLDEN).expect("the golden file is JSON");
    let run = drive(Posture::Development).await;
    let development_cases: Vec<(&str, &str)> = COUNTED
        .into_iter()
        .filter(|(name, _)| *name != "development-marked-token")
        .collect();
    assert_eq!(run.answers.len(), development_cases.len());
    for (name, check) in development_cases {
        let mut answer = run.answers[name].clone();
        let failed_check = answer["body"]
            .as_object_mut()
            .expect("problem object")
            .remove("failedCheck");
        assert_eq!(
            failed_check,
            Some(Value::from(check)),
            "development refusal {name} must carry failedCheck={check}"
        );
        assert_eq!(
            answer, golden[name],
            "development refusal {name} differs outside failedCheck"
        );
    }

    // Delegation refusal also carries failedCheck="delegation" in development.
    let auth = TestIssuer::new();
    let delegated = auth.issue(json!({ "act": { "sub": "delegate" } }));
    let (app, server) = application(Arc::clone(&auth.fetcher), 100, Posture::Development);
    let answer = summarise(
        app.oneshot(request(bearer(&delegated)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(answer["status"], 401);
    assert_eq!(answer["body"]["code"], "invalid-token");
    assert_eq!(answer["body"]["failedCheck"], "delegation");
    assert_eq!(
        server
            .refusal_recorder()
            .counter()
            .get(&["delegation"])
            .expect("delegation series"),
        1
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_token_naming_its_assertion_authority_is_refused() {
    let auth = TestIssuer::new();
    let exchanged = auth.issue(json!({
        registry_platform_oidc::ASSERTION_ISSUER_CLAIM: "https://people.example.test"
    }));
    for posture in [Posture::Production, Posture::Development] {
        let (app, server) = application(Arc::clone(&auth.fetcher), 100, posture);
        let answer = summarise(
            app.oneshot(request(bearer(&exchanged)))
                .await
                .expect("response"),
        )
        .await;
        assert_eq!(answer["status"], 401);
        assert_eq!(answer["body"]["code"], "invalid-token");
        // The remedy stays in the operator's log.
        assert!(!answer.to_string().contains("assertionIssuers"), "{answer}");
        assert_eq!(
            server
                .refusal_recorder()
                .counter()
                .get(&["token-assertion-issuer"])
                .expect("assertion issuer series"),
            1
        );
    }
}

/// The check each refusal counts, one request each.
const COUNTED: [(&str, &str); 18] = [
    ("no-authorization-header", "credential-missing"),
    ("non-bearer-scheme", "credential-missing"),
    ("bearer-without-token", "credential-malformed"),
    ("bearer-with-two-spaces", "credential-malformed"),
    ("repeated-authorization-header", "credential-malformed"),
    ("unreadable-authorization-header", "credential-malformed"),
    ("not-a-jwt", "credential-malformed"),
    ("wrong-audience", "token-audience"),
    ("client-not-allowed", "token-client"),
    ("empty-subject", "token-claims"),
    ("expired", "token-time"),
    ("scope-missing", "scope"),
    ("actor-kind-malformed", "actor-kind"),
    ("development-marked-token", "task-grant-claims"),
    ("host-not-admitted", "host-origin"),
    ("origin-present", "host-origin"),
    ("rate-limited", "rate-limit"),
    ("key-set-unreachable", "key-source-unavailable"),
];

#[tokio::test(flavor = "current_thread")]
async fn each_refusal_counts_once_under_its_check() {
    let run = drive(Posture::Production).await;
    assert_eq!(run.counted.len(), COUNTED.len());
    for (name, check) in COUNTED {
        assert_eq!(run.counted[name], BTreeMap::from([(check, 1)]), "{name}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn a_refused_host_writes_one_line_with_its_check() {
    use registry_platform_testing::CapturedDiagnosticLogs;
    use tracing::instrument::WithSubscriber;

    let logs = CapturedDiagnosticLogs::default();
    let auth = TestIssuer::new();
    let (app, _) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);
    let response = app
        .oneshot(
            Request::post("/mcp")
                .header(header::HOST, "attacker.example.test")
                .body(Body::empty())
                .expect("request"),
        )
        .with_subscriber(logs.subscriber())
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("request refused"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].contains("\"failed_check\":\"host-origin\""),
        "{text}"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn a_refusal_writes_one_line_with_its_check_and_no_caller_value() {
    use registry_platform_testing::CapturedDiagnosticLogs;
    use tracing::instrument::WithSubscriber;

    let logs = CapturedDiagnosticLogs::default();
    let auth = TestIssuer::new();
    let token = auth.issue_access_token(
        CLIENT,
        "citizen-canary",
        RESOURCE,
        "other:read",
        now() + 300,
    );
    let (app, _) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);
    let response = app
        .oneshot(request(bearer(&token)))
        .with_subscriber(logs.subscriber())
        .await
        .expect("response");
    assert_eq!(response.status(), StatusCode::FORBIDDEN);
    let text = logs.text();
    let lines: Vec<&str> = text
        .lines()
        .filter(|line| line.contains("request refused"))
        .collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(lines[0].contains("\"failed_check\":\"scope\""), "{text}");
    // The line names what the operator declared, never the token's scopes.
    assert!(lines[0].contains("\"scope_claim\":\"scope\""), "{text}");
    assert!(
        lines[0].contains(&format!("\"required_scope\":\"{SCOPE}\"")),
        "{text}"
    );
    for canary in [token.as_str(), "citizen-canary", CLIENT, "other:read"] {
        assert!(!text.contains(canary), "{canary} reached the log: {text}");
    }
}

#[tokio::test(flavor = "current_thread")]
async fn the_admit_fault_line_is_due_once_per_window() {
    let auth = TestIssuer::new();
    let (_, server) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);
    let start = std::time::Instant::now();
    assert_eq!(server.admit_fault_due(start), Some(0));
    assert_eq!(
        server.admit_fault_due(start + Duration::from_secs(30)),
        None
    );
    assert_eq!(
        server.admit_fault_due(start + Duration::from_secs(59)),
        None
    );
    assert_eq!(
        server.admit_fault_due(start + Duration::from_secs(61)),
        Some(2)
    );
    assert_eq!(
        server.admit_fault_due(start + Duration::from_secs(130)),
        Some(0)
    );
}

#[test]
fn a_retry_after_from_one_to_sixty_seconds_is_frozen_as_sixty() {
    for seconds in ["1", "59", "60"] {
        let mut answer = json!({"headers": {"retry-after": seconds}});
        settle_retry_after(&mut answer);
        assert_eq!(answer["headers"]["retry-after"], "60");
    }
    let mut none = json!({"headers": {}});
    settle_retry_after(&mut none);
    assert_eq!(none, json!({"headers": {}}));
}

#[test]
#[should_panic(expected = "retry-after 61")]
fn a_retry_after_beyond_the_refill_period_is_refused() {
    settle_retry_after(&mut json!({"headers": {"retry-after": "61"}}));
}

#[test]
fn production_constructor_refuses_development_resource_server_options() {
    use crate::ResourceServerError;
    use registry_platform_config::Posture;
    let production_issuer = ResourceServerIssuerOptions {
        id: "main".to_owned(),
        issuer: "https://issuer.example.test".to_owned(),
        audience: RESOURCE.to_owned(),
        allow_insecure_http: false,
        access_token_type: AccessTokenType::AtJwt,
        algorithms: vec![AccessTokenAlgorithm::EdDSA],
        allowed_clients: vec![CLIENT.to_owned()],
        scope_claim: "scope".to_owned(),
        maximum_token_lifetime: Duration::from_secs(300),
        declared_kinds: DeclaredKinds::None,
    };
    let production = ResourceServerOptions {
        resource: RESOURCE.to_owned(),
        issuers: vec![production_issuer.clone()],
        required_scopes: vec![SCOPE.to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    let http_resource = ResourceServerOptions {
        resource: "http://localhost/mcp".to_owned(),
        ..production.clone()
    };
    let http_issuer = ResourceServerOptions {
        issuers: vec![ResourceServerIssuerOptions {
            issuer: "http://localhost".to_owned(),
            ..production_issuer.clone()
        }],
        ..production.clone()
    };
    let insecure_opt_in = ResourceServerOptions {
        issuers: vec![ResourceServerIssuerOptions {
            allow_insecure_http: true,
            ..production_issuer
        }],
        ..production
    };
    let bucket = TokenBucketOptions {
        requests_per_minute: 1,
        burst: 1,
    };
    for (options, expected) in [
        (http_resource, ResourceServerError::Resource),
        (http_issuer, ResourceServerError::Issuer),
        (insecure_opt_in, ResourceServerError::Issuer),
    ] {
        for posture in [Posture::Production, Posture::Development] {
            let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
                "https://issuer.example.test/jwks".to_owned(),
                JwksFetcherConfig::defaults(),
                FetchUrlPolicy::https_or_loopback(),
            ));
            let profile =
                AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).unwrap();
            let result = ResourceServer::new_with_posture(
                &options,
                vec![issuer_entry(&options.issuers[0], fetcher)],
                profile.key_hasher(),
                RateLimitOptions {
                    per_principal: bucket,
                    per_client: bucket,
                },
                posture,
            );
            if posture == Posture::Production {
                assert_eq!(result.err(), Some(expected));
            } else {
                assert!(result.is_ok());
            }
        }
        // The constructors that name no posture are the production ones.
        assert_eq!(options.validate(), Err(expected));
        let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
            "https://issuer.example.test/jwks".to_owned(),
            JwksFetcherConfig::defaults(),
            FetchUrlPolicy::https_or_loopback(),
        ));
        let profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).unwrap();
        let result = ResourceServer::new(
            &options,
            vec![issuer_entry(&options.issuers[0], fetcher)],
            profile.key_hasher(),
            RateLimitOptions {
                per_principal: bucket,
                per_client: bucket,
            },
        );
        assert_eq!(result.err(), Some(expected));
    }
}

#[test]
fn resource_server_refuses_mismatched_or_missing_issuer_entries() {
    use crate::ResourceServerError;
    use registry_platform_oidc::{IssuerEntry, TokenVerifier, TokenVerifierConfig};

    let main_issuer = ResourceServerIssuerOptions {
        id: "main".to_owned(),
        issuer: "https://issuer.example.test".to_owned(),
        audience: RESOURCE.to_owned(),
        allow_insecure_http: false,
        access_token_type: AccessTokenType::AtJwt,
        algorithms: vec![AccessTokenAlgorithm::EdDSA],
        allowed_clients: vec![CLIENT.to_owned()],
        scope_claim: "scope".to_owned(),
        maximum_token_lifetime: Duration::from_secs(300),
        declared_kinds: DeclaredKinds::None,
    };
    let options = ResourceServerOptions {
        resource: RESOURCE.to_owned(),
        issuers: vec![main_issuer.clone()],
        required_scopes: vec![SCOPE.to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    let fetcher = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        "https://issuer.example.test/jwks".to_owned(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let profile = AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).unwrap();
    let limits = RateLimitOptions {
        per_principal: TokenBucketOptions {
            requests_per_minute: 1,
            burst: 1,
        },
        per_client: TokenBucketOptions {
            requests_per_minute: 1,
            burst: 1,
        },
    };

    // An IssuerEntry configured for a development HTTP issuer and unrestricted clients is refused.
    let mismatched_verifier = TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            "http://127.0.0.1:8080",
            vec![RESOURCE.to_owned()],
            vec![AccessTokenAlgorithm::EdDSA.to_jsonwebtoken()],
            registry_platform_oidc::access_token_types(AccessTokenType::AtJwt),
        )
        .with_max_token_lifetime(Some(Duration::from_secs(300))),
        Arc::clone(&fetcher),
    );
    let result = ResourceServer::new(
        &options,
        vec![IssuerEntry::new(
            "main",
            mismatched_verifier,
            DeclaredKinds::None,
        )],
        profile.key_hasher(),
        limits,
    );
    assert_eq!(result.err(), Some(ResourceServerError::Options));

    // A wider allowed_clients list on the verifier than in options is refused.
    let unrestricted_verifier = TokenVerifier::new(
        TokenVerifierConfig::access_token_profile(
            "https://issuer.example.test",
            vec![RESOURCE.to_owned()],
            vec![AccessTokenAlgorithm::EdDSA.to_jsonwebtoken()],
            registry_platform_oidc::access_token_types(AccessTokenType::AtJwt),
        )
        .with_max_token_lifetime(Some(Duration::from_secs(300))),
        Arc::clone(&fetcher),
    );
    let result = ResourceServer::new(
        &options,
        vec![IssuerEntry::new(
            "main",
            unrestricted_verifier,
            DeclaredKinds::None,
        )],
        profile.key_hasher(),
        limits,
    );
    assert_eq!(result.err(), Some(ResourceServerError::Options));

    // Dropping a declared issuer entry is refused.
    let partner_issuer = ResourceServerIssuerOptions {
        id: "partner".to_owned(),
        issuer: "https://partner.example.test".to_owned(),
        ..main_issuer.clone()
    };
    let two_issuers = ResourceServerOptions {
        issuers: vec![main_issuer.clone(), partner_issuer],
        ..options
    };
    let result = ResourceServer::new(
        &two_issuers,
        vec![issuer_entry(&main_issuer, fetcher)],
        profile.key_hasher(),
        limits,
    );
    assert_eq!(result.err(), Some(ResourceServerError::Options));
}

#[test]
fn validate_options_refuses_duplicate_ids_reserved_scope_claims_and_jwt_client_audience() {
    use crate::ResourceServerError;

    let base_issuer = ResourceServerIssuerOptions {
        id: "main".to_owned(),
        issuer: "https://issuer-a.example.test".to_owned(),
        audience: RESOURCE.to_owned(),
        allow_insecure_http: false,
        access_token_type: AccessTokenType::AtJwt,
        algorithms: vec![AccessTokenAlgorithm::EdDSA],
        allowed_clients: vec![CLIENT.to_owned()],
        scope_claim: "scope".to_owned(),
        maximum_token_lifetime: Duration::from_secs(300),
        declared_kinds: DeclaredKinds::None,
    };
    let base = ResourceServerOptions {
        resource: RESOURCE.to_owned(),
        issuers: vec![base_issuer.clone()],
        required_scopes: vec![SCOPE.to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    assert_eq!(base.validate(), Ok(()));

    let duplicate_id = ResourceServerOptions {
        issuers: vec![
            base_issuer.clone(),
            ResourceServerIssuerOptions {
                issuer: "https://issuer-b.example.test".to_owned(),
                scope_claim: "scp".to_owned(),
                ..base_issuer.clone()
            },
        ],
        ..base.clone()
    };
    assert_eq!(duplicate_id.validate(), Err(ResourceServerError::Options));

    for reserved in ["sub", "client_id", "azp", "aud"] {
        let with_reserved = ResourceServerOptions {
            issuers: vec![ResourceServerIssuerOptions {
                scope_claim: reserved.to_owned(),
                ..base_issuer.clone()
            }],
            ..base.clone()
        };
        assert_eq!(
            with_reserved.validate(),
            Err(ResourceServerError::Options),
            "{reserved}"
        );
    }

    let jwt_client_as_audience = ResourceServerOptions {
        issuers: vec![ResourceServerIssuerOptions {
            access_token_type: AccessTokenType::Jwt,
            allowed_clients: vec![RESOURCE.to_owned()],
            ..base_issuer
        }],
        ..base
    };
    assert_eq!(
        jwt_client_as_audience.validate(),
        Err(ResourceServerError::Options)
    );
}

#[tokio::test]
async fn production_refuses_development_marked_tokens() {
    use registry_platform_config::Posture;
    let key = registry_platform_testing::access_token_test_key(
        AccessTokenAlgorithm::ES256.to_jsonwebtoken(),
    );
    let jwks = registry_platform_oidc::parse_static_jwks(
        registry_platform_testing::jwks_from_private_jwk(&key)
            .to_string()
            .as_bytes(),
    )
    .unwrap();
    let https_issuer = "https://issuer.example.test";
    let https_options = ResourceServerOptions {
        resource: RESOURCE.to_owned(),
        issuers: vec![ResourceServerIssuerOptions {
            id: "main".to_owned(),
            issuer: https_issuer.to_owned(),
            audience: RESOURCE.to_owned(),
            allow_insecure_http: false,
            algorithms: vec![AccessTokenAlgorithm::ES256],
            allowed_clients: vec![CLIENT.to_owned()],
            scope_claim: "scope".to_owned(),
            maximum_token_lifetime: Duration::from_secs(300),
            access_token_type: AccessTokenType::AtJwt,
            declared_kinds: DeclaredKinds::None,
        }],
        required_scopes: vec![SCOPE.to_owned()],
        resource_name: "Test".to_owned(),
        principal_audit_namespace: "test-principal-v1".to_owned(),
        client_audit_namespace: "test-client-v1".to_owned(),
    };
    let sign = |extra: serde_json::Value| {
        let mut claims = json!({
            "iss": https_issuer,
            "aud": RESOURCE,
            "sub": "citizen-1",
            "client_id": CLIENT,
            "scope": SCOPE,
            "iat": now(),
            "exp": now() + 300,
        });
        claims
            .as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let kid = key.kid.as_deref().unwrap();
        registry_platform_testing::sign_compact_jwt_with_key(&key, "at+jwt", kid, claims)
    };
    let plain_https = sign(json!({}));
    let marked_https = sign(json!({"registry_posture": "development"}));
    for (posture, expected_unauth) in [(Posture::Production, true), (Posture::Development, false)] {
        let fetcher = Arc::new(JwksFetcher::new_static(
            jwks.clone(),
            JwksFetcherConfig::defaults(),
        ));
        let profile =
            AuditProfile::production_from_secret_bytes(Zeroizing::new(vec![8; 32])).unwrap();
        let bucket = TokenBucketOptions {
            requests_per_minute: 10,
            burst: 10,
        };
        let server = Arc::new(
            ResourceServer::new_with_posture(
                &https_options,
                vec![issuer_entry(&https_options.issuers[0], fetcher)],
                profile.key_hasher(),
                RateLimitOptions {
                    per_principal: bucket,
                    per_client: bucket,
                },
                posture,
            )
            .expect("resource server"),
        );
        let app = router(
            gateway_core(),
            server,
            &ServerOptions {
                resource: Url::parse(RESOURCE).unwrap(),
                maximum_request_bytes: 4096,
                hsts: false,
                posture: registry_platform_config::PostureReport::new(
                    registry_platform_config::DeclaredPosture {
                        posture,
                        source: registry_platform_config::PostureSource::Flag,
                    },
                ),
            },
        );
        let plain_response = app
            .clone()
            .oneshot(request(bearer(&plain_https)))
            .await
            .expect("plain response");
        assert_ne!(plain_response.status(), StatusCode::UNAUTHORIZED);
        let response = app
            .oneshot(request(bearer(&marked_https)))
            .await
            .expect("response");
        if expected_unauth {
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        } else {
            assert_ne!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }
}

#[test]
fn every_failed_check_maps_through_refusal_class() {
    use registry_platform_authcommon::RefusalClass;
    for check in FailedCheck::ALL {
        let status = super::refusal_status_for_check(check);
        let expected = if check == FailedCheck::HostOrigin {
            StatusCode::FORBIDDEN
        } else {
            match check.class() {
                RefusalClass::Credential => StatusCode::UNAUTHORIZED,
                RefusalClass::Admission => StatusCode::FORBIDDEN,
                RefusalClass::Unavailable => {
                    if check == FailedCheck::RateLimit {
                        StatusCode::TOO_MANY_REQUESTS
                    } else {
                        StatusCode::SERVICE_UNAVAILABLE
                    }
                }
            }
        };
        assert_eq!(status, expected, "{check:?}");
    }
}

#[test]
fn config_refused_key_sources_map_to_key_source_503() {
    use registry_platform_oidc::{CallerRefusal, OidcEndpoint, OidcError, StaticJwksError};

    let issuer = TestIssuer::new();
    let (_, resource_server) = application(Arc::clone(&issuer.fetcher), 10, Posture::Production);
    for error in [
        OidcError::StaticKeySet(StaticJwksError::Empty),
        OidcError::ConflictingEndpointConfiguration,
        OidcError::InsecureHttpRequiresOptIn,
        OidcError::EndpointRefused {
            endpoint: OidcEndpoint::Issuer,
            remedy: "review the issuer endpoint",
        },
        OidcError::HttpStatus(503),
    ] {
        let refusal = super::caller_refusal(CallerRefusal {
            error,
            remedy: None,
        });
        assert_eq!(refusal, super::Refusal::KeySource);
        let response = resource_server.refuse(refusal);
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().get(header::WWW_AUTHENTICATE).is_none());
    }

    let dev = super::caller_refusal(CallerRefusal {
        error: OidcError::DevelopmentAssertion,
        remedy: None,
    });
    assert_eq!(dev, super::Refusal::DevelopmentAssertion);
    let response = resource_server.refuse(dev);
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get(header::WWW_AUTHENTICATE).is_some());
}

#[tokio::test(flavor = "current_thread")]
async fn development_assertion_precedes_actor_kind_refusal() {
    let auth = TestIssuer::new();
    let (app, server) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);
    // A development-marked token that also carries a malformed actor kind must
    // be refused with 401 `platform.task-grant.development-assertion` and count
    // under `task-grant-claims`, never 403 `actor-kind`.
    let token = auth.issue(json!({
        "registry_actor_kind": "not-a-kind",
        registry_platform_oidc::POSTURE_CLAIM: "development",
    }));
    let answer = summarise(
        app.oneshot(request(bearer(&token)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(answer["status"], 401, "{answer}");
    assert_eq!(
        answer["body"]["code"],
        registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
    );
    assert!(answer["body"].get("failedCheck").is_none(), "{answer}");
    assert_eq!(
        server
            .refusal_recorder()
            .counter()
            .get(&["task-grant-claims"]),
        Some(1)
    );
    assert_eq!(
        server.refusal_recorder().counter().get(&["actor-kind"]),
        Some(0)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn development_assertion_precedes_unlisted_client_refusal() {
    let auth = TestIssuer::new();
    let (prod_app, prod_server) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);

    // Combined signed fault at the listed-client boundary: a valid signed
    // development-marked token naming an unlisted client must produce 401
    // `platform.task-grant.development-assertion` + Bearer challenge and count
    // under `task-grant-claims`, not 403 `token-client`.
    let marked_unlisted = auth.issue(json!({
        "client_id": "unlisted-client",
        registry_platform_oidc::POSTURE_CLAIM: "development",
    }));
    let answer = summarise(
        prod_app
            .clone()
            .oneshot(request(bearer(&marked_unlisted)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(answer["status"], 401, "{answer}");
    assert_eq!(
        answer["body"]["code"],
        registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
    );
    assert!(
        answer["headers"]["www-authenticate"]
            .as_str()
            .is_some_and(|value| value.starts_with("Bearer ")),
        "{answer}"
    );
    assert!(answer["body"].get("failedCheck").is_none(), "{answer}");
    assert_eq!(
        prod_server
            .refusal_recorder()
            .counter()
            .get(&["task-grant-claims"]),
        Some(1)
    );
    assert_eq!(
        prod_server
            .refusal_recorder()
            .counter()
            .get(&["token-client"]),
        Some(0)
    );

    // An unmarked token with the same unlisted client still hits ordinary
    // client admission (403 `token-client`).
    let unmarked_unlisted = auth.issue(json!({
        "client_id": "unlisted-client",
    }));
    let client_answer = summarise(
        prod_app
            .clone()
            .oneshot(request(bearer(&unmarked_unlisted)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(client_answer["status"], 403, "{client_answer}");
    assert!(
        client_answer["headers"].get("www-authenticate").is_none(),
        "{client_answer}"
    );
    assert_eq!(
        prod_server
            .refusal_recorder()
            .counter()
            .get(&["token-client"]),
        Some(1)
    );

    // A signed marked token failing audience still fails the verified audience
    // check before recognizing the development mark.
    let marked_wrong_aud = auth.issue(json!({
        "aud": "https://other-resource.example.test",
        "client_id": "unlisted-client",
        registry_platform_oidc::POSTURE_CLAIM: "development",
    }));
    let aud_answer = summarise(
        prod_app
            .oneshot(request(bearer(&marked_wrong_aud)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(aud_answer["status"], 401, "{aud_answer}");
    assert_ne!(
        aud_answer["body"]["code"],
        registry_platform_oidc::DEVELOPMENT_ASSERTION_CODE
    );
    assert_eq!(
        prod_server
            .refusal_recorder()
            .counter()
            .get(&["token-audience"]),
        Some(1)
    );

    // In Development posture, the marked unlisted-client token is not refused
    // for posture and still hits ordinary client admission (403 `token-client`).
    let (dev_app, dev_server) = application(Arc::clone(&auth.fetcher), 100, Posture::Development);
    let dev_answer = summarise(
        dev_app
            .oneshot(request(bearer(&marked_unlisted)))
            .await
            .expect("response"),
    )
    .await;
    assert_eq!(dev_answer["status"], 403, "{dev_answer}");
    assert_eq!(dev_answer["body"]["failedCheck"], "token-client");
    assert_eq!(
        dev_server
            .refusal_recorder()
            .counter()
            .get(&["token-client"]),
        Some(1)
    );
    assert_eq!(
        dev_server
            .refusal_recorder()
            .counter()
            .get(&["task-grant-claims"]),
        Some(0)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn production_refusal_logging_bounds_lines_and_excludes_caller_canaries() {
    use std::sync::{Arc as StdArc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;

    #[derive(Clone, Default)]
    struct Buffer(StdArc<Mutex<Vec<u8>>>);

    struct Guard(StdArc<Mutex<Vec<u8>>>);

    impl io::Write for Guard {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = Guard;

        fn make_writer(&'a self) -> Self::Writer {
            Guard(StdArc::clone(&self.0))
        }
    }

    let auth = TestIssuer::new();
    let (app, server) = application(Arc::clone(&auth.fetcher), 100, Posture::Production);
    let canary_client = "canary-client-id-4e2b";
    let canary_subject = "canary-subject-9f0a";
    let token = auth.issue(json!({
        "client_id": canary_client,
        "sub": canary_subject,
    }));

    let buffer = Buffer::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(buffer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    let _guard = tracing::subscriber::set_default(subscriber);

    for _ in 0..20 {
        let response = app
            .clone()
            .oneshot(request(bearer(&token)))
            .await
            .expect("response");
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    let output = String::from_utf8(buffer.0.lock().unwrap().clone()).expect("utf8");
    let refusal_lines: Vec<&str> = output
        .lines()
        .filter(|line| line.contains("request refused"))
        .collect();
    assert_eq!(refusal_lines.len(), 5, "{output}");
    assert!(refusal_lines.iter().all(|line| {
        line.contains("decision=\"refused\"")
            && line.contains("failed_check=\"token-client\"")
            && line.contains("suppressed=0")
    }));
    for canary in [canary_client, canary_subject, token.as_str()] {
        assert!(
            !output.contains(canary),
            "production refusal log must never emit caller value {canary:?}: {output}"
        );
    }
    assert_eq!(
        server.refusal_recorder().counter().get(&["token-client"]),
        Some(20)
    );
}

#[tokio::test(flavor = "current_thread")]
async fn bearer_parse_errors_project_exhaustively_to_mcp_challenges() {
    use registry_platform_authcommon::{BearerChallengeClass, BearerParseError};

    let issuer = TestIssuer::new();
    let (_, resource_server) = application(Arc::clone(&issuer.fetcher), 10, Posture::Production);

    let cases = [
        (
            "Basic abc",
            BearerParseError::InvalidScheme,
            BearerChallengeClass::BearerRequired,
            super::Refusal::Missing(FailedCheck::CredentialMissing),
            "unauthorized",
            "Bearer resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
        (
            "Bearer",
            BearerParseError::Malformed,
            BearerChallengeClass::BearerRequired,
            super::Refusal::Missing(FailedCheck::CredentialMalformed),
            "unauthorized",
            "Bearer resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
        (
            "Bearer  a",
            BearerParseError::InvalidSeparator,
            BearerChallengeClass::InvalidToken,
            super::Refusal::invalid_token(FailedCheck::CredentialMalformed),
            "invalid-token",
            "Bearer error=\"invalid_token\", resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
        (
            "Bearer ",
            BearerParseError::EmptyToken,
            BearerChallengeClass::InvalidToken,
            super::Refusal::invalid_token(FailedCheck::CredentialMalformed),
            "invalid-token",
            "Bearer error=\"invalid_token\", resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
        (
            "Bearer a b",
            BearerParseError::TokenContainsWhitespace,
            BearerChallengeClass::InvalidToken,
            super::Refusal::invalid_token(FailedCheck::CredentialMalformed),
            "invalid-token",
            "Bearer error=\"invalid_token\", resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
        (
            "Bearer a,b",
            BearerParseError::TokenContainsComma,
            BearerChallengeClass::InvalidToken,
            super::Refusal::invalid_token(FailedCheck::CredentialMalformed),
            "invalid-token",
            "Bearer error=\"invalid_token\", resource_metadata=\"https://gateway.example.test/.well-known/oauth-protected-resource/mcp\"",
        ),
    ];

    for (raw_header, error, expected_class, expected_refusal, expected_code, expected_challenge) in
        cases
    {
        assert_eq!(
            registry_platform_authcommon::parse_bearer_token(raw_header),
            Err(error),
            "{raw_header:?}"
        );
        assert_eq!(error.challenge_class(), expected_class, "{error:?}");
        let refusal = super::bearer_parse_refusal(error);
        assert_eq!(refusal, expected_refusal, "{error:?}");

        let mut headers = axum::http::HeaderMap::new();
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(raw_header).expect("header value"),
        );
        assert_eq!(
            super::bearer_token(&headers),
            Err(expected_refusal),
            "{raw_header:?}"
        );

        let answer = summarise(resource_server.refuse(refusal)).await;
        assert_eq!(answer["status"], 401, "{error:?}: {answer}");
        assert_eq!(answer["body"]["code"], expected_code, "{error:?}: {answer}");
        assert_eq!(
            answer["headers"]["www-authenticate"], expected_challenge,
            "{error:?}: {answer}"
        );
    }
}
