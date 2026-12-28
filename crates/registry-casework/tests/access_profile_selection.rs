// SPDX-License-Identifier: Apache-2.0

//! HTTP access-profile selection by fit, explicit `accessProfile` query
//! parameter, 400 `access-profile.ambiguous`, default tie-breaker, issuer
//! `accessProfiles` scoping, and retired profile header refusal.

use std::sync::Arc;

use axum::body::Body;
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, WWW_AUTHENTICATE};
use axum::http::{Request, StatusCode};
use registry_casework::{
    router_with_recorder, CaseworkAuthenticator, CaseworkIssuerVerifier, CaseworkService,
    DatabaseConfig, HttpState, PostgresStore,
};
use registry_casework_core::CaseworkProject;
use registry_platform_authcommon::{FailedCheck, RefusalRecorder};
use registry_platform_config::{
    DeclaredPosture, Posture, PostureReport, PostureSource, SecretProvider, SecretResolver,
};
use registry_platform_httputil::FetchUrlPolicy;
use registry_platform_oidc::{DeclaredKinds, JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{oidc_verifier_config, MockIdp};
use serde_json::{json, Value};
use tower::ServiceExt as _;

const AUDIENCE: &str = "urn:test:casework-selection";
const PRINCIPAL: &str = "urn:test:person:selection";
const EXISTING_TASK_ID: &str = "00000000-0000-4000-8000-000000000011";
const MISSING_TASK_ID: &str = "00000000-0000-4000-8000-000000000099";

fn project_yaml(default_profile: Option<&str>) -> String {
    let default_line = |id: &str| {
        if default_profile == Some(id) {
            "    default: true\n"
        } else {
            ""
        }
    };
    format!(
        "apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project:
  id: selection-test
  version: \"1\"
accessProfiles:
  staff:
    principalClaim: sub
    requiredScopes: [casework:staff]
    actsAs: staff
{staff_default}  supervisor:
    principalClaim: sub
    requiredScopes: [casework:supervisor]
    actsAs: supervisor
{supervisor_default}  administrator:
    principalClaim: sub
    requiredScopes: [casework:admin]
    actsAs: administrator
{admin_default}  requester:
    principalClaim: sub
    requiredScopes: [casework:request]
    actsAs: requester
{requester_default}queues:
  decisions:
    label: Decisions
reviewPolicies:
  decision:
    version: \"1\"
    purpose: answer
    context: {{mode: submitted}}
    stages:
      - id: review
        queue: decisions
        decidingProfiles: [staff]
        requiredApprovals: 1
    outcomes:
      confirmed:
        label: Confirm
        settlement: answered
        reasonRequired: false
        publicReason: optional
      rejected:
        label: Return for correction
        settlement: answered
        reasonRequired: true
        publicReason: required
    retention:
      terminalRetentionDays: 30
      accountabilityRetentionDays: 90
    displaySchema:
      type: object
      additionalProperties: false
      properties:
        summary: {{type: string}}
trustedProducers:
  producer:
    profile: requester
    issuer: https://producer.example.test
    subject: producer-1
    sourceNamespaces: [standalone]
    reviewPolicies: [decision]
    retention:
      receiptRetentionDays: 30
",
        staff_default = default_line("staff"),
        supervisor_default = default_line("supervisor"),
        admin_default = default_line("administrator"),
        requester_default = default_line("requester"),
    )
}

fn unconnected_store(root: &std::path::Path) -> PostgresStore {
    use std::os::unix::fs::PermissionsExt as _;
    let root = std::fs::canonicalize(root).expect("canonical secret root");
    let secrets_dir = root.join("secrets");
    std::fs::create_dir(&secrets_dir).expect("secret directory");
    std::fs::set_permissions(&secrets_dir, std::fs::Permissions::from_mode(0o700))
        .expect("private secret directory");
    let file = secrets_dir.join("database-url");
    std::fs::write(&file, "postgresql://casework@127.0.0.1:9/casework").expect("database url");
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600))
        .expect("private database url");
    let secrets =
        SecretResolver::new([SecretProvider::File], &secrets_dir).expect("secret resolver");
    PostgresStore::connect_runtime(
        &DatabaseConfig {
            runtime_url_ref: "secret:file/database-url".to_owned(),
            migration_url_ref: "secret:file/database-url".to_owned(),
            ca_bundle_ref: None,
            transport: None,
        },
        &secrets,
        None,
    )
    .expect("unconnected runtime store")
}

fn build_app(
    idp: &MockIdp,
    root: &std::path::Path,
    project: CaseworkProject,
    recorder: Arc<RefusalRecorder>,
) -> axum::Router {
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = Arc::new(
        CaseworkAuthenticator::new(
            &project,
            vec![CaseworkIssuerVerifier {
                id: "main".to_owned(),
                verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()]),
                keys,
                declared: DeclaredKinds::None,
                access_profiles: None,
            }],
        )
        .expect("authenticator"),
    );
    let service =
        CaseworkService::new(unconnected_store(root), project.clone(), []).expect("service");
    router_with_recorder(
        HttpState {
            posture: PostureReport::new(DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            }),
            service,
            authenticator,
            project: Arc::new(project),
        },
        recorder,
    )
}

fn token(idp: &MockIdp, scope: &str, kind: &str) -> String {
    idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "scope": scope,
        "registry_actor_kind": kind,
    }))
}

async fn send(
    app: &axum::Router,
    method: &str,
    uri: &str,
    headers: &[(&str, String)],
) -> (StatusCode, axum::http::HeaderMap, Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    for (name, value) in headers {
        builder = builder.header(*name, value);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::empty()).expect("request"))
        .await
        .expect("response");
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
        .await
        .expect("body");
    let body: Value = serde_json::from_slice(&bytes).expect("JSON body");
    (status, headers, body)
}

fn total_refusals(recorder: &RefusalRecorder) -> u64 {
    FailedCheck::ALL
        .iter()
        .map(|check| recorder.counter().get(&[check.as_str()]).unwrap_or(0))
        .sum()
}

#[tokio::test]
async fn the_openapi_document_names_every_served_route() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let document: Value = serde_json::from_str(include_str!(
        "../../../products/casework/generated/registry-casework.openapi.json"
    ))
    .expect("OpenAPI document");
    registry_platform_testing::assert_routes_match_openapi(
        &build_app(&idp, root.path(), project, recorder),
        &document,
    );
}

#[tokio::test]
async fn an_ambiguous_route_answers_400_with_the_admitted_profile_ids() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:staff casework:supervisor", "human");

    let (status, headers, body) = send(
        &app,
        "GET",
        "/v1/review-tasks",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(headers[CONTENT_TYPE], "application/problem+json");
    assert_eq!(headers[CACHE_CONTROL], "no-store");
    assert_eq!(
        body["type"],
        "https://id.registrystack.org/problems/registry-casework/access-profile/ambiguous"
    );
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(body["status"], 400);
    assert_eq!(body["accessProfiles"], json!(["staff", "supervisor"]));
    assert!(body["traceId"].is_string());
    assert_eq!(
        total_refusals(&recorder),
        0,
        "ambiguity is not counted as an authority refusal"
    );
    idp.stop().await;
}

#[tokio::test]
async fn a_route_where_one_profile_admits_is_served_without_a_selector() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:staff", "human");

    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/casework",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["projectId"], "selection-test");
    assert_eq!(total_refusals(&recorder), 0);
    idp.stop().await;
}

#[tokio::test]
async fn the_default_profile_wins_when_it_is_among_several_that_admit() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project =
        CaseworkProject::from_slice(project_yaml(Some("staff")).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:staff casework:supervisor", "human");

    // On /v1/casework both staff and supervisor admit, and staff is default: true.
    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/casework",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["projectId"], "selection-test");
    assert_eq!(total_refusals(&recorder), 0);

    // When the default profile is NOT among the admitting profiles, ambiguity
    // still answers 400 with the admitting profiles only.
    let no_default_cred = token(&idp, "casework:supervisor casework:admin", "human");
    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/casework",
        &[("authorization", format!("Bearer {no_default_cred}"))],
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(
        body["accessProfiles"],
        json!(["administrator", "supervisor"])
    );
    idp.stop().await;
}

#[tokio::test]
async fn the_ambiguity_answer_names_only_profiles_the_token_admits() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    // Token carries scopes for staff and administrator only (not supervisor or requester).
    let cred = token(&idp, "casework:staff casework:admin", "human");

    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/casework",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["code"], "access-profile.ambiguous");
    assert_eq!(body["accessProfiles"], json!(["administrator", "staff"]));
    idp.stop().await;
}

// Early-boundary check: ambiguity is answered before any store lookup, so the
// response shape is identical for any two task IDs without touching Postgres.
// The seeded persisted existing-versus-missing proof (200 vs 404 with an
// explicit selector, identical 400 without one) lives in `review_http`.
#[tokio::test]
async fn the_ambiguity_answer_is_the_same_for_an_existing_and_a_missing_task() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:staff casework:supervisor", "human");

    let (status_a, headers_a, mut body_a) = send(
        &app,
        "GET",
        &format!("/v1/review-tasks/{EXISTING_TASK_ID}"),
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;
    let (status_b, headers_b, mut body_b) = send(
        &app,
        "GET",
        &format!("/v1/review-tasks/{MISSING_TASK_ID}"),
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status_a, StatusCode::BAD_REQUEST);
    assert_eq!(status_b, StatusCode::BAD_REQUEST);
    assert_eq!(headers_a[CACHE_CONTROL], "no-store");
    assert_eq!(headers_b[CACHE_CONTROL], "no-store");
    body_a.as_object_mut().unwrap().remove("traceId");
    body_b.as_object_mut().unwrap().remove("traceId");
    assert_eq!(body_a, body_b);
    assert_eq!(body_a["code"], "access-profile.ambiguous");
    assert_eq!(body_a["accessProfiles"], json!(["staff", "supervisor"]));
    assert_eq!(total_refusals(&recorder), 0);
    idp.stop().await;
}

#[tokio::test]
async fn an_explicit_access_profile_query_parameter_selects_the_profile() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    // Ambiguous without selector, resolved by ?accessProfile=staff.
    let cred = token(&idp, "casework:staff casework:supervisor", "human");

    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/casework?accessProfile=staff",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["projectId"], "selection-test");
    assert_eq!(total_refusals(&recorder), 0);
    idp.stop().await;
}

#[tokio::test]
async fn a_retired_profile_header_answers_400_request_invalid() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:staff", "human");

    for (method, path, header) in [
        ("GET", "/v1/casework", "registry-casework-profile"),
        ("GET", "/v1/casework", "registry-review-profile"),
        ("GET", "/v1/review-results", "registry-review-profile"),
        ("GET", "/v1/review-results", "registry-casework-profile"),
        (
            "POST",
            "/v1/task-grants/00000000-0000-4000-8000-000000000002/assertion",
            "registry-casework-profile",
        ),
        (
            "GET",
            "/v1/delegated-staff/review-tasks",
            "registry-casework-profile",
        ),
    ] {
        let (status, headers, body) = send(
            &app,
            method,
            path,
            &[
                ("authorization", format!("Bearer {cred}")),
                (header, "staff".to_owned()),
            ],
        )
        .await;
        assert_eq!(
            status,
            StatusCode::BAD_REQUEST,
            "{method} {path} with {header}: {body}"
        );
        assert_eq!(headers[CACHE_CONTROL], "no-store");
        assert_eq!(body["code"], "request.invalid");
    }
    assert_eq!(
        total_refusals(&recorder),
        0,
        "retired header refusal is not counted as an authority refusal"
    );

    // Public routes keep their existing behavior even if an extra header is present.
    let (health_status, _, health_body) = send(
        &app,
        "GET",
        "/health",
        &[("registry-casework-profile", "staff".to_owned())],
    )
    .await;
    assert_eq!(health_status, StatusCode::OK, "{health_body}");
    idp.stop().await;
}

#[tokio::test]
async fn a_valid_caller_admitted_by_no_profile_answers_403() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let cred = token(&idp, "casework:unrelated", "human");

    let (status, headers, body) = send(
        &app,
        "GET",
        "/v1/review-tasks",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;

    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "profile.not-authorized");
    assert!(headers.get(WWW_AUTHENTICATE).is_none());
    assert_eq!(total_refusals(&recorder), 1);
    idp.stop().await;
}

#[tokio::test]
async fn an_anonymous_request_still_answers_401() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));

    let (status, headers, body) = send(&app, "GET", "/v1/review-tasks", &[]).await;

    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(headers[WWW_AUTHENTICATE], "Bearer");
    assert_eq!(body["code"], "authentication.refused");
    assert_eq!(recorder.counter().get(&["credential-missing"]), Some(1));
    idp.stop().await;
}

#[test]
fn multiple_default_profiles_in_a_project_are_refused() {
    let mut project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    project.access_profiles[0].default = true;
    project.access_profiles[1].default = true;
    let findings = project.findings();
    assert!(
        findings
            .iter()
            .any(|finding| finding.code == "casework.project.multiple-default-profiles"),
        "expected multiple-default-profiles finding, got {findings:?}"
    );
}

#[tokio::test]
async fn issuer_access_profiles_limits_fit_selection_and_explicit_selector() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let keys = Arc::new(JwksFetcher::new_with_fetch_url_policy(
        idp.jwks_uri(),
        JwksFetcherConfig::defaults(),
        FetchUrlPolicy::https_or_loopback(),
    ));
    let authenticator = Arc::new(
        CaseworkAuthenticator::new(
            &project,
            vec![CaseworkIssuerVerifier {
                id: "main".to_owned(),
                verifier: oidc_verifier_config(idp.issuer(), vec![AUDIENCE.to_owned()]),
                keys,
                declared: DeclaredKinds::None,
                access_profiles: Some(std::collections::BTreeSet::from(["staff".to_owned()])),
            }],
        )
        .expect("authenticator"),
    );
    let service =
        CaseworkService::new(unconnected_store(root.path()), project.clone(), []).expect("service");
    let app = router_with_recorder(
        HttpState {
            posture: PostureReport::new(DeclaredPosture {
                posture: Posture::Production,
                source: PostureSource::Flag,
            }),
            service,
            authenticator,
            project: Arc::new(project),
        },
        Arc::clone(&recorder),
    );
    // Token carries scopes for both staff and supervisor, plus requester.
    // Because the issuer entry reaches only staff, fit selects staff without ambiguity.
    let cred = token(
        &idp,
        "casework:staff casework:supervisor casework:request",
        "human",
    );
    let (fit_status, _, fit_body) = send(
        &app,
        "GET",
        "/v1/casework",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;
    assert_eq!(fit_status, StatusCode::OK, "{fit_body}");
    // Explicit selector for a profile outside the issuer's accessProfiles is refused.
    let (refused_status, _, refused_body) = send(
        &app,
        "GET",
        "/v1/casework?accessProfile=supervisor",
        &[("authorization", format!("Bearer {cred}"))],
    )
    .await;
    assert_eq!(refused_status, StatusCode::FORBIDDEN, "{refused_body}");
    assert_eq!(refused_body["code"], "profile.not-authorized");
    assert_eq!(recorder.counter().get(&["access-profile"]), Some(1));
    idp.stop().await;
}

#[test]
fn issuer_access_profiles_naming_an_unknown_profile_is_refused() {
    use registry_casework::RuntimeConfig;
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let root = tempfile::tempdir().expect("tempdir");
    let doc = json!({
        "apiVersion": "id.registrystack.org/formats/casework/runtime/v1",
        "kind": "CaseworkRuntimeConfig",
        "identity": {"databaseId": "selection-test"},
        "package": {"root": root.path().join("package")},
        "listener": {"bind": "127.0.0.1:8100", "tlsTermination": "development-loopback"},
        "secretProviders": {"file": {"root": root.path().join("secrets")}, "environment": {}},
        "database": {"runtimeUrlRef": "secret:env/RUNTIME", "migrationUrlRef": "secret:env/MIGRATION"},
        "authentication": {"oidc": {"issuers": {
            "main": {
                "issuer": "https://people.example.test",
                "audience": AUDIENCE,
                "allowedClients": "unrestricted",
                "jwksSource": {"type": "static", "documentRef": "secret:file/jwks"},
                "accessProfiles": ["staff", "does-not-exist"],
            }
        }}},
        "audit": {"path": root.path().join("audit.ndjson"), "hashKeyRef": "secret:file/audit", "retentionDays": 90},
    });
    let loaded = RuntimeConfig::loader(DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    })
    .parse_str::<RuntimeConfig>(&doc.to_string(), |_| None)
    .expect("runtime config parses");
    let findings = loaded.config.findings(Some(&project));
    assert!(
        findings
            .iter()
            .any(|finding| finding.code() == "casework.runtime.unknown-access-profile"),
        "expected unknown-access-profile finding, got {findings:?}"
    );
}

fn producer_fit_project_yaml(idp_issuer: &str, default_profile: Option<&str>) -> String {
    let default_line = |id: &str| {
        if default_profile == Some(id) {
            "    default: true\n"
        } else {
            ""
        }
    };
    format!(
        "apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project:
  id: producer-fit-test
  version: \"1\"
accessProfiles:
  staff:
    principalClaim: sub
    requiredScopes: [casework:staff]
    actsAs: staff
{staff_default}  supervisor:
    principalClaim: sub
    requiredScopes: [casework:supervisor]
    actsAs: supervisor
  administrator:
    principalClaim: sub
    requiredScopes: [casework:admin]
    actsAs: administrator
  producer-a:
    principalClaim: sub
    requiredScopes: [casework:producer-a]
    actsAs: requester
{producer_a_default}  producer-b:
    principalClaim: sub
    requiredScopes: [casework:producer-b]
    actsAs: requester
{producer_b_default}  initiator:
    principalClaim: sub
    requiredScopes: [casework:initiator]
    actsAs: requester
{initiator_default}queues:
  decisions:
    label: Decisions
reviewPolicies:
  decision:
    version: \"1\"
    purpose: answer
    context: {{mode: submitted}}
    stages:
      - id: review
        queue: decisions
        decidingProfiles: [staff]
        requiredApprovals: 1
    outcomes:
      confirmed:
        label: Confirm
        settlement: answered
        reasonRequired: false
        publicReason: optional
    retention:
      terminalRetentionDays: 30
      accountabilityRetentionDays: 90
    displaySchema:
      type: object
      additionalProperties: false
      properties:
        summary: {{type: string}}
trustedProducers:
  producer-a-entry:
    profile: producer-a
    issuer: https://other-producer.example.test
    subject: producer-a-sub
    sourceNamespaces: [standalone]
    reviewPolicies: [decision]
    retention:
      receiptRetentionDays: 30
  producer-b-entry:
    profile: producer-b
    issuer: {idp_issuer}
    subject: producer-b-sub
    initiatorProfile: initiator
    trustedInitiatorIssuer: {idp_issuer}
    trustedInitiatorPrincipalClaim: sub
    sourceNamespaces: [standalone]
    reviewPolicies: [decision]
    retention:
      receiptRetentionDays: 30
",
        staff_default = default_line("staff"),
        producer_a_default = default_line("producer-a"),
        producer_b_default = default_line("producer-b"),
        initiator_default = default_line("initiator"),
    )
}

#[tokio::test]
async fn producer_route_fit_excludes_non_matching_requester_profiles() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    // Even with `producer-a` marked `default: true`, a token matching only
    // `producer-b` in `trustedProducers` must select `producer-b` on producer
    // routes instead of picking `producer-a` and failing with 403.
    let project = CaseworkProject::from_slice(
        producer_fit_project_yaml(&idp.issuer(), Some("producer-a")).as_bytes(),
    )
    .expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));

    let producer_b_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "producer-b-sub",
        "scope": "casework:producer-a casework:producer-b casework:initiator",
        "registry_actor_kind": "service",
    }));
    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/review-policies",
        &[("authorization", format!("Bearer {producer_b_token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body.as_array().expect("policies").len(), 1);

    // A caller matching no trusted producer entry gets 403 (not 400 ambiguous)
    // on producer-only routes, even when carrying scopes for both requester profiles.
    let stranger_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": "stranger-sub",
        "scope": "casework:producer-a casework:producer-b",
        "registry_actor_kind": "service",
    }));
    let (status, _, body) = send(
        &app,
        "GET",
        "/v1/review-results",
        &[("authorization", format!("Bearer {stranger_token}"))],
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    assert_eq!(body["code"], "profile.not-authorized");

    // A human holding both `staff` and `initiator` (not a trusted producer):
    // - On `/v1/review-policies`, `initiator` is excluded by static producer fit -> `staff` wins (200).
    // - On `/v1/review-requests/{id}/clocks` (without source headers), `initiator` is excluded -> `staff` wins (503 from unconnected store, not 400 ambiguous).
    // - On `/v1/review-requests/{id}/history` (without source headers), `initiator` IS admitted -> 400 ambiguous (`["initiator", "staff"]`).
    let human_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "scope": "casework:staff casework:initiator",
        "registry_actor_kind": "human",
    }));
    let (policies_status, _, policies_body) = send(
        &app,
        "GET",
        "/v1/review-policies",
        &[("authorization", format!("Bearer {human_token}"))],
    )
    .await;
    assert_eq!(policies_status, StatusCode::OK, "{policies_body}");

    let (clocks_status, _, clocks_body) = send(
        &app,
        "GET",
        &format!("/v1/review-requests/{EXISTING_TASK_ID}/clocks"),
        &[("authorization", format!("Bearer {human_token}"))],
    )
    .await;
    assert_eq!(
        clocks_status,
        StatusCode::SERVICE_UNAVAILABLE,
        "clocks should select staff without ambiguity and reach the store, got {clocks_body}"
    );

    let (history_status, _, history_body) = send(
        &app,
        "GET",
        &format!("/v1/review-requests/{EXISTING_TASK_ID}/history"),
        &[("authorization", format!("Bearer {human_token}"))],
    )
    .await;
    assert_eq!(history_status, StatusCode::BAD_REQUEST, "{history_body}");
    assert_eq!(history_body["code"], "access-profile.ambiguous");
    assert_eq!(
        history_body["accessProfiles"],
        json!(["initiator", "staff"])
    );
    idp.stop().await;
}

#[tokio::test]
async fn source_paired_request_routes_exclude_requester_from_implicit_fit_and_keep_explicit_refusal(
) {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    // Mark `initiator` as `default: true` so that if Requester were included in
    // implicit fit on source-paired request routes, `initiator` would win and
    // trigger a 403/400 refusal instead of selecting `staff`.
    let project = CaseworkProject::from_slice(
        producer_fit_project_yaml(&idp.issuer(), Some("initiator")).as_bytes(),
    )
    .expect("project");
    let app = build_app(&idp, root.path(), project, Arc::clone(&recorder));
    let human_token = idp.mint_token(json!({
        "aud": AUDIENCE,
        "sub": PRINCIPAL,
        "scope": "casework:staff casework:initiator",
        "registry_actor_kind": "human",
    }));

    // 1. Source-paired (Registry-Source-Authorization + Registry-Source-Profile) without selector:
    //    must select `staff` and reach the store (503) on history, clocks, and notes.
    for (method, path, body_bytes) in [
        (
            "GET",
            format!("/v1/review-requests/{EXISTING_TASK_ID}/history"),
            None,
        ),
        (
            "GET",
            format!("/v1/review-requests/{EXISTING_TASK_ID}/clocks"),
            None,
        ),
        (
            "POST",
            format!("/v1/review-requests/{EXISTING_TASK_ID}/notes"),
            Some(r#"{"audience":"reviewers","note":"hello"}"#),
        ),
    ] {
        let mut req = Request::builder()
            .method(method)
            .uri(&path)
            .header("authorization", format!("Bearer {human_token}"))
            .header(
                "registry-source-authorization",
                format!("Bearer {human_token}"),
            )
            .header("registry-source-profile", "breg-staff");
        let req_body = if let Some(json_body) = body_bytes {
            req = req
                .header("content-type", "application/json")
                .header("idempotency-key", "source-paired-note");
            Body::from(json_body)
        } else {
            Body::empty()
        };
        let response = app
            .clone()
            .oneshot(req.body(req_body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            status,
            StatusCode::SERVICE_UNAVAILABLE,
            "{method} {path} should implicitly select staff on source-paired request and reach store, got {status} {body}"
        );

        // Explicit ?accessProfile=initiator with source pair must STILL refuse 403 profile.not-authorized.
        let mut explicit_req = Request::builder()
            .method(method)
            .uri(format!("{path}?accessProfile=initiator"))
            .header("authorization", format!("Bearer {human_token}"))
            .header(
                "registry-source-authorization",
                format!("Bearer {human_token}"),
            )
            .header("registry-source-profile", "breg-staff");
        let explicit_body = if let Some(json_body) = body_bytes {
            explicit_req = explicit_req
                .header("content-type", "application/json")
                .header("idempotency-key", "source-paired-note-explicit");
            Body::from(json_body)
        } else {
            Body::empty()
        };
        let response = app
            .clone()
            .oneshot(explicit_req.body(explicit_body).expect("request"))
            .await
            .expect("response");
        let status = response.status();
        let bytes = axum::body::to_bytes(response.into_body(), 1 << 20)
            .await
            .expect("body");
        let body: Value = serde_json::from_slice(&bytes).expect("json");
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "{method} {path}?accessProfile=initiator with source pair must refuse 403, got {status} {body}"
        );
        assert_eq!(body["code"], "profile.not-authorized");
    }

    // 2. Registry-Source-Profile alone (without Registry-Source-Authorization) on history:
    //    without selector selects `staff` (503 from unconnected store); explicit `?accessProfile=initiator`
    //    still selects `initiator` and returns 400 `source-profile.not-applicable`.
    let (status, _, body) = send(
        &app,
        "GET",
        &format!("/v1/review-requests/{EXISTING_TASK_ID}/history"),
        &[
            ("authorization", format!("Bearer {human_token}")),
            ("registry-source-profile", "breg-staff".to_owned()),
        ],
    )
    .await;
    assert_eq!(
        status,
        StatusCode::SERVICE_UNAVAILABLE,
        "history with Registry-Source-Profile should select staff, got {body}"
    );
    let (explicit_status, _, explicit_body) = send(
        &app,
        "GET",
        &format!("/v1/review-requests/{EXISTING_TASK_ID}/history?accessProfile=initiator"),
        &[
            ("authorization", format!("Bearer {human_token}")),
            ("registry-source-profile", "breg-staff".to_owned()),
        ],
    )
    .await;
    assert_eq!(explicit_status, StatusCode::BAD_REQUEST, "{explicit_body}");
    assert_eq!(explicit_body["code"], "source-profile.not-applicable");
    idp.stop().await;
}

#[tokio::test]
async fn operator_reads_are_closed_in_existing_projects_even_for_explicit_administrators() {
    let idp = MockIdp::start().await;
    let root = tempfile::tempdir().expect("tempdir");
    let recorder = Arc::new(RefusalRecorder::new("casework").expect("recorder"));
    let project = CaseworkProject::from_slice(project_yaml(None).as_bytes()).expect("project");
    let app = build_app(&idp, root.path(), project, recorder);
    let cred = token(&idp, "casework:admin casework:operator", "human");
    for collection in ["review-requests", "completion-deliveries"] {
        for suffix in [
            "",
            "?accessProfile=administrator",
            "?accessProfile=operator",
        ] {
            let (status, _, body) = send(
                &app,
                "GET",
                &format!("/v1/operator/{collection}{suffix}"),
                &[("authorization", format!("Bearer {cred}"))],
            )
            .await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
            assert_eq!(body["code"], "profile.not-authorized");
        }
    }
    idp.stop().await;
}
