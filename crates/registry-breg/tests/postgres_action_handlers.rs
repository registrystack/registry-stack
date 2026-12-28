// SPDX-License-Identifier: Apache-2.0

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

#[path = "support/client_http.rs"]
#[allow(dead_code)]
mod client_http;

use axum::{
    body::{to_bytes, Body},
    http::{Request, StatusCode},
};
use postgres_harness::TestDatabase;
use registry_breg::{
    api::{
        router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture,
        VerifiedClaimValue, VerifiedRequestClaims,
    },
    compiler::{compile_project_with_assets, CompileProfile},
    contract::{parse_project_yaml, ModuleAssetSource},
    cursor::CursorCodec,
    mutation::MutationFaultPoint,
    postgres::{
        initialize_compiled_registry_state_for_test, install_compiled_schema,
        ExpectedRegistryIdentity, PostgresRecordMutationService, PostgresRecordReadService,
        RegistryLockKey, RegistryStateTestIdentity,
    },
};
use registry_platform_audit::AuditProfile;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tower::Service as _;
use uuid::Uuid;
use zeroize::Zeroizing;

const ID: &str = "00000000-0000-4000-8000-000000000101";
const PACKAGE: &str = "person-registration-rhai";
static HANDLER_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sdk_declared_handler_refusal_and_committed_replay_match_real_server() {
    use registry_breg_client::{BRegActionInvocationRequest, BRegIdempotencyKey, BRegProblemCode};
    let _guard = HANDLER_TEST_LOCK.lock().await;
    let (database, registry, identity) = setup().await;
    let http = client_http::ClientHttp::start(
        app(&database, registry.clone(), identity, None),
        claims("person-registrar"),
    )
    .await;
    let metadata = http
        .client
        .registry_contract(Some("person-registrar"))
        .await
        .unwrap();
    let action = metadata
        .value
        .select_action("register-person", "person-registrar")
        .unwrap();
    let mut blank = input("0123456789012")["input"].as_object().unwrap().clone();
    blank.insert("givenName".into(), json!("   "));
    blank.insert("familyName".into(), json!("  "));
    let request = BRegActionInvocationRequest::new(&action, blank, None).unwrap();
    let before = counts(&database, &registry).await;
    let refused = http
        .client
        .invoke_action(
            &action,
            &request,
            &BRegIdempotencyKey::parse("sdk-blank-name").unwrap(),
        )
        .await
        .unwrap_err();
    assert_eq!(refused.problem_code(), Some(BRegProblemCode::ActionRefused));
    assert_eq!(refused.refusal_code().unwrap().as_str(), "blank-name");
    assert_eq!(counts(&database, &registry).await, before);
    let request = BRegActionInvocationRequest::new(
        &action,
        input("0123456789012")["input"].as_object().unwrap().clone(),
        None,
    )
    .unwrap();
    let key = BRegIdempotencyKey::parse("sdk-handler-commit").unwrap();
    let first = http
        .client
        .invoke_action(&action, &request, &key)
        .await
        .unwrap();
    let committed_counts = counts(&database, &registry).await;
    let replay = http
        .client
        .invoke_action(&action, &request, &key)
        .await
        .unwrap();
    assert_eq!(first.value, replay.value);
    assert_eq!(counts(&database, &registry).await, committed_counts);
    drop(http);
    database.cleanup().await;
}

async fn setup() -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_handler_sources(None, None).await
}

async fn setup_with_handler_source(
    handler_source: Option<&str>,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_handler_sources(handler_source, None).await
}

async fn setup_with_coordinated_handler_source(
    handler_source: &str,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    setup_with_handler_sources(None, Some(handler_source)).await
}

async fn setup_with_handler_sources(
    simple_handler_source: Option<&str>,
    coordinated_handler_source: Option<&str>,
) -> (
    TestDatabase,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
) {
    let database = TestDatabase::create(8).await;
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/breg/acceptance/person-registration-rhai");
    let mut project =
        parse_project_yaml(&std::fs::read(root.join("registry.yaml")).unwrap()).unwrap();
    project
        .entities
        .iter_mut()
        .find(|entity| entity.id == "person")
        .unwrap()
        .batch =
        Some(serde_json::from_value(json!({"maximumItems": 4,"maximumBytes":8192})).unwrap());
    project
        .access_profiles
        .iter_mut()
        .find(|profile| profile.id == "person-administrator")
        .unwrap()
        .permissions
        .entities
        .iter_mut()
        .find(|grant| grant.entity == "person")
        .unwrap()
        .operations
        .insert(registry_breg::contract::Operation::Batch);
    // The regression variant adds a field ceiling wider than the selected
    // mutation and a row boundary on the declared, optionally omitted target.
    let multi_action = project
        .actions
        .iter_mut()
        .find(|action| action.id == "register-person-with-registration")
        .unwrap();
    if let registry_breg::contract::ActionPlanSource::Function { inputs, writes, .. } =
        &mut multi_action.plan
    {
        writes
            .iter_mut()
            .find(|slot| slot.id == "register")
            .unwrap()
            .fields
            .push("active".to_owned());
        inputs.push("clear-register-contact".to_owned());
    }
    project
        .actions
        .iter_mut()
        .find(|action| action.id == "register-person-with-registration")
        .unwrap()
        .inputs
        .push(
            serde_json::from_value(json!({
                "id":"clear-register-contact", "type":"boolean", "classification":"internal"
            }))
            .unwrap(),
        );
    project
        .access_profiles
        .iter_mut()
        .find(|profile| profile.id == "person-registrar")
        .unwrap()
        .permissions
        .actions
        .iter_mut()
        .find(|grant| grant.action == "register-person-with-registration")
        .unwrap()
        .targets
        .iter_mut()
        .find(|target| target.entity == "register")
        .unwrap()
        .row_boundaries
        .push(
            serde_json::from_value(
                json!({"field":"register-code","claim":"register_code","operator":"equals"}),
            )
            .unwrap(),
        );
    let assets = [
        "scripts/register-person.rhai",
        "scripts/register-person-with-registration.rhai",
    ]
    .map(|path| {
        let source = std::fs::read_to_string(root.join(path)).unwrap();
        let source = if path == "scripts/register-person.rhai" {
            simple_handler_source.map_or(source, str::to_owned)
        } else {
            let source = coordinated_handler_source.map_or(source, str::to_owned);
            // A test-only optional patch branch exercises clear through the
            // ordinary HTTP handler, compiled field ceiling, and SQL writer.
            source.replace(
                "if ctx.inputs[\"update-register\"] {",
                "if \"clear-register-contact\" in ctx.inputs && ctx.inputs[\"clear-register-contact\"] != () && ctx.inputs[\"clear-register-contact\"] {\n\
                     effects.push(#{id: \"register\", clear: [\"last-person\"]});\n\
                 } else if ctx.inputs[\"update-register\"] {",
            )
        };
        ModuleAssetSource {
            module: None,
            path: path.to_owned(),
            bytes: source.into_bytes(),
        }
    });
    let registry = Arc::new(
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap(),
    );
    database.provision_policy_roles(&registry).await;
    let (migration, task) = database.connect_migration().await;
    install_compiled_schema(&migration, &registry, &database.runtime_role)
        .await
        .unwrap();
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &registry,
        RegistryStateTestIdentity {
            package_id: PACKAGE,
            database_id: "requirements-database",
            label: "requirements-1",
        },
    )
    .await
    .unwrap();
    drop(migration);
    task.abort();
    let register = &registry.entities()["register"];
    database.admin.execute(&format!("INSERT INTO registry_data.{} (record_id, record_revision, record_lifecycle, active_package_revision, {}, {}) VALUES ($1, 1, 'active', $2, 'R-1', true)", q(&register.physical_table), q(&register.fields["register-code"].physical_name), q(&register.fields["active"].physical_name)), &[&Uuid::parse_str(ID).unwrap(), &identity.activation_id]).await.unwrap();
    (database, registry, identity)
}

struct Ready;
impl ReadinessProbe for Ready {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn app(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    fault: Option<MutationFaultPoint>,
) -> axum::Router {
    configured_app(database, registry, identity, fault, None)
}

fn configured_app(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    fault: Option<MutationFaultPoint>,
    timeout: Option<Duration>,
) -> axum::Router {
    let pool = database.runtime_config.build_pool().unwrap();
    let audit =
        database.audit(AuditProfile::production_from_secret_bytes(vec![0x42; 32].into()).unwrap());
    let lock = RegistryLockKey::derive(PACKAGE).unwrap();
    let cursors = Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300)).unwrap(),
    );
    let reads = Arc::new(PostgresRecordReadService::new(
        pool.clone(),
        registry.clone(),
        identity.clone(),
        lock,
        Duration::from_secs(5),
        audit.clone(),
        cursors.clone(),
    ));
    let read_identity = ReadRuntimeIdentity {
        package_revision: identity.activation_id.clone(),
        schema_fingerprint: identity.schema_fingerprint.clone(),
    };
    let mutations = PostgresRecordMutationService::new_with_event_destinations(
        pool,
        registry.clone(),
        identity,
        "requirements-instance",
        lock,
        Duration::from_secs(5),
        audit,
        Some(Arc::new(event_destinations(&registry))),
    );
    let mutations = match timeout {
        Some(timeout) => mutations.with_action_timeout_for_test(timeout),
        None => mutations,
    };
    let mutations = match fault {
        Some(fault) => mutations.with_fault_for_test(fault),
        None => mutations,
    };
    router(Arc::new(
        HttpService::new(registry, read_identity, reads, Arc::new(Ready), cursors)
            .with_postgres_mutations(Arc::new(mutations)),
    ))
}

fn claims(role: &str) -> VerifiedRequestClaims {
    let (scope, purpose) = match role {
        "person-reader" => ("registry:person:read", "person-registration-audit"),
        "person-administrator" => ("registry:person:manage", "person-maintenance"),
        "revoked" => ("registry:unrelated", "person-registration"),
        _ => ("registry:person:register", "person-registration"),
    };
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        "synthetic-registrar",
        BTreeSet::from([scope.to_owned()]),
        Some(purpose.to_owned()),
        BTreeMap::from([(
            "register_code".to_owned(),
            VerifiedClaimValue::direct_string(if role == "wrong-register" {
                "R-2"
            } else {
                "R-1"
            })
            .unwrap(),
        )]),
    )
    .unwrap()
}

async fn send(
    mut app: axum::Router,
    method: &str,
    path: &str,
    key: &str,
    body: Value,
    role: &str,
) -> (StatusCode, Value) {
    let claims = claims(role);
    let mut request = Request::builder()
        .method(method)
        .uri(path)
        .header("content-type", "application/json")
        .header("idempotency-key", key)
        .body(Body::from(serde_json::to_vec(&body).unwrap()))
        .unwrap();
    request.extensions_mut().insert(claims);
    let is_openapi = method == "GET" && request.uri().path() == "/openapi.json";
    let response = app.call(request).await.unwrap();
    let status = response.status();
    let limit = if is_openapi && status == StatusCode::OK {
        1024 * 1024
    } else {
        128 * 1024
    };
    let bytes = to_bytes(response.into_body(), limit).await.unwrap();
    let body = serde_json::from_slice(&bytes).unwrap();
    (status, body)
}

async fn assert_direct_patch_pattern_diagnostic(mut app: axum::Router, record_id: &str) {
    let path = format!("/v1/records/people/{record_id}?accessProfile=person-administrator");
    let mut get = Request::builder().uri(&path).body(Body::empty()).unwrap();
    get.extensions_mut().insert(claims("person-administrator"));
    let response = app.call(get).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let etag = response.headers()["etag"].clone();
    let mut patch = Request::builder()
        .method("PATCH")
        .uri(&path)
        .header("content-type", "application/json-patch+json")
        .header("if-match", etag)
        .header("idempotency-key", "direct-invalid-pattern")
        .body(Body::from(
            serde_json::to_vec(
                &json!([{"op":"replace","path":"/data/identifier","value":"112345678901x"}]),
            )
            .unwrap(),
        ))
        .unwrap();
    patch
        .extensions_mut()
        .insert(claims("person-administrator"));
    let response = app.call(patch).await.unwrap();
    assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
    let body: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 128 * 1024).await.unwrap()).unwrap();
    assert_eq!(body["code"], "field.rule-failed");
    assert_eq!(body["fieldPath"], "/identifier");
    assert_eq!(body["rule"], "pattern");
    assert_eq!(body["constraint"]["recordType"], "person");
    assert_eq!(body["constraint"]["field"], "identifier");
    assert!(!body.to_string().contains("112345678901x"));
}

fn input(identifier: &str) -> Value {
    json!({"input":{"identifier":identifier,"givenName":"  Mina  ","familyName":"  Example "}})
}

async fn counts(database: &TestDatabase, registry: &registry_breg::CompiledRegistry) -> Vec<i64> {
    let row = database.admin.query_one(&format!("SELECT (SELECT count(*) FROM registry_data.{}), (SELECT count(*) FROM registry_data.{}), (SELECT count(*) FROM registry_internal.registry_revisions), (SELECT count(*) FROM registry_internal.registry_outbox), (SELECT count(*) FROM registry_internal.registry_idempotency), (SELECT count(*) FROM registry_internal.registry_immediate_action_applications), (SELECT count(*) FROM registry_internal.registry_immediate_action_results)", q(&registry.entities()["person"].physical_table), q(&registry.entities()["registration"].physical_table)), &[]).await.unwrap();
    (0..7).map(|index| row.get(index)).collect()
}

fn q(value: &str) -> String {
    format!("\"{}\"", value.replace('"', "\"\""))
}

#[tokio::test(flavor = "current_thread")]
async fn action_handlers_compute_refuse_retry_recover_and_preserve_compiled_authority() {
    let _test_guard = HANDLER_TEST_LOCK.lock().await;
    let (database, registry, identity) = setup().await;
    let app = app(&database, registry.clone(), identity.clone(), None);
    let simple = "/v1/actions/register-person";
    let coordinated = "/v1/actions/register-person-with-registration";
    let openapi = send(
        app.clone(),
        "GET",
        "/openapi.json?accessProfile=person-registrar",
        "openapi",
        Value::Null,
        "person-registrar",
    )
    .await;
    assert_eq!(openapi.0, StatusCode::OK, "{}", openapi.1);
    let problem_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&openapi.1["components"]["schemas"]["Problem"])
        .expect("caller-filtered problem schema compiles");
    let coordinated_input_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(
            &openapi.1["components"]["schemas"]
                ["action-register-person-with-registration-invoke-input"],
        )
        .expect("caller-filtered handler input schema compiles");
    let coordinated_response_validator = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(
            &openapi.1["components"]["schemas"]
                ["action-register-person-with-registration-invoke-response"],
        )
        .expect("caller-filtered handler response schema compiles");
    for status in ["409", "422", "500", "503"] {
        assert!(
            openapi.1["paths"][simple]["post"]["responses"][status].is_object(),
            "handler invoke documents HTTP {status}"
        );
    }
    let call = |path: &str, key: &str, body| {
        let app = app.clone();
        let path = path.to_owned();
        let key = key.to_owned();
        async move { send(app, "POST", &path, &key, body, "person-registrar").await }
    };
    let before = counts(&database, &registry).await;
    let mut missing_identifier = input("0123456789012");
    missing_identifier["input"]["identifier"] = Value::Null;
    let invalid_input = call(simple, "required-null", missing_identifier).await;
    assert_eq!(
        invalid_input.0,
        StatusCode::BAD_REQUEST,
        "{}",
        invalid_input.1
    );
    assert_eq!(invalid_input.1["code"], "request.invalid");
    assert_eq!(invalid_input.1["fieldPath"], "/input/identifier");
    let mut blank = input("0123456789012");
    blank["input"]["givenName"] = json!("   ");
    blank["input"]["familyName"] = json!("  ");
    let refused = call(simple, "refused-retry", blank.clone()).await;
    assert_eq!(refused.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", refused.1);
    assert_eq!(refused.1["code"], "action.refused");
    assert_eq!(
        refused.1["type"],
        "https://id.registrystack.org/problems/registry-breg/action/refused"
    );
    assert_eq!(refused.1["refusalCode"], "blank-name");
    assert_eq!(refused.1["fieldPath"], "/input/givenName");
    assert_eq!(refused.1["detail"], "At least one name part is required.");
    assert!(refused.1["traceId"].is_string());
    assert!(problem_validator.is_valid(&refused.1), "{}", refused.1);
    assert_eq!(before, counts(&database, &registry).await);
    assert!(record_phase_count(&database, "attempt") >= 1);
    assert!(record_phase_count(&database, "refusal") >= 1);
    assert_eq!(record_phase_count(&database, "terminal"), 0);
    // A refused invocation did not durably consume the key.
    let accepted = call(simple, "refused-retry", input("0123456789012")).await;
    assert_eq!(accepted.0, StatusCode::OK, "{}", accepted.1);
    let read = send(
        app.clone(),
        "GET",
        &format!(
            "/v1/records/people/{}?accessProfile=person-reader",
            accepted.1["results"]["person"]["recordId"]
                .as_str()
                .unwrap()
        ),
        "read",
        Value::Null,
        "person-reader",
    )
    .await;
    assert_eq!(read.0, StatusCode::OK, "{}", read.1);
    assert_eq!(
        read.1["data"]["domainData"]["identifier"], "0123456789012",
        "{}",
        read.1
    );
    assert_eq!(read.1["data"]["domainData"]["displayName"], "Mina Example");
    assert_direct_patch_pattern_diagnostic(
        app.clone(),
        accepted.1["results"]["person"]["recordId"]
            .as_str()
            .unwrap(),
    )
    .await;
    let after = counts(&database, &registry).await;
    assert_eq!(after, vec![1, 0, 1, 1, 1, 1, 1]);
    use registry_breg::action_handler::{
        fail_next_test_action_handler_invocation, reset_test_action_handler_invocation_count,
        test_action_handler_invocation_count,
    };
    reset_test_action_handler_invocation_count("register-person");
    fail_next_test_action_handler_invocation("register-person");
    assert_eq!(
        accepted,
        call(simple, "refused-retry", input("0123456789012")).await
    );
    assert_eq!(
        test_action_handler_invocation_count("register-person"),
        0,
        "receipt recovery bypasses evaluator despite pending controlled failure"
    );
    let failed = call(simple, "handler-failure-retry", input("1123456789012")).await;
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", failed.1);
    assert_eq!(failed.1["code"], "action.handler-failed");
    assert_eq!(
        failed.1["type"],
        "https://id.registrystack.org/problems/registry-breg/action/handler-failed"
    );
    assert!(problem_validator.is_valid(&failed.1), "{}", failed.1);
    assert_eq!(test_action_handler_invocation_count("register-person"), 1);
    assert_eq!(after, counts(&database, &registry).await);
    assert_eq!(
        call(simple, "refused-retry", input("1123456789012"))
            .await
            .0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        send(
            app.clone(),
            "POST",
            simple,
            "refused-retry",
            input("0123456789012"),
            "revoked"
        )
        .await
        .0,
        StatusCode::FORBIDDEN
    );
    let invalid = call(simple, "invalid-pattern", input("112345678901x")).await;
    assert_eq!(invalid.0, StatusCode::UNPROCESSABLE_ENTITY, "{}", invalid.1);
    assert_eq!(invalid.1["code"], "field.rule-failed");
    assert_eq!(invalid.1["fieldPath"], "/identifier");
    assert_eq!(invalid.1["rule"], "pattern");
    assert_eq!(invalid.1["constraint"]["recordType"], "person");
    assert_eq!(invalid.1["constraint"]["field"], "identifier");
    assert!(!invalid.1.to_string().contains("112345678901x"));
    assert!(problem_validator.is_valid(&invalid.1), "{}", invalid.1);
    assert_eq!(after, counts(&database, &registry).await);
    let direct_invalid = send(
        app.clone(),
        "POST",
        "/v1/records/people?accessProfile=person-administrator",
        "direct-invalid",
        json!({"data":{"identifier":"112345678901x","displayName":"Synthetic"}}),
        "person-administrator",
    )
    .await;
    assert_eq!(
        direct_invalid.0,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        direct_invalid.1
    );
    assert_eq!(direct_invalid.1["code"], "field.rule-failed");
    assert_eq!(direct_invalid.1["fieldPath"], "/identifier");
    assert_eq!(direct_invalid.1["rule"], "pattern");
    assert_eq!(direct_invalid.1["constraint"]["recordType"], "person");
    assert_eq!(direct_invalid.1["constraint"]["field"], "identifier");
    let batch_invalid = send(app.clone(), "POST", "/v1/records/people:batch?accessProfile=person-administrator", "batch-invalid", json!({"items":[
        {"operation":"create","data":{"identifier":"8123456789012","displayName":"Staged first"}},
        {"operation":"create","data":{"identifier":"912345678901x","displayName":"Invalid later"}}
    ]}), "person-administrator").await;
    assert_eq!(
        batch_invalid.0,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        batch_invalid.1
    );
    assert_eq!(batch_invalid.1["code"], "field.rule-failed");
    assert_eq!(batch_invalid.1["fieldPath"], "/identifier");
    assert_eq!(batch_invalid.1["rule"], "pattern");
    assert_eq!(batch_invalid.1["constraint"]["recordType"], "person");
    assert_eq!(batch_invalid.1["constraint"]["field"], "identifier");
    assert_eq!(
        after,
        counts(&database, &registry).await,
        "later pattern failure rolls back the atomic batch's valid prefix and evidence"
    );
    let condition = call(
        &format!("{coordinated}/target-conditions"),
        "conditions",
        json!({"input":{"registerId":ID}}),
    )
    .await;
    assert_eq!(condition.0, StatusCode::OK, "{}", condition.1);
    let coordinated_input = |identifier: &str, code: &str, include: bool| {
        let mut body = input(identifier);
        body["input"]["registerId"] = json!(ID);
        body["input"]["registrationCode"] = json!(code);
        body["input"]["recordRegistration"] = json!(include);
        body["input"]["updateRegister"] = json!(include);
        body["input"]["clearRegisterContact"] = Value::Null;
        body["preconditions"] = condition.1["preconditions"].clone();
        assert!(
            coordinated_input_validator.is_valid(&body),
            "an explicit null optional input follows the compiled invoke contract"
        );
        body
    };
    let outside = send(
        app.clone(),
        "POST",
        coordinated,
        "outside-omitted",
        coordinated_input("2123456789012", "reg-1", false),
        "wrong-register",
    )
    .await;
    assert_eq!(
        outside.0,
        StatusCode::PRECONDITION_FAILED,
        "omitted patch still requires target authority: {}",
        outside.1
    );
    assert_eq!(after, counts(&database, &registry).await);
    let omitted = call(
        coordinated,
        "omit",
        coordinated_input("2123456789012", "reg-1", false),
    )
    .await;
    assert_eq!(omitted.0, StatusCode::OK, "{}", omitted.1);
    assert!(
        coordinated_response_validator.is_valid(&omitted.1),
        "the served response schema accepts omitted handler slots: {}",
        omitted.1
    );
    assert_eq!(
        omitted.1["results"]
            .as_object()
            .unwrap()
            .keys()
            .collect::<Vec<_>>(),
        vec!["person"]
    );
    let mut missing = coordinated_input("3123456789012", "reg-1", false);
    missing.as_object_mut().unwrap().remove("preconditions");
    assert_eq!(
        call(coordinated, "missing-condition", missing).await.0,
        StatusCode::BAD_REQUEST
    );
    // A failure after both creates and the register patch must release the
    // whole transaction, including its receipt and the target precondition.
    let body = coordinated_input("3123456789012", "reg-1", true);
    let before_complete = counts(&database, &registry).await;
    let failed = send(
        app_with_fault(
            &database,
            registry.clone(),
            identity.clone(),
            MutationFaultPoint::BeforeTerminalAudit,
        ),
        "POST",
        coordinated,
        "complete",
        body.clone(),
        "person-registrar",
    )
    .await;
    assert_eq!(failed.0, StatusCode::SERVICE_UNAVAILABLE, "{}", failed.1);
    assert_eq!(before_complete, counts(&database, &registry).await);
    let complete = call(coordinated, "complete", body).await;
    assert_eq!(complete.0, StatusCode::OK, "{}", complete.1);
    assert!(
        coordinated_response_validator.is_valid(&complete.1),
        "the served response schema accepts all selected handler results: {}",
        complete.1
    );
    assert_eq!(complete.1["results"].as_object().unwrap().len(), 3);
    let person_id = &complete.1["results"]["person"]["recordId"];
    let registration_id = complete.1["results"]["registration"]["recordId"]
        .as_str()
        .unwrap();
    let read_record = |route: String| {
        let app = app.clone();
        async move {
            send(
                app,
                "GET",
                &route,
                "read-coordinated",
                Value::Null,
                "person-reader",
            )
            .await
        }
    };
    let registration = read_record(format!(
        "/v1/records/registrations/{registration_id}?accessProfile=person-reader"
    ))
    .await;
    let register = read_record(format!(
        "/v1/records/registers/{ID}?accessProfile=person-reader"
    ))
    .await;
    assert_eq!(registration.0, StatusCode::OK, "{}", registration.1);
    assert_eq!(register.0, StatusCode::OK, "{}", register.1);
    let data = &registration.1["data"]["domainData"];
    assert_eq!(&data["person"], person_id);
    assert_eq!(&register.1["data"]["domainData"]["lastPerson"], person_id);
    assert_eq!(data["register"], ID);
    assert_eq!(data["registrationCode"], "reg-1");
    let after_complete = counts(&database, &registry).await;
    assert_eq!(after_complete, vec![3, 1, 5, 4, 3, 3, 5]);
    assert_eq!(
        call(
            coordinated,
            "stale-omitted",
            coordinated_input("4123456789012", "reg-2", false)
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED
    );
    let register = &registry.entities()["register"];
    let change_register_code = format!(
        "UPDATE registry_data.{} SET {} = $1 WHERE record_id = $2",
        q(&register.physical_table),
        q(&register.fields["register-code"].physical_name)
    );
    database
        .admin
        .execute(
            &change_register_code,
            &[&"R-2", &Uuid::parse_str(ID).unwrap()],
        )
        .await
        .unwrap();
    reset_test_action_handler_invocation_count("register-person-with-registration");
    assert_eq!(
        call(
            coordinated,
            "complete",
            coordinated_input("3123456789012", "reg-1", true)
        )
        .await
        .0,
        StatusCode::PRECONDITION_FAILED,
        "receipt release rechecks current row authority even for a committed handler action"
    );
    assert_eq!(
        test_action_handler_invocation_count("register-person-with-registration"),
        0,
        "revoked receipt authority never re-runs the handler"
    );
    assert_eq!(after_complete, counts(&database, &registry).await);
    database
        .admin
        .execute(
            &change_register_code,
            &[&"R-1", &Uuid::parse_str(ID).unwrap()],
        )
        .await
        .unwrap();
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = false WHERE record_id = $1",
                q(&register.physical_table),
                q(&register.fields["active"].physical_name)
            ),
            &[&Uuid::parse_str(ID).unwrap()],
        )
        .await
        .unwrap();
    assert_eq!(
        complete,
        call(
            coordinated,
            "complete",
            coordinated_input("3123456789012", "reg-1", true)
        )
        .await
    );
    let current_condition = call(
        &format!("{coordinated}/target-conditions"),
        "conditions-2",
        json!({"input":{"registerId":ID}}),
    )
    .await;
    let mut ineligible = coordinated_input("4123456789012", "reg-2", false);
    ineligible["preconditions"] = current_condition.1["preconditions"].clone();
    assert_eq!(
        call(coordinated, "requires-omitted", ineligible.clone())
            .await
            .0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(after_complete, counts(&database, &registry).await);
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = true WHERE record_id = $1",
                q(&register.physical_table),
                q(&register.fields["active"].physical_name)
            ),
            &[&Uuid::parse_str(ID).unwrap()],
        )
        .await
        .unwrap();
    let mut late_conflict = ineligible;
    late_conflict["input"]["recordRegistration"] = json!(true);
    late_conflict["input"]["registrationCode"] = json!("reg-1");
    assert_eq!(
        call(coordinated, "late-conflict", late_conflict).await.0,
        StatusCode::CONFLICT
    );
    assert_eq!(
        after_complete,
        counts(&database, &registry).await,
        "later duplicate registration rolls back staged person, revision and event"
    );
    let fault_app = app_with_fault(
        &database,
        registry.clone(),
        identity.clone(),
        MutationFaultPoint::BeforeTerminalAudit,
    );
    assert_eq!(
        send(
            fault_app,
            "POST",
            simple,
            "evidence-failure",
            input("5123456789012"),
            "person-registrar"
        )
        .await
        .0,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(after_complete, counts(&database, &registry).await);
    // A real PostgreSQL serialization failure rolls back the first transaction.
    // Sequence values survive rollback and remember the reserved UUID's digest;
    // the retry trigger refuses if the coordinator invents a different identity.
    let person = &registry.entities()["person"];
    database.admin.batch_execute(&format!(
        "CREATE SEQUENCE registry_internal.handler_retry_attempt;
         CREATE SEQUENCE registry_internal.handler_retry_identity MINVALUE 0;
         CREATE FUNCTION registry_internal.handler_retry_probe() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER SET search_path=pg_catalog AS $body$
         DECLARE attempt bigint; identity_digest bigint; BEGIN
           attempt := nextval('registry_internal.handler_retry_attempt');
           identity_digest := ('x' || substr(md5(NEW.record_id::text), 1, 15))::bit(60)::bigint;
           IF attempt = 1 THEN
             PERFORM setval('registry_internal.handler_retry_identity', identity_digest, true);
             RAISE EXCEPTION 'synthetic confirmed abort' USING ERRCODE = '40001';
           END IF;
           IF identity_digest <> (SELECT last_value FROM registry_internal.handler_retry_identity) THEN
             RAISE EXCEPTION 'reserved identity changed';
           END IF;
           RETURN NEW; END $body$;
         CREATE TRIGGER handler_retry_probe BEFORE INSERT ON registry_data.{} FOR EACH ROW EXECUTE FUNCTION registry_internal.handler_retry_probe()",
        q(&person.physical_table)
    )).await.unwrap();
    reset_test_action_handler_invocation_count("register-person");
    let retried = call(simple, "handler-failure-retry", input("1123456789012")).await;
    assert_eq!(retried.0, StatusCode::OK, "{}", retried.1);
    assert_eq!(
        test_action_handler_invocation_count("register-person"),
        1,
        "verified candidate reused after confirmed abort"
    );
    let attempts: i64 = database
        .admin
        .query_one(
            "SELECT last_value FROM registry_internal.handler_retry_attempt",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(attempts, 2);
    let retried_counts = counts(&database, &registry).await;
    assert_eq!(retried_counts, vec![4, 1, 6, 5, 4, 4, 6]);
    // Leave time for connection checkout and handler evaluation before the deadline;
    // the longer SQL sleep still forces cancellation after the candidate is evaluated.
    database.admin.batch_execute(&format!(
        "DROP TRIGGER handler_retry_probe ON registry_data.{}; CREATE FUNCTION registry_internal.handler_sleep_probe() RETURNS trigger LANGUAGE plpgsql AS $body$ BEGIN PERFORM pg_sleep(30); RETURN NEW; END $body$; CREATE TRIGGER handler_sleep_probe BEFORE INSERT ON registry_data.{} FOR EACH ROW EXECUTE FUNCTION registry_internal.handler_sleep_probe()",
        q(&person.physical_table), q(&person.physical_table)
    )).await.unwrap();
    reset_test_action_handler_invocation_count("register-person");
    let timeout_app = configured_app(
        &database,
        registry.clone(),
        identity.clone(),
        None,
        Some(Duration::from_secs(5)),
    );
    let timed_out = send(
        timeout_app,
        "POST",
        simple,
        "absolute-deadline",
        input("6123456789012"),
        "person-registrar",
    )
    .await;
    assert_eq!(
        timed_out.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        timed_out.1
    );
    assert_eq!(timed_out.1["code"], "service.unavailable");
    assert_eq!(
        test_action_handler_invocation_count("register-person"),
        1,
        "one request deadline extends from evaluated candidate into blocked SQL"
    );
    tokio::time::timeout(Duration::from_secs(20), async {
        while database
            .admin
            .query_one(
                "SELECT EXISTS (SELECT 1 FROM pg_stat_activity
                   WHERE datname = current_database() AND wait_event = 'PgSleep')",
                &[],
            )
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the deadline cancels the SQL it left behind");
    assert_eq!(
        retried_counts,
        counts(&database, &registry).await,
        "cancelled SQL cannot commit later"
    );
    database
        .admin
        .batch_execute(&format!(
            "DROP TRIGGER handler_sleep_probe ON registry_data.{}",
            q(&person.physical_table)
        ))
        .await
        .unwrap();
    assert_eq!(
        call(simple, "absolute-deadline", input("6123456789012"))
            .await
            .0,
        StatusCode::OK,
        "timed out key and locks remain recoverable"
    );
    let before_evaluator_timeout = counts(&database, &registry).await;
    reset_test_action_handler_invocation_count("register-person");
    registry_breg::action_handler::expire_next_test_action_handler_during_evaluation(
        "register-person",
    );
    let evaluator_timeout_app = configured_app(
        &database,
        registry.clone(),
        identity,
        None,
        Some(Duration::from_secs(5)),
    );
    let evaluator_started = tokio::time::Instant::now();
    let evaluator = send(
        evaluator_timeout_app,
        "POST",
        simple,
        "evaluator-deadline",
        input("7123456789012"),
        "person-registrar",
    );
    let reactor_progress = async {
        while test_action_handler_invocation_count("register-person") == 0 {
            tokio::task::yield_now().await;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            evaluator_started.elapsed() < Duration::from_secs(4),
            "a paused bounded evaluator must leave the single-thread reactor responsive"
        );
    };
    let (evaluator_timeout, ()) = tokio::join!(evaluator, reactor_progress);
    assert_eq!(
        evaluator_timeout.0,
        StatusCode::SERVICE_UNAVAILABLE,
        "{}",
        evaluator_timeout.1
    );
    assert_eq!(evaluator_timeout.1["code"], "service.unavailable");
    assert!(
        problem_validator.is_valid(&evaluator_timeout.1),
        "{}",
        evaluator_timeout.1
    );
    assert_eq!(test_action_handler_invocation_count("register-person"), 1);
    assert_eq!(before_evaluator_timeout, counts(&database, &registry).await);
    assert_eq!(
        call(simple, "evaluator-deadline", input("7123456789012"))
            .await
            .0,
        StatusCode::OK,
        "active evaluator deadline rolls back the receipt lock and permits a healthy subsequent invocation"
    );
    let clear_conditions = call(
        &format!("{coordinated}/target-conditions"),
        "clear-conditions",
        json!({"input":{"registerId":ID}}),
    )
    .await;
    assert_eq!(clear_conditions.0, StatusCode::OK, "{}", clear_conditions.1);
    let mut clear = coordinated_input("8123456789012", "reg-clear", false);
    clear["input"]["clearRegisterContact"] = json!(true);
    clear["preconditions"] = clear_conditions.1["preconditions"].clone();
    let cleared = call(coordinated, "clear-register-contact", clear).await;
    assert_eq!(cleared.0, StatusCode::OK, "{}", cleared.1);
    assert!(
        coordinated_response_validator.is_valid(&cleared.1),
        "{}",
        cleared.1
    );
    assert_eq!(cleared.1["results"].as_object().unwrap().len(), 2);
    assert_eq!(cleared.1["results"]["register"]["revision"], 3);
    let cleared_register = send(
        app.clone(),
        "GET",
        &format!("/v1/records/registers/{ID}?accessProfile=person-reader"),
        "read-cleared-register",
        Value::Null,
        "person-reader",
    )
    .await;
    assert_eq!(cleared_register.0, StatusCode::OK, "{}", cleared_register.1);
    assert!(cleared_register.1["data"]["domainData"]["lastPerson"].is_null());
    database.cleanup().await;
}

#[derive(Clone, Default)]
struct CapturedHandlerLogs(Arc<Mutex<Vec<u8>>>);

impl io::Write for CapturedHandlerLogs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> tracing_subscriber::fmt::MakeWriter<'writer> for CapturedHandlerLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

fn captured_handler_logs() -> &'static CapturedHandlerLogs {
    static LOGS: OnceLock<CapturedHandlerLogs> = OnceLock::new();
    LOGS.get_or_init(|| {
        let logs = CapturedHandlerLogs::default();
        let subscriber = tracing_subscriber::fmt()
            .json()
            .with_target(false)
            .with_current_span(false)
            .with_span_list(false)
            .with_writer(logs.clone())
            .finish();
        tracing::subscriber::set_global_default(subscriber).unwrap();
        logs
    })
}

#[tokio::test(flavor = "current_thread")]
async fn scripted_create_requires_issued_by_to_match_verified_sub() {
    let _guard = HANDLER_TEST_LOCK.lock().await;
    let project = parse_project_yaml(
        br#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: invitation-registry
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://invitations.example.test
datasets:
  invitations: {}
recordTypes:
  invitation:
    primaryDataset: invitations
    route: invitations
    mutationMode: create-only
    fields:
      - {id: issued-by, type: string, required: true, minimumLength: 1, maximumLength: 255, classification: restricted}
actionPlans:
  issue-plan:
    runtime: rhai
    source: plans/issue.rhai
    entrypoint: plan
    abi: registry.action-plan/v1
actions:
  issue-invitation:
    execution: {mode: immediate}
    inputs:
      - {id: issued-by, type: string, required: true, minimumLength: 1, maximumLength: 255, classification: restricted}
    plan:
      type: scripted
      actionPlan: issue-plan
      inputs: [issued-by]
      writes:
        - id: invitation
          target: {recordType: invitation}
          operation: create
          fields: [issued-by]
accessProfiles:
  registrar:
    default: true
    principalClaim: sub
    actorKind: human
    requiredScopes: [invitations:issue]
    permissions:
      actions:
        - action: issue-invitation
          operations: [invoke]
          targets:
            - recordType: invitation
              rowBoundaries:
                - {field: issued-by, claim: sub, operator: equals}
          results: [invitation]
"#,
    )
    .unwrap();
    let plan = ModuleAssetSource {
        module: None,
        path: "plans/issue.rhai".into(),
        bytes: br#"fn plan(ctx) {
            #{effects: [#{id: "invitation", set: #{"issued-by": ctx.inputs["issued-by"]}}]}
        }"#
        .to_vec(),
    };
    let registry =
        compile_project_with_assets(&project, &[], &[plan], CompileProfile::Authoring).unwrap();
    let subject = "registrar-one";
    let claims = VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        subject,
        BTreeSet::from(["invitations:issue".to_owned()]),
        None,
        BTreeMap::from([(
            "sub".to_owned(),
            VerifiedClaimValue::direct_string(subject).unwrap(),
        )]),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap();
    let fixture = client_http::ClientFixture::start(registry, claims).await;
    let client = registry_platform_httputil::reqwest_client();
    let url = format!("{}/v1/actions/issue-invitation", fixture.http.base_url);
    let issue = |key: &str, issued_by: &str| {
        client
            .post(&url)
            .header("idempotency-key", key)
            .json(&json!({"input": {"issuedBy": issued_by}}))
            .send()
    };
    let invitation = &fixture.registry.entities()["invitation"];
    let issuers = format!(
        "SELECT {} FROM registry_data.{}",
        q(&invitation.fields["issued-by"].physical_name),
        q(&invitation.physical_table),
    );
    let db = &fixture.database.admin;

    let refused = issue("forged-issuer", "registrar-two").await.unwrap();
    assert_eq!(refused.status(), StatusCode::FORBIDDEN);
    assert_eq!(
        refused.json::<Value>().await.unwrap()["code"],
        "write.outside-boundary"
    );
    assert!(db.query(&issuers, &[]).await.unwrap().is_empty());

    let accepted = issue("matching-issuer", subject).await.unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
    let row = db.query_one(&issuers, &[]).await.unwrap();
    assert_eq!(row.get::<_, String>(0), subject);
    fixture.finish().await;
}

fn action_plan_branches_source() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(
            "../../../products/breg/fixtures/action-plan-branches/registry.yaml"
        ))
        .expect("the Action fixture uses the supported YAML subset")
        .expect("the Action fixture is nonempty")
        .to_json_value()
}

fn compile_action_plan_branches(source: &Value) -> registry_breg::CompiledRegistry {
    let project =
        registry_breg::contract::parse_project_json(&serde_json::to_vec(source).unwrap()).unwrap();
    let assets = [
        ModuleAssetSource {
            module: None,
            path: "plans/create.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/fixtures/action-plan-branches/plans/create.rhai"
            )
            .to_vec(),
        },
        ModuleAssetSource {
            module: None,
            path: "plans/invalid-copy.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/fixtures/action-plan-branches/plans/invalid-copy.rhai"
            )
            .to_vec(),
        },
        ModuleAssetSource {
            module: None,
            path: "plans/create-dated-entry.rhai".into(),
            bytes: include_bytes!(
                "../../../products/breg/fixtures/action-plan-branches/plans/create-dated-entry.rhai"
            )
            .to_vec(),
        },
    ];
    compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring).unwrap()
}

fn entry_author_claims() -> VerifiedRequestClaims {
    VerifiedRequestClaims::authenticated_with_actor_kind(
        "sub",
        "author",
        BTreeSet::from(["entries:write".to_owned()]),
        None,
        BTreeMap::new(),
        registry_platform_oidc::ActorKind::Human,
    )
    .unwrap()
}

/// The scripted create as a Proposal that Submit evaluates, with a list of the
/// Records it writes as an ordinary read beside it.
fn proposed_entry_registry() -> registry_breg::CompiledRegistry {
    let mut source = action_plan_branches_source();
    let mut proposal = source["actions"]["create-entry"].clone();
    proposal["execution"] = json!({"mode":"proposal","proposal":{"review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}});
    source["actions"]["propose-entry"] = proposal;
    let targets = json!([{"recordType":"entry","rowBoundaries":"unrestricted"}]);
    let permissions = &mut source["accessProfiles"]["author"]["permissions"];
    permissions["actions"]
        .as_array_mut()
        .unwrap()
        .push(json!({"action":"propose-entry","operations":["start"],"targets":targets}));
    permissions["proposals"] = json!([{"action":"propose-entry","operations":["get","edit","submit","cancel"],"party":"owner","readableInputs":["label"],"writableInputs":["label"],"targets":targets}]);
    permissions["records"] = json!([{"recordType":"entry","operations":["list"],"readableFields":["label"],"rowBoundaries":"unrestricted"}]);
    compile_action_plan_branches(&source)
}

async fn start_entry_proposal(
    fixture: &client_http::ClientFixture,
    label: &str,
) -> registry_breg_client::BRegProposal {
    let client = &fixture.http.client;
    let metadata = client
        .registry_contract(Some("author"))
        .await
        .unwrap()
        .value;
    let action = metadata.select_action("propose-entry", "author").unwrap();
    let request = registry_breg_client::BRegActionInvocationRequest::new(
        &action,
        json!({"label": label}).as_object().unwrap().clone(),
        None,
    )
    .unwrap();
    client
        .start_proposal(
            &action,
            &request,
            &registry_breg_client::BRegIdempotencyKey::parse("entry-start").unwrap(),
        )
        .await
        .unwrap()
        .value
}

/// One Submit attempt. The SDK client retries an unavailable service, which
/// would hide the answer of a single attempt.
async fn submit_request(
    fixture: &client_http::ClientFixture,
    draft: &registry_breg_client::BRegProposal,
    key: &str,
) -> Request<Body> {
    let path = format!("/v1/proposals/{}", draft.id());
    let document: Value = registry_platform_httputil::reqwest_client()
        .get(format!(
            "{}{path}?accessProfile=author",
            fixture.http.base_url
        ))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let mut request = Request::post(format!("{path}/submit?accessProfile=author"))
        .header("content-type", "application/json")
        .header("idempotency-key", key)
        .header(
            "if-match",
            document["links"]["submit"]["ifMatch"].as_str().unwrap(),
        )
        .body(Body::from("{}"))
        .unwrap();
    request.extensions_mut().insert(entry_author_claims());
    request
}

async fn handler_started(action_id: &str) {
    while registry_breg::action_handler::test_action_handler_invocation_count(action_id) == 0 {
        tokio::task::yield_now().await;
    }
}

async fn submission_count(fixture: &client_http::ClientFixture) -> i64 {
    fixture
        .database
        .admin
        .query_one(
            "SELECT count(*) FROM registry_internal.registry_proposal_submissions",
            &[],
        )
        .await
        .unwrap()
        .get(0)
}

#[tokio::test(flavor = "current_thread")]
async fn a_submit_leaves_the_async_thread_free_while_its_handler_computes() {
    use registry_breg_client::{BRegIdempotencyKey, BRegProposalState};
    let _guard = HANDLER_TEST_LOCK.lock().await;
    let timeout = Duration::from_secs(3);
    let fixture = client_http::ClientFixture::start_with_mutations(
        proposed_entry_registry(),
        entry_author_claims(),
        |mutations| mutations.with_action_timeout_for_test(timeout),
    )
    .await;
    let client = &fixture.http.client;
    let draft = start_entry_proposal(&fixture, "Computed").await;
    let submit = client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse("entry-submit").unwrap(),
        )
        .unwrap();

    registry_breg::action_handler::reset_test_action_handler_invocation_count("propose-entry");
    registry_breg::action_handler::expire_next_test_action_handler_during_evaluation(
        "propose-entry",
    );
    let request = submit_request(&fixture, &draft, "entry-submit").await;
    let mut app = router(fixture.service());
    let started = tokio::time::Instant::now();
    let response = app.call(request);
    tokio::pin!(response);
    tokio::select! {
        answered = &mut response => panic!("the Submit answered first: {answered:?}"),
        () = handler_started("propose-entry") => {}
    }
    let read = async {
        let listed = registry_platform_httputil::reqwest_client()
            .get(format!("{}/v1/records/entries", fixture.http.base_url))
            .send()
            .await
            .unwrap();
        assert_eq!(listed.status().as_u16(), 200);
        started.elapsed()
    };
    let (expired, read_after) = tokio::join!(response, read);
    assert!(
        read_after < timeout,
        "a Record read answers while a Submit on the same thread still computes: {read_after:?}"
    );
    let expired = expired.unwrap();
    assert_eq!(expired.status(), StatusCode::SERVICE_UNAVAILABLE);
    let expired = to_bytes(expired.into_body(), 128 * 1024).await.unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&expired).unwrap()["code"],
        "service.unavailable",
        "a handler that reaches the request deadline keeps its answer"
    );
    let current = client.read_proposal(&draft).await.unwrap().value;
    assert_eq!(current.state(), BRegProposalState::Draft);
    assert_eq!(submission_count(&fixture).await, 0);

    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    assert_eq!(submission_count(&fixture).await, 1);
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn a_submit_whose_caller_left_during_the_computation_settles_nothing() {
    use registry_breg_client::{BRegIdempotencyKey, BRegProposalState};
    let _guard = HANDLER_TEST_LOCK.lock().await;
    let fixture =
        client_http::ClientFixture::start(proposed_entry_registry(), entry_author_claims()).await;
    let client = &fixture.http.client;
    let draft = start_entry_proposal(&fixture, "Abandoned").await;
    let request = submit_request(&fixture, &draft, "entry-submit").await;
    // In process, so leaving is dropping the request future at a known point.
    let mut app = router(fixture.service());
    registry_breg::action_handler::reset_test_action_handler_invocation_count("propose-entry");
    tokio::select! {
        answered = app.call(request) => panic!("the Submit answered first: {answered:?}"),
        () = handler_started("propose-entry") => {}
    }

    let submit = client
        .prepare_proposal(
            &draft,
            "submit",
            json!({}),
            &BRegIdempotencyKey::parse("entry-submit").unwrap(),
        )
        .unwrap();
    assert_eq!(
        client.read_proposal(&draft).await.unwrap().value.state(),
        BRegProposalState::Draft
    );
    assert_eq!(submission_count(&fixture).await, 0);
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    assert_eq!(
        registry_breg::action_handler::test_action_handler_invocation_count("propose-entry"),
        2,
        "the same key computes again instead of replaying the abandoned Submit"
    );
    assert_eq!(submission_count(&fixture).await, 1);
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn absent_optional_copy_has_the_same_safe_failure_at_invoke_and_submit() {
    use registry_breg_client::{BRegActionInvocationRequest, BRegIdempotencyKey, BRegProblemCode};
    let _guard = HANDLER_TEST_LOCK.lock().await;
    let logs = captured_handler_logs();
    let mut source = action_plan_branches_source();
    source["actions"]["invalid-copy"]["inputs"].as_array_mut().unwrap().push(
        json!({"id":"private-data","type":"string","maximumLength":64,"classification":"internal"}),
    );
    source["actions"]["invalid-copy"]["plan"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!("private-data"));
    let mut proposal = source["actions"]["invalid-copy"].clone();
    proposal["execution"] = json!({"mode":"proposal","proposal":{"review":{"type":"none"},"application":{"mode":"manual"},"retention":{"mode":"operator-erase"}}});
    source["actions"]["invalid-proposal"] = proposal;
    source["accessProfiles"]["author"]["permissions"]["actions"].as_array_mut().unwrap().push(json!({"action":"invalid-proposal","operations":["start"],"targets":[{"recordType":"entry","rowBoundaries":"unrestricted"}]}));
    source["accessProfiles"]["author"]["permissions"]["proposals"] = json!([{"action":"invalid-proposal","operations":["get","edit","submit","cancel"],"party":"owner","readableInputs":["note","private-data"],"writableInputs":["note","private-data"],"targets":[{"recordType":"entry","rowBoundaries":"unrestricted"}]}]);
    let registry = compile_action_plan_branches(&source);
    let claims = entry_author_claims();
    let fixture = client_http::ClientFixture::start(registry, claims).await;
    let client = &fixture.http.client;
    let metadata = client
        .registry_contract(Some("author"))
        .await
        .unwrap()
        .value;
    logs.0.lock().unwrap().clear();
    for id in ["invalid-copy", "invalid-proposal"] {
        let action = metadata.select_action(id, "author").unwrap();
        let request = BRegActionInvocationRequest::new(
            &action,
            json!({"privateData":"private-planner-value-canary"})
                .as_object()
                .unwrap()
                .clone(),
            None,
        )
        .unwrap();
        let key = BRegIdempotencyKey::parse(id).unwrap();
        let error = if id == "invalid-copy" {
            client
                .invoke_action(&action, &request, &key)
                .await
                .unwrap_err()
        } else {
            let draft = client
                .start_proposal(&action, &request, &key)
                .await
                .unwrap()
                .value;
            let submit = client
                .prepare_proposal(
                    &draft,
                    "submit",
                    json!({}),
                    &BRegIdempotencyKey::parse("invalid-submit").unwrap(),
                )
                .unwrap();
            client.execute_proposal(&submit).await.unwrap_err()
        };
        assert_eq!(
            error.problem_code(),
            Some(BRegProblemCode::ActionHandlerFailed)
        );
        assert!(!format!("{error:?} {error}").contains("private-planner-value-canary"));
    }
    let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    assert!(!captured.contains("private-planner-value-canary"));
    let failures = captured
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["fields"]["message"] == "action handler produced no effects")
        .collect::<Vec<_>>();
    assert_eq!(failures.len(), 2);
    for (entry, phase) in failures.iter().zip(["invoke", "submit"]) {
        assert_eq!(entry["fields"]["phase"], phase);
        assert_eq!(entry["fields"]["plan_id"], "invalid-copy-plan");
        assert_eq!(entry["fields"]["slot_id"], "entry");
        assert_eq!(entry["fields"]["field_id"], "label");
    }
    let count: i64 = fixture
        .database
        .admin
        .query_one(
            &format!(
                "SELECT count(*) FROM registry_data.\"{}\"",
                fixture.registry.entities()["entry"].physical_table
            ),
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert_eq!(count, 0);
    fixture.finish().await;
}

#[tokio::test(flavor = "current_thread")]
async fn action_handler_faults_log_only_compiled_locations_and_static_causes() {
    let _test_guard = HANDLER_TEST_LOCK.lock().await;
    let logs = captured_handler_logs();
    let (database, registry, identity) = setup_with_handler_source(Some(
        r#"fn plan(ctx) {
            if ctx.inputs.identifier == "0123456789012" {
                return #{effects: [#{id: "person", set: #{
                    identifier: ctx.inputs.identifier, "display-name": false
                }}]};
            }
            throw ctx.inputs;
        }"#,
    ))
    .await;
    let app = app(&database, registry.clone(), identity, None);
    logs.0.lock().unwrap().clear();
    let before = counts(&database, &registry).await;
    for identifier in ["0123456789012", "1123456789012"] {
        let attempts = record_phase_count(&database, "attempt");
        let mut body = input(identifier);
        body["input"]["givenName"] = json!("private-input-canary");
        let failed = send(
            app.clone(),
            "POST",
            "/v1/actions/register-person",
            identifier,
            body,
            "person-registrar",
        )
        .await;
        assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", failed.1);
        assert_eq!(failed.1["code"], "action.handler-failed");
        assert_eq!(
            failed.1["detail"],
            "The action handler could not produce an accepted result."
        );
        assert!(!failed.1.to_string().contains("private-input-canary"));
        assert_eq!(record_phase_count(&database, "attempt"), attempts + 1);
    }
    assert_eq!(before, counts(&database, &registry).await);
    assert_eq!(record_phase_count(&database, "terminal"), 0);
    let captured = String::from_utf8(logs.0.lock().unwrap().clone()).unwrap();
    for forbidden in [
        "private-input-canary",
        "0123456789012",
        "1123456789012",
        "throw ctx.inputs",
    ] {
        assert!(!captured.contains(forbidden));
    }
    let handler_logs = captured
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .filter(|entry| entry["fields"]["message"] == "action handler produced no effects")
        .collect::<Vec<_>>();
    assert_eq!(handler_logs.len(), 2);
    let field_failure = &handler_logs[0]["fields"];
    assert_eq!(field_failure["action_id"], "register-person");
    assert_eq!(field_failure["slot_id"], "person");
    assert_eq!(field_failure["field_id"], "display-name");
    assert_eq!(
        field_failure["cause"],
        "Use a value matching the declared field type and bounds."
    );
    assert_eq!(
        handler_logs[1]["fields"]["handler_failure"],
        "action.handler.execution"
    );
    database.cleanup().await;
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_handler_output_wins_over_a_failed_field_guard() {
    let _test_guard = HANDLER_TEST_LOCK.lock().await;
    let (database, registry, identity) = setup_with_coordinated_handler_source(
        r#"fn plan(ctx) {
            #{effects: [#{id: "person", set: #{
                identifier: ctx.inputs.identifier, "display-name": false
            }}]}
        }"#,
    )
    .await;
    let register = &registry.entities()["register"];
    database
        .admin
        .execute(
            &format!(
                "UPDATE registry_data.{} SET {} = false WHERE record_id = $1",
                q(&register.physical_table),
                q(&register.fields["active"].physical_name)
            ),
            &[&Uuid::parse_str(ID).unwrap()],
        )
        .await
        .unwrap();
    let app = app(&database, registry.clone(), identity, None);
    let condition = send(
        app.clone(),
        "POST",
        "/v1/actions/register-person-with-registration/target-conditions",
        "handler-before-guard-condition",
        json!({"input":{"registerId":ID}}),
        "person-registrar",
    )
    .await;
    assert_eq!(condition.0, StatusCode::OK, "{}", condition.1);
    let mut body = input("0123456789012");
    body["input"]["registerId"] = json!(ID);
    body["input"]["registrationCode"] = json!("reg-order");
    body["input"]["recordRegistration"] = json!(false);
    body["input"]["updateRegister"] = json!(false);
    body["preconditions"] = condition.1["preconditions"].clone();
    let before = counts(&database, &registry).await;
    let failed = send(
        app,
        "POST",
        "/v1/actions/register-person-with-registration",
        "handler-before-guard",
        body,
        "person-registrar",
    )
    .await;
    assert_eq!(failed.0, StatusCode::INTERNAL_SERVER_ERROR, "{}", failed.1);
    assert_eq!(failed.1["code"], "action.handler-failed");
    assert_eq!(before, counts(&database, &registry).await);
    database.assert_every_audit_request_answered_once();
    database.cleanup().await;
}

/// How many captured audit records carry one BReg record phase.
fn record_phase_count(database: &TestDatabase, phase: &str) -> usize {
    database
        .audit_records()
        .iter()
        .filter(|record| record["phase"] == phase)
        .count()
}

fn app_with_fault(
    database: &TestDatabase,
    registry: Arc<registry_breg::CompiledRegistry>,
    identity: ExpectedRegistryIdentity,
    fault: MutationFaultPoint,
) -> axum::Router {
    app(database, registry, identity, Some(fault))
}

fn event_destinations(
    registry: &registry_breg::CompiledRegistry,
) -> registry_breg::event_destination::ActivatedEventDestinationRegistry {
    let scratch = tempfile::tempdir().expect("private destination fixture");
    let root = scratch
        .path()
        .canonicalize()
        .expect("canonical temporary directory");
    let key = root.join("event-key");
    std::fs::write(&key, [0x65; 32]).expect("synthetic event key writes");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600))
            .expect("key is private");
    }
    let config = json!({
        "apiVersion":"id.registrystack.org/formats/breg/runtime/v1",
        "kind":"BRegRuntimeConfig",
        "listener":{"bind":"127.0.0.1:8080","tlsTermination":"loopback-plaintext"},
        "identity":{"environment":"local", "instanceId":"facility-test", "databaseId":"facility-test"},
        "secretProviders":{"file":{"root":root}},
        "database":{
            "runtimeUrlRef":"secret:file/database-url", "migrationUrlRef":"secret:file/migration-url",
            "pool":{"maximumConnections":4,"waitTimeoutMilliseconds":1000,"createTimeoutMilliseconds":1000,"recycleTimeoutMilliseconds":1000},
            "roles":{"migration":"registry_migration","runtime":"registry_runtime"}
        },
        "package":{"root":root},
        "authentication":{
            "oidc":{
                "issuers":{"primary":{
                    "issuer":"https://issuer.example", "audience":"urn:breg:handler-test", "allowedAlgorithm":"EdDSA", "accessTokenType":"JWT",
                    "scopeClaim":"scope", "scopeSeparator":" ", "allowedClients":"unrestricted", "maximumTokenLifetimeSeconds":300, "leewayMilliseconds":60000,
                    "jwksCache":{"cacheTtlSeconds":600,"negativeCacheTtlSeconds":60,"refreshCooldownSeconds":30,"maximumDocumentBytes":65536,"attemptTimeoutMilliseconds":5000,"outageToleranceSeconds":900}
                }}
            },
            "authorityClaims":{"principal":"registry_principal", "purpose":"purpose"}
        },
        "audit":{"hashKeyRef":"secret:file/audit-key","path":root.join("audit").join("audit.jsonl"), "retentionDays": 90},
        "cursor":{"secretRef":"secret:file/cursor-key", "maximumAgeSeconds":300},
        "destinations":{"hooks":{"person-events":{
            "origin":"https://consumer.example/", "path":"/events", "networkProfile":"production-https", "dnsFamily":"dual-stack-strict",
            "allowedPrivateCidrs":[], "hmacSha256KeyRef":"secret:file/event-key", "classificationCeiling":"internal",
            "deliveryCeilings":{"attemptTimeoutMilliseconds":5000,"maximumAttempts":5}
        }}},
        "operationalTimeouts":{"httpRequestMilliseconds":10000,"shutdownGraceMilliseconds":30000,"recordLockMilliseconds":5000,"migrationLockMilliseconds":30000,"migrationStatementMilliseconds":60000}
    });
    registry_breg::runtime_config::parse_runtime_config(
        &config.to_string(),
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("normal destination configuration parses")
    .activate_event_destinations(registry)
    .expect("exact logical destination activates")
}
