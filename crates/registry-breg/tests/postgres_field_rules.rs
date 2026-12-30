// SPDX-License-Identifier: Apache-2.0

//! Live PostgreSQL 17 integration tests for conditional field rules
//! (`requiredWhen` / `allowedWhen`, issue #3523).

#![cfg(all(feature = "postgres-test", feature = "tooling"))]

#[path = "support/postgres_harness.rs"]
#[allow(dead_code)]
mod postgres_harness;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{to_bytes, Body};
use axum::http::{HeaderName, HeaderValue, Method, Request, StatusCode};
use base64::{engine::general_purpose::STANDARD, Engine as _};
use postgres_harness::TestDatabase;
use registry_breg::api::{
    router, HttpService, ReadRuntimeIdentity, ReadinessProbe, ServiceFuture, VerifiedClaimValue,
    VerifiedRequestClaims,
};
use registry_breg::compiler::{compile_project, module_digest, CompileProfile};
use registry_breg::contract::{parse_module_yaml, parse_project_json};
use registry_breg::correlation::RequestCorrelation;
use registry_breg::cursor::CursorCodec;
use registry_breg::field_encryption::{FieldEncryptionProvider, FieldEncryptionService};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, FieldRuleImpact, MigrationError,
};
use registry_breg::migration_plan::{
    AffectedRowBounds, ArtifactDigestBinding, MigrationRehearsalReceipt, RehearsalFixture,
    RehearsalRowAssertion, ReviewedChangeCover, ReviewedMigrationAssertionDescriptor,
    ReviewedMigrationDescriptor, ReviewedMigrationFile, ReviewedMigrationObject,
    ReviewedMigrationObjectKind, ReviewedMigrationRecovery, ReviewedMigrationSource,
    ReviewedMigrationStepDescriptor,
};
use registry_breg::package::{
    compiled_registry_change_set, load_package, prepare_package, CompiledRegistryChangeClass,
    PackageBuildRequest, PackageLoadContext, PackageMigrationPlanInput, PackageModuleSource,
    PackageSourceFile,
};
use registry_breg::postgres::{
    initialize_compiled_registry_state_for_test, install_compiled_schema,
    managed_schema_fingerprint, ExpectedManagedCatalog, ExpectedRegistryIdentity,
    PostgresRecordMutationService, PostgresRecordReadService, RegistryLockKey,
    RegistryStateTestIdentity,
};
use registry_platform_audit::AuditProfile;
use registry_platform_config::{SecretProvider, SecretReference, SecretResolver};
use serde_json::{json, Value};
use tokio_postgres::error::SqlState;
use tower::Service as _;
use zeroize::Zeroizing;

const INSTANCE_ID: &str = "field-rules-instance";
const DATABASE_ID: &str = "field-rules-database";
const SOURCE_REVISION: &str = "compiler-source-revision";
const PRINCIPAL: &str = "field-rules-principal";

struct AlwaysReady;

impl ReadinessProbe for AlwaysReady {
    fn is_ready(&self) -> ServiceFuture<'_, bool> {
        Box::pin(async { true })
    }
}

fn test_cursor_codec() -> Arc<CursorCodec> {
    Arc::new(
        CursorCodec::new(Zeroizing::new(vec![0x63; 32]), Duration::from_secs(300))
            .expect("test cursor key is valid"),
    )
}

fn claims_with_scopes(zone: &str, scopes: &[&str]) -> VerifiedRequestClaims {
    claims_for(PRINCIPAL, zone, scopes)
}

fn claims_for(principal: &str, zone: &str, scopes: &[&str]) -> VerifiedRequestClaims {
    let mut direct_claims = std::collections::BTreeMap::new();
    direct_claims.insert(
        "jurisdiction".to_owned(),
        VerifiedClaimValue::direct_string(zone).expect("direct claim"),
    );
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        principal,
        scopes
            .iter()
            .map(|s| (*s).to_owned())
            .collect::<BTreeSet<_>>(),
        Some("case-management".to_owned()),
        direct_claims,
    )
    .expect("verified claims")
}

async fn send(
    app: &axum::Router,
    method: Method,
    uri: &str,
    claims: VerifiedRequestClaims,
    headers: &[(&str, &str)],
    body: Vec<u8>,
) -> axum::response::Response {
    let mut request = Request::builder()
        .method(method)
        .uri(uri)
        .body(Body::from(body))
        .expect("request builds");
    for (name, value) in headers {
        request.headers_mut().append(
            HeaderName::from_bytes(name.as_bytes()).expect("header name"),
            HeaderValue::from_str(value).expect("header value"),
        );
    }
    request.extensions_mut().insert(claims);
    let mut app = app.clone();
    app.call(request).await.expect("router responds")
}

struct Resp {
    status: StatusCode,
    etag: Option<String>,
    body: Value,
}

async fn read_resp(response: axum::response::Response) -> Resp {
    let status = response.status();
    let etag = response
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned);
    let bytes = to_bytes(response.into_body(), 2 * 1024 * 1024)
        .await
        .expect("body reads");
    let body = serde_json::from_slice(&bytes).expect("JSON body parses");
    Resp { status, etag, body }
}

async fn build_app(
    database: &TestDatabase,
    project_json: Value,
    package_id: &str,
    enable_field_encryption: bool,
) -> (
    axum::Router,
    registry_breg::postgres::RuntimePool,
    Arc<registry_breg::CompiledRegistry>,
    ExpectedRegistryIdentity,
    Option<tempfile::TempDir>,
) {
    let bytes = serde_json::to_vec(&project_json).expect("project JSON serializes");
    let project = parse_project_json(&bytes).expect("project JSON parses");
    let compiled = Arc::new(
        compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles"),
    );

    let (migration, migration_task) = database.connect_migration().await;
    database.provision_policy_roles(&compiled).await;
    install_compiled_schema(&migration, &compiled, &database.runtime_role)
        .await
        .expect("migration installs compiled schema");
    let identity = initialize_compiled_registry_state_for_test(
        &migration,
        &database.runtime_role,
        &compiled,
        RegistryStateTestIdentity {
            package_id,
            database_id: DATABASE_ID,
            label: "field-rules-package-1",
        },
    )
    .await
    .expect("migration initializes state");

    let (field_encryption, secret_dir) = if enable_field_encryption {
        let dir = tempfile::Builder::new()
            .prefix("breg-field-rules-dek-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("temp dir canonicalizes"),
            )
            .expect("secret tempdir creates");
        let dek_path = dir.path().join("field-dek");
        std::fs::write(
            &dek_path,
            format!("{}\n", STANDARD.encode([0x42_u8; 32])).as_bytes(),
        )
        .expect("DEK file writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            std::fs::set_permissions(&dek_path, std::fs::Permissions::from_mode(0o600))
                .expect("DEK file permissions set to 0600");
        }
        let dek_ref =
            SecretReference::parse("secret:file/field-dek").expect("DEK reference parses");
        let secrets = SecretResolver::new([SecretProvider::File], dir.path())
            .expect("secret resolver builds");
        let service = Arc::new(
            FieldEncryptionService::activate(
                &FieldEncryptionProvider::LocalFile { dek_ref },
                package_id,
                &identity.package_digest,
                &secrets,
                &migration,
            )
            .await
            .expect("field encryption activates"),
        );
        (Some(service), Some(dir))
    } else {
        (None, None)
    };
    migration_task.abort();

    let lock_key = RegistryLockKey::derive(package_id).expect("lock key derives");
    let (app, pool) = serve(
        database,
        compiled.clone(),
        &identity,
        lock_key,
        field_encryption,
    );
    (app, pool, compiled, identity, secret_dir)
}

/// Longer than a test holds a lock that others wait for.
const LOCK_TIMEOUT: Duration = Duration::from_secs(10);

/// The Record routes of `compiled` as `identity` activated it.
fn serve(
    database: &TestDatabase,
    compiled: Arc<registry_breg::CompiledRegistry>,
    identity: &ExpectedRegistryIdentity,
    lock_key: RegistryLockKey,
    field_encryption: Option<Arc<FieldEncryptionService>>,
) -> (axum::Router, registry_breg::postgres::RuntimePool) {
    let pool = database.runtime_config.build_pool().expect("pool builds");
    let cursors = test_cursor_codec();
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
            .expect("audit profile builds"),
    );
    let mut records = PostgresRecordReadService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        lock_key,
        Duration::from_secs(2),
        audit.clone(),
        cursors.clone(),
    );
    let mut mutations = PostgresRecordMutationService::new(
        pool.clone(),
        compiled.clone(),
        identity.clone(),
        INSTANCE_ID,
        lock_key,
        LOCK_TIMEOUT,
        audit,
    );
    let http_field_encryption = field_encryption.clone();
    if let Some(service) = field_encryption {
        records = records.with_field_encryption(service.clone());
        mutations = mutations.with_field_encryption(service);
    }
    let read_identity = ReadRuntimeIdentity {
        package_revision: identity.activation_id.clone(),
        schema_fingerprint: identity.schema_fingerprint.clone(),
    };
    let mut http_service = HttpService::new(
        compiled,
        read_identity,
        Arc::new(records),
        Arc::new(AlwaysReady),
        cursors,
    )
    .with_postgres_mutations(Arc::new(mutations));
    if let Some(service) = http_field_encryption {
        http_service = http_service.with_field_encryption(service);
    }
    (router(Arc::new(http_service)), pool)
}

fn person_project_json(encrypt_spouse: bool) -> Value {
    let spouse_class = if encrypt_spouse {
        "restricted"
    } else {
        "internal"
    };
    let mut project = json!({
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {
            "id": "field-rules-pg",
            "version": "1",
            "defaultLanguage": "en",
            "canonicalBaseIri": "https://field-rules.example.test",
            "timezone": "UTC"
        },
        "datasets": {
            "people": {}
        },
        "vocabularies": {
            "marital-statuses": {
                "values": ["single", "married", "widowed"]
            },
            "vital-statuses": {
                "values": ["alive", "deceased"]
            }
        },
        "recordTypes": {
            "person": {
                "primaryDataset": "people",
                "route": "people",
                "mutationMode": "mutable",
                "classification": "internal",
                "fields": [
                    {
                        "id": "jurisdiction",
                        "type": "string",
                        "maximumLength": 32,
                        "required": true,
                        "classification": "internal"
                    },
                    {
                        "id": "marital-status",
                        "type": "vocabulary-code",
                        "vocabulary": "marital-statuses",
                        "classification": "internal"
                    },
                    {
                        "id": "spouse-name",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": spouse_class,
                        "encrypted": encrypt_spouse,
                        "requiredWhen": { "field": "marital-status", "equals": "married" },
                        "allowedWhen": { "field": "marital-status", "equals": "married" }
                    },
                    {
                        "id": "vital-status",
                        "type": "vocabulary-code",
                        "vocabulary": "vital-statuses",
                        "classification": "internal"
                    },
                    {
                        "id": "date-of-death",
                        "type": "date",
                        "classification": "internal",
                        "allowedWhen": { "field": "vital-status", "equals": "deceased" }
                    }
                ]
            }
        },
        "actions": {
            "intake-person": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                    { "id": "spouse", "type": "string", "maximumLength": 80, "classification": spouse_class }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "create-person",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" },
                            "marital-status": { "fromInput": "status" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    }]
                }
            },
            "schedule-review": {
                "execution": { "mode": "immediate" },
                "inputs": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "effective-date", "type": "date", "classification": "internal" },
                    {
                        "id": "retro-reason",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": "internal",
                        "requiredWhen": { "field": "effective-date", "lessThan": { "today": {} } },
                        "allowedWhen": { "field": "effective-date", "lessThan": { "today": {} } }
                    }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "create-person",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" }
                        }
                    }]
                }
            }
        },
        "accessProfiles": {
            "registrar": {
                "default": true,
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:write"],
                "requiredPurposes": ["case-management"],
                "permissions": {
                    "records": [{
                        "recordType": "person",
                        "operations": ["create", "get", "patch", "list"],
                        "readableFields": ["jurisdiction", "marital-status", "spouse-name", "vital-status", "date-of-death"],
                        "writableFields": ["jurisdiction", "marital-status", "spouse-name", "vital-status", "date-of-death"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }],
                    "actions": [
                        {
                            "action": "schedule-review",
                            "operations": ["invoke"],
                            "targets": [{
                                "recordType": "person",
                                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                            }]
                        }
                    ]
                }
            },
            "limited-reader": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["records:read"],
                "requiredPurposes": ["case-management"],
                "permissions": {
                    "records": [{
                        "recordType": "person",
                        "operations": ["get", "list"],
                        "readableFields": ["jurisdiction", "spouse-name"],
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }]
                }
            },
            "intake-action": {
                "principalClaim": "registry_principal",
                "requiredScopes": ["actions:intake"],
                "requiredPurposes": ["case-management"],
                "permissions": {
                    "actions": [{
                        "action": "intake-person",
                        "operations": ["invoke"],
                        "targets": [{
                            "recordType": "person",
                            "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                        }]
                    }]
                }
            }
        }
    });
    if !encrypt_spouse {
        let actions = project["actions"].as_object_mut().unwrap();
        actions.insert(
            "propose-person".to_owned(),
            json!({
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": { "type": "none" },
                        "application": { "mode": "manual" },
                        "retention": { "mode": "operator-erase" }
                    }
                },
                "inputs": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "status", "type": "vocabulary-code", "vocabulary": "marital-statuses", "classification": "internal" },
                    { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "create-person",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" },
                            "marital-status": { "fromInput": "status" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    }]
                }
            }),
        );
        // Literal marital-status prevents 1:1 derived input rules on `spouse`, so
        // Proposal Submit exercises the non-owner `jsonb_populate_record` check.
        actions.insert(
            "propose-single-with-spouse".to_owned(),
            json!({
                "execution": {
                    "mode": "proposal",
                    "proposal": {
                        "review": { "type": "none" },
                        "application": { "mode": "manual" },
                        "retention": { "mode": "operator-erase" }
                    }
                },
                "inputs": [
                    { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
                    { "id": "spouse", "type": "string", "maximumLength": 80, "classification": "internal" }
                ],
                "plan": {
                    "type": "fixed",
                    "effects": [{
                        "id": "create-person",
                        "operation": "create",
                        "target": { "recordType": "person" },
                        "set": {
                            "jurisdiction": { "fromInput": "jurisdiction" },
                            "marital-status": { "value": "single" },
                            "spouse-name": { "fromInput": "spouse" }
                        }
                    }]
                }
            }),
        );
        let registrar_perms = project["accessProfiles"]["registrar"]["permissions"]
            .as_object_mut()
            .unwrap();
        let registrar_actions = registrar_perms["actions"].as_array_mut().unwrap();
        registrar_actions.push(json!({
            "action": "propose-person",
            "operations": ["start"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }));
        registrar_actions.push(json!({
            "action": "propose-single-with-spouse",
            "operations": ["start"],
            "targets": [{
                "recordType": "person",
                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
            }]
        }));
        registrar_perms.insert(
            "proposals".to_owned(),
            json!([
                {
                    "action": "propose-person",
                    "operations": ["get", "edit", "submit", "cancel"],
                    "party": "owner",
                    "readableInputs": ["jurisdiction", "status", "spouse"],
                    "writableInputs": ["jurisdiction", "status", "spouse"],
                    "targets": [{
                        "recordType": "person",
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }]
                },
                {
                    "action": "propose-single-with-spouse",
                    "operations": ["get", "edit", "submit", "cancel"],
                    "party": "owner",
                    "readableInputs": ["jurisdiction", "spouse"],
                    "writableInputs": ["jurisdiction", "spouse"],
                    "targets": [{
                        "recordType": "person",
                        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                    }]
                }
            ]),
        );
        project["accessProfiles"]
            .as_object_mut()
            .unwrap()
            .insert(
                "intake-proposal".to_owned(),
                json!({
                    "principalClaim": "registry_principal",
                    "requiredScopes": ["proposals:intake"],
                    "requiredPurposes": ["case-management"],
                    "permissions": {
                        "actions": [{
                            "action": "propose-person",
                            "operations": ["start"],
                            "targets": [{
                                "recordType": "person",
                                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                            }]
                        }],
                        "proposals": [{
                            "action": "propose-person",
                            "operations": ["get", "edit", "submit", "cancel"],
                            "party": "owner",
                            "readableInputs": ["jurisdiction", "status", "spouse"],
                            "writableInputs": ["jurisdiction", "status", "spouse"],
                            "targets": [{
                                "recordType": "person",
                                "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
                            }]
                        }]
                    }
                }),
            );
    }
    project
}

fn assert_field_rule_problem(
    resp: &Resp,
    expected_rule: &str,
    expected_field_path: &str,
    expected_constraint_id: &str,
    expected_field: &str,
    forbidden_substrings: &[&str],
) {
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(resp.body["code"], "field.rule-failed", "{}", resp.body);
    assert_eq!(resp.body["rule"], expected_rule, "{}", resp.body);
    assert_eq!(resp.body["fieldPath"], expected_field_path, "{}", resp.body);
    assert_eq!(
        resp.body["constraint"],
        json!({
            "recordType": "person",
            "constraintId": expected_constraint_id,
            "field": expected_field
        }),
        "{}",
        resp.body
    );
    let rendered = serde_json::to_string(&resp.body).unwrap();
    for forbidden in forbidden_substrings {
        assert!(
            !rendered.contains(forbidden),
            "problem body must not leak `{forbidden}`: {rendered}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn direct_create_and_patch_enforce_null_controlling_matrix_and_filter_profile_schema() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let claims = claims_with_scopes("zone-a", &["records:write"]);

    // Null controlling + empty governed -> ACCEPTED (201).
    let created = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "m-null-ok"),
            ],
            serde_json::to_vec(&json!({ "data": { "jurisdiction": "zone-a" } })).unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let record_id = created.body["data"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let etag = created.etag.expect("create returns ETag");

    // Null controlling + set governed -> REFUSED allowed-when (no leak of marital-status or values).
    let null_set = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "m-null-set"),
            ],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "spouseName": "spouse-canary" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &null_set,
        "allowed-when",
        "/spouseName",
        "spouse-name.allowed-when",
        "spouse-name",
        &[
            "marital-status",
            "maritalStatus",
            "spouse-canary",
            "married",
        ],
    );

    // "married" + empty governed -> REFUSED required-when.
    let married_empty = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "m-married-empty"),
            ],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "maritalStatus": "married" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &married_empty,
        "required-when",
        "/spouseName",
        "spouse-name.required-when",
        "spouse-name",
        &["marital-status", "maritalStatus", "married"],
    );

    // "married" + set governed -> ACCEPTED (201).
    let married_ok = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[("content-type", "application/json"), ("idempotency-key", "m-married-ok")],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "maritalStatus": "married", "spouseName": "Alex" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        married_ok.status,
        StatusCode::CREATED,
        "{}",
        married_ok.body
    );

    // "single" + set governed -> REFUSED allowed-when.
    let single_set = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[("content-type", "application/json"), ("idempotency-key", "m-single-set")],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "maritalStatus": "single", "spouseName": "single-canary" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &single_set,
        "allowed-when",
        "/spouseName",
        "spouse-name.allowed-when",
        "spouse-name",
        &["marital-status", "maritalStatus", "single-canary", "single"],
    );

    // Patch: null controlling + set dateOfDeath -> REFUSED allowed-when.
    let patch_death_refused = read_resp(
        send(
            &app,
            Method::PATCH,
            &format!("/v1/records/people/{record_id}"),
            claims.clone(),
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "p-death-null-set"),
                ("if-match", &etag),
            ],
            serde_json::to_vec(&json!([
                { "op": "add", "path": "/data/dateOfDeath", "value": "2025-01-10" }
            ]))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &patch_death_refused,
        "allowed-when",
        "/dateOfDeath",
        "date-of-death.allowed-when",
        "date-of-death",
        &["vital-status", "vitalStatus", "2025-01-10", "deceased"],
    );

    // Patch: set married + spouseName -> ACCEPTED (200).
    let patched = read_resp(
        send(
            &app,
            Method::PATCH,
            &format!("/v1/records/people/{record_id}"),
            claims.clone(),
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "p-married-ok"),
                ("if-match", &etag),
            ],
            serde_json::to_vec(&json!([
                { "op": "add", "path": "/data/maritalStatus", "value": "married" },
                { "op": "add", "path": "/data/spouseName", "value": "Jordan" }
            ]))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(patched.status, StatusCode::OK, "{}", patched.body);
    let etag2 = patched.etag.expect("patch returns updated ETag");

    // Patch: switch to single without clearing spouseName -> REFUSED allowed-when.
    let patch_single_refused = read_resp(
        send(
            &app,
            Method::PATCH,
            &format!("/v1/records/people/{record_id}"),
            claims.clone(),
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "p-single-still-spouse"),
                ("if-match", &etag2),
            ],
            serde_json::to_vec(&json!([
                { "op": "replace", "path": "/data/maritalStatus", "value": "single" }
            ]))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &patch_single_refused,
        "allowed-when",
        "/spouseName",
        "spouse-name.allowed-when",
        "spouse-name",
        &["marital-status", "maritalStatus", "single"],
    );

    // Patch: vitalStatus = deceased with dateOfDeath -> ACCEPTED (200).
    let patch_death_ok = read_resp(
        send(
            &app,
            Method::PATCH,
            &format!("/v1/records/people/{record_id}"),
            claims,
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "p-death-ok"),
                ("if-match", &etag2),
            ],
            serde_json::to_vec(&json!([
                { "op": "add", "path": "/data/vitalStatus", "value": "deceased" },
                { "op": "add", "path": "/data/dateOfDeath", "value": "2025-01-10" }
            ]))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        patch_death_ok.status,
        StatusCode::OK,
        "{}",
        patch_death_ok.body
    );

    // Per-profile schema filtering omits rules referencing unreadable fields.
    let limited_claims = claims_with_scopes("zone-a", &["records:read"]);
    let limited_schema = read_resp(
        send(
            &app,
            Method::GET,
            "/v1/schemas/person?accessProfile=limited-reader",
            limited_claims,
            &[],
            Vec::new(),
        )
        .await,
    )
    .await;
    assert_eq!(
        limited_schema.status,
        StatusCode::OK,
        "{}",
        limited_schema.body
    );
    assert!(
        limited_schema.body.get("allOf").is_none(),
        "limited-reader cannot read maritalStatus, so spouseName rules must be omitted: {}",
        limited_schema.body
    );

    drop(app);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn write_only_intake_action_and_proposal_withhold_rule_and_controlling_field_on_failure() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;

    // Write-only intake Action triggering Record field rule failure.
    let action_claims = claims_with_scopes("zone-a", &["actions:intake"]);
    let action_resp = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/intake-person?accessProfile=intake-action",
            action_claims,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "intake-act-1"),
            ],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "status": "married" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        action_resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        action_resp.body
    );
    assert_eq!(
        action_resp.body["code"], "field.rule-failed",
        "{}",
        action_resp.body
    );
    assert!(
        action_resp.body.get("rule").is_none(),
        "{}",
        action_resp.body
    );
    assert!(
        action_resp.body.get("constraint").is_none(),
        "{}",
        action_resp.body
    );
    let rendered = serde_json::to_string(&action_resp.body).unwrap();
    for forbidden in [
        "marital-status",
        "maritalStatus",
        "spouse-name",
        "spouseName",
        "married",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "leaked `{forbidden}`: {rendered}"
        );
    }

    // Write-only intake Proposal triggering Record field rule failure at Submit.
    let proposal_claims = claims_with_scopes("zone-a", &["proposals:intake"]);
    let started = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/propose-person/proposals?accessProfile=intake-proposal",
            proposal_claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "intake-prop-start"),
            ],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "status": "married" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert!(
        started.status == StatusCode::CREATED || started.status == StatusCode::OK,
        "{}",
        started.body
    );
    let proposal_id = started.body["data"]["id"]
        .as_str()
        .or_else(|| started.body["id"].as_str())
        .expect("proposal id returned")
        .to_owned();
    let if_match = started.body["links"]["submit"]["ifMatch"]
        .as_str()
        .map(str::to_owned)
        .or(started.etag)
        .expect("proposal submit ifMatch present");

    let submitted = read_resp(
        send(
            &app,
            Method::POST,
            &format!("/v1/proposals/{proposal_id}/submit?accessProfile=intake-proposal"),
            proposal_claims,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "intake-prop-submit"),
                ("if-match", &if_match),
            ],
            b"{}".to_vec(),
        )
        .await,
    )
    .await;
    assert_eq!(
        submitted.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        submitted.body
    );
    assert_eq!(
        submitted.body["code"], "field.rule-failed",
        "{}",
        submitted.body
    );
    assert!(submitted.body.get("rule").is_none(), "{}", submitted.body);
    assert!(
        submitted.body.get("constraint").is_none(),
        "{}",
        submitted.body
    );
    let rendered = serde_json::to_string(&submitted.body).unwrap();
    for forbidden in [
        "marital-status",
        "maritalStatus",
        "spouse-name",
        "spouseName",
        "married",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "leaked `{forbidden}`: {rendered}"
        );
    }

    drop(app);
    drop(pool);
    database.cleanup().await;
}

/// A Record type whose rules are declared `constraints`, written only through
/// an immediate Action and a manual Proposal.
fn window_project_json() -> Value {
    let mut project = person_project_json(false);
    project["vocabularies"]["window-statuses"] = json!({ "values": ["open", "closed", "held"] });
    project["recordTypes"]["window"] = json!({
        "primaryDataset": "people",
        "route": "windows",
        "mutationMode": "mutable",
        "classification": "internal",
        "constraints": [
            { "id": "chronological", "type": "compare", "left": "opens", "operator": "less-than-or-equal", "right": "closes" },
            { "id": "bounded-score", "type": "int-range", "field": "score", "minimum": 0, "maximum": 10 },
            { "type": "vocabulary", "field": "status", "values": ["open", "closed"] },
            { "id": "unique-label", "type": "unique", "fields": ["label"] }
        ],
        "fields": [
            { "id": "jurisdiction", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
            { "id": "label", "type": "string", "maximumLength": 32, "required": true, "classification": "internal" },
            { "id": "opens", "type": "int64", "required": true, "classification": "internal" },
            { "id": "closes", "type": "int64", "required": true, "classification": "internal" },
            { "id": "score", "type": "int64", "required": true, "classification": "internal" },
            { "id": "status", "type": "vocabulary-code", "vocabulary": "window-statuses", "required": true, "classification": "internal" }
        ]
    });
    let fields = [
        "jurisdiction",
        "label",
        "opens",
        "closes",
        "score",
        "status",
    ];
    let set: serde_json::Map<String, Value> = fields
        .iter()
        .map(|field| ((*field).to_owned(), json!({ "fromInput": field })))
        .collect();
    let immediate = json!({
        "execution": { "mode": "immediate" },
        "inputs": project["recordTypes"]["window"]["fields"].clone(),
        "plan": {
            "type": "fixed",
            "effects": [{
                "id": "create-window",
                "operation": "create",
                "target": { "recordType": "window" },
                "set": set
            }]
        }
    });
    let mut proposal = immediate.clone();
    proposal["execution"] = json!({
        "mode": "proposal",
        "proposal": {
            "review": { "type": "none" },
            "application": { "mode": "manual" },
            "retention": { "mode": "operator-erase" }
        }
    });
    project["actions"]["open-window"] = immediate;
    project["actions"]["propose-window"] = proposal;
    let targets = json!([{
        "recordType": "window",
        "rowBoundaries": [{ "field": "jurisdiction", "claim": "jurisdiction", "operator": "equals" }]
    }]);
    project["accessProfiles"]["window-clerk"] = json!({
        "principalClaim": "registry_principal",
        "requiredScopes": ["windows:write"],
        "requiredPurposes": ["case-management"],
        "permissions": {
            "actions": [
                { "action": "open-window", "operations": ["invoke"], "targets": targets },
                { "action": "propose-window", "operations": ["start"], "targets": targets }
            ],
            "proposals": [{
                "action": "propose-window",
                "operations": ["get", "edit", "submit", "cancel", "apply"],
                "party": "owner",
                "readableInputs": fields,
                "writableInputs": fields,
                "targets": targets
            }]
        }
    });
    project
}

async fn post_as_window_clerk(
    app: &axum::Router,
    path: &str,
    key: &str,
    if_match: Option<&str>,
    body: &Value,
) -> Resp {
    let mut headers = vec![
        ("content-type", "application/json"),
        ("idempotency-key", key),
    ];
    headers.extend(if_match.map(|etag| ("if-match", etag)));
    read_resp(
        send(
            app,
            Method::POST,
            &format!("{path}?accessProfile=window-clerk"),
            claims_with_scopes("zone-a", &["windows:write"]),
            &headers,
            serde_json::to_vec(body).unwrap(),
        )
        .await,
    )
    .await
}

/// Start and submit a Proposal for `input`. Returns the Apply path, ETag and
/// body.
async fn submit_window_proposal(
    app: &axum::Router,
    key: &str,
    input: &Value,
) -> (String, String, Value) {
    let started = post_as_window_clerk(
        app,
        "/v1/actions/propose-window/proposals",
        &format!("{key}-start"),
        None,
        &json!({ "input": input }),
    )
    .await;
    assert_eq!(started.status, StatusCode::CREATED, "{}", started.body);
    let id = started.body["id"].as_str().expect("proposal id").to_owned();
    let submitted = post_as_window_clerk(
        app,
        &format!("/v1/proposals/{id}/submit"),
        &format!("{key}-submit"),
        Some(&started.etag.expect("start returns ETag")),
        &json!({}),
    )
    .await;
    assert_eq!(submitted.status, StatusCode::OK, "{}", submitted.body);
    (
        format!("/v1/proposals/{id}/apply"),
        submitted.etag.expect("submit returns ETag"),
        json!({
            "submissionVersion": submitted.body["submissionVersion"],
            "effectDigest": submitted.body["effectDigest"]
        }),
    )
}

fn assert_bare_field_rule_problem(resp: &Resp, forbidden_substrings: &[&str]) {
    assert_eq!(
        resp.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        resp.body
    );
    assert_eq!(resp.body["code"], "field.rule-failed", "{}", resp.body);
    for member in ["fieldPath", "rule", "constraint"] {
        assert!(resp.body.get(member).is_none(), "{member}: {}", resp.body);
    }
    let rendered = serde_json::to_string(&resp.body).unwrap();
    for forbidden in forbidden_substrings {
        assert!(
            !rendered.contains(forbidden),
            "problem body must not leak `{forbidden}`: {rendered}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn declared_constraints_answer_a_bare_rule_failure_at_invoke_and_apply() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) =
        build_app(&database, window_project_json(), "field-rules-pg", false).await;
    let window = |label: &str, member: &str, value: Value| {
        let mut input = json!({
            "jurisdiction": "zone-a", "label": label,
            "opens": 1, "closes": 5, "score": 3, "status": "open"
        });
        input[member] = value;
        input
    };

    for (rule, member, value, forbidden) in [
        (
            "compare",
            "opens",
            json!(98_765),
            ["chronological", "opens", "closes", "98765"],
        ),
        (
            "int-range",
            "score",
            json!(98_765),
            ["bounded-score", "score", "int-range", "98765"],
        ),
        (
            "vocabulary",
            "status",
            json!("held"),
            ["window-statuses", "held", "vocabulary", "breg_c_"],
        ),
    ] {
        let input = window(rule, member, value);
        // The refusal is not stored, so the same key is refused again.
        for _ in 0..2 {
            let invoked = post_as_window_clerk(
                &app,
                "/v1/actions/open-window",
                &format!("{rule}-invoke"),
                None,
                &json!({ "input": input }),
            )
            .await;
            assert_bare_field_rule_problem(&invoked, &forbidden);
        }

        let (path, etag, body) = submit_window_proposal(&app, rule, &input).await;
        // The refusal leaves the Proposal as submitted, under any key.
        for key in ["first", "first", "second"] {
            let applied = post_as_window_clerk(
                &app,
                &path,
                &format!("{rule}-apply-{key}"),
                Some(&etag),
                &body,
            )
            .await;
            assert_bare_field_rule_problem(&applied, &forbidden);
        }
    }

    // A state that meets every rule is written on both paths, and a duplicate
    // stays a conflict on both.
    let invoked = window("invoked", "score", json!(3));
    let first = post_as_window_clerk(
        &app,
        "/v1/actions/open-window",
        "valid-invoke",
        None,
        &json!({ "input": invoked }),
    )
    .await;
    assert!(first.status.is_success(), "{}", first.body);
    let duplicate = post_as_window_clerk(
        &app,
        "/v1/actions/open-window",
        "duplicate-invoke",
        None,
        &json!({ "input": invoked }),
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.body);
    assert_eq!(duplicate.body["code"], "mutation.conflict");

    let applied = window("applied", "score", json!(3));
    let (path, etag, body) = submit_window_proposal(&app, "valid", &applied).await;
    let (duplicate_path, duplicate_etag, duplicate_body) =
        submit_window_proposal(&app, "duplicate", &applied).await;
    let first = post_as_window_clerk(&app, &path, "valid-apply", Some(&etag), &body).await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let duplicate = post_as_window_clerk(
        &app,
        &duplicate_path,
        "duplicate-apply",
        Some(&duplicate_etag),
        &duplicate_body,
    )
    .await;
    assert_eq!(duplicate.status, StatusCode::CONFLICT, "{}", duplicate.body);
    assert_eq!(duplicate.body["code"], "mutation.conflict");

    drop(app);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn action_input_today_rules_are_enforced_at_invoke() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let claims = claims_with_scopes("zone-a", &["records:write"]);

    // Past date without retroReason -> REFUSED required-when.
    let missing_reason = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/schedule-review",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "today-missing"),
            ],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "effectiveDate": "2000-01-01" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        missing_reason.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        missing_reason.body
    );
    assert_eq!(
        missing_reason.body["code"], "field.rule-failed",
        "{}",
        missing_reason.body
    );
    assert_eq!(
        missing_reason.body["fieldPath"], "/retroReason",
        "{}",
        missing_reason.body
    );
    assert_eq!(
        missing_reason.body["rule"], "required-when",
        "{}",
        missing_reason.body
    );

    // Future date with retroReason -> REFUSED allowed-when.
    let extra_reason = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/schedule-review",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "today-extra"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "jurisdiction": "zone-a",
                    "effectiveDate": "2099-01-01",
                    "retroReason": "should-not-be-set"
                }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        extra_reason.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        extra_reason.body
    );
    assert_eq!(
        extra_reason.body["code"], "field.rule-failed",
        "{}",
        extra_reason.body
    );
    assert_eq!(
        extra_reason.body["fieldPath"], "/retroReason",
        "{}",
        extra_reason.body
    );
    assert_eq!(
        extra_reason.body["rule"], "allowed-when",
        "{}",
        extra_reason.body
    );

    // Past date with retroReason -> ACCEPTED.
    let accepted = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/schedule-review",
            claims,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "today-ok"),
            ],
            serde_json::to_vec(&json!({
                "input": {
                    "jurisdiction": "zone-a",
                    "effectiveDate": "2000-01-01",
                    "retroReason": "backdated correction"
                }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert!(
        accepted.status == StatusCode::OK || accepted.status == StatusCode::CREATED,
        "{}",
        accepted.body
    );

    drop(app);
    drop(pool);
    database.cleanup().await;
}

/// Two copies of one request are in flight on either side of midnight, and
/// the rule refuses the later one as a new request. Both reach the receipt
/// before either has written: the earlier one writes once, and the later one
/// answers the same or is refused, but never writes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_copies_of_an_action_in_flight_write_once_when_a_today_rule_turns() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let first_day = time::macros::datetime!(2030-01-01 12:00 UTC);
    let later_day = time::macros::datetime!(2030-02-01 12:00 UTC);
    let (mut holder, holder_task) = database.connect_migration().await;
    for round in 0..6 {
        let key = format!("in-flight-{round}");
        let held = holder.transaction().await.unwrap();
        held.batch_execute(
            "LOCK TABLE registry_internal.registry_idempotency IN ACCESS EXCLUSIVE MODE",
        )
        .await
        .unwrap();
        let release = async {
            tokio::time::timeout(LOCK_TIMEOUT / 2, async {
                loop {
                    let waiting: i64 = database
                        .admin
                        .query_one(
                            "SELECT count(*) FROM pg_catalog.pg_stat_activity
                              WHERE datname=current_database() AND wait_event_type='Lock'",
                            &[],
                        )
                        .await
                        .unwrap()
                        .get(0);
                    if waiting >= 2 {
                        break;
                    }
                    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
                }
            })
            .await
            .expect("both copies wait for the receipts");
            held.commit().await.unwrap();
        };
        let (earlier, later) = (
            schedule_review_on(&app, first_day, &key, "2030-01-15"),
            schedule_review_on(&app, later_day, &key, "2030-01-15"),
        );
        // Each copy starts first in half of the rounds.
        let (earlier, later) = if round % 2 == 0 {
            let (earlier, later, ()) = tokio::join!(earlier, later, release);
            (earlier, later)
        } else {
            let (later, earlier, ()) = tokio::join!(later, earlier, release);
            (earlier, later)
        };
        assert_eq!(earlier.status, StatusCode::OK, "{}", earlier.body);
        if later.status == StatusCode::OK {
            assert_eq!(later.body, earlier.body);
        } else {
            assert_eq!(later.status, StatusCode::UNPROCESSABLE_ENTITY);
            assert_eq!(later.body["code"], "field.rule-failed", "{}", later.body);
        }
        let retry = schedule_review_on(&app, later_day, &key, "2030-01-15").await;
        assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
        assert_eq!(retry.body, earlier.body);
    }
    drop(holder);
    holder_task.abort();
    assert_eq!(written_by_actions(&database).await, [6, 6, 6]);
    database.assert_every_audit_request_answered_once();
    drop(app);
    drop(pool);
    database.cleanup().await;
}

/// Invoke `schedule-review` as a request received at `now`.
async fn schedule_review_on(
    app: &axum::Router,
    now: time::OffsetDateTime,
    key: &str,
    effective: &str,
) -> Resp {
    let mut request = Request::builder()
        .method(Method::POST)
        .uri("/v1/actions/schedule-review")
        .header("content-type", "application/json")
        .header("idempotency-key", key)
        .body(Body::from(
            serde_json::to_vec(
                &json!({"input": {"jurisdiction": "zone-a", "effectiveDate": effective}}),
            )
            .unwrap(),
        ))
        .expect("request builds");
    let correlation = RequestCorrelation::from_headers(request.headers());
    request
        .extensions_mut()
        .insert(correlation.with_request_instant(now));
    request
        .extensions_mut()
        .insert(claims_with_scopes("zone-a", &["records:write"]));
    let mut app = app.clone();
    read_resp(app.call(request).await.expect("router responds")).await
}

/// The Record revisions, receipts and immediate Action applications written.
async fn written_by_actions(database: &TestDatabase) -> [i64; 3] {
    let row = database
        .admin
        .query_one(
            "SELECT (SELECT count(*) FROM registry_internal.registry_revisions),
                    (SELECT count(*) FROM registry_internal.registry_idempotency),
                    (SELECT count(*) FROM registry_internal.registry_immediate_action_applications)",
            &[],
        )
        .await
        .unwrap();
    std::array::from_fn(|column| row.get(column))
}

/// The reply was lost and the caller asks again on a later day, when the rule
/// would refuse the same input as a new request.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_action_that_took_effect_answers_its_retry_when_a_today_rule_has_turned() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let first_day = time::macros::datetime!(2030-01-01 12:00 UTC);
    let later_day = time::macros::datetime!(2030-02-01 12:00 UTC);
    let invoke = |now, key, effective| schedule_review_on(&app, now, key, effective);

    let first = invoke(first_day, "lost-reply", "2030-01-15").await;
    assert_eq!(first.status, StatusCode::OK, "{}", first.body);
    let retry = invoke(later_day, "lost-reply", "2030-01-15").await;
    assert_eq!(retry.status, StatusCode::OK, "{}", retry.body);
    assert_eq!(retry.body, first.body);

    // Another body under the same key is refused as a reused key, whether or
    // not the rule would accept it today.
    for effective in ["2030-01-16", "2030-03-01"] {
        let changed = invoke(later_day, "lost-reply", effective).await;
        assert_eq!(changed.status, StatusCode::CONFLICT, "{}", changed.body);
        assert_eq!(changed.body["code"], "idempotency.key-reused");
    }
    let new = invoke(later_day, "new-request", "2030-01-15").await;
    assert_eq!(new.status, StatusCode::UNPROCESSABLE_ENTITY, "{}", new.body);
    assert_eq!(new.body["code"], "field.rule-failed", "{}", new.body);

    assert_eq!(
        written_by_actions(&database).await,
        [1, 1, 1],
        "only the first request wrote"
    );
    database.assert_every_audit_request_answered_once();
    drop(app);
    drop(pool);
    database.cleanup().await;
}

/// The key and the digest bind the exact inputs of the first call, which passed
/// the field rules on its own day. A later day must not hide that effect.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn receipt_lookup_finds_an_effect_whose_date_rule_no_longer_holds() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let post = async |principal: &str, key: &str, instant: time::OffsetDateTime, body: &Value| {
        let mut request = Request::builder()
            .method(Method::POST)
            .uri("/v1/actions/schedule-review")
            .header("content-type", "application/json")
            .header("idempotency-key", key)
            .body(Body::from(serde_json::to_vec(body).unwrap()))
            .unwrap();
        request
            .extensions_mut()
            .insert(claims_for(principal, "zone-a", &["records:write"]));
        // A request that already has its correlation keeps it, and its day.
        request
            .extensions_mut()
            .insert(RequestCorrelation::breg_created().with_request_instant(instant));
        let response = app.clone().call(request).await.unwrap();
        let status = response.status();
        let body = to_bytes(response.into_body(), 2 * 1024 * 1024)
            .await
            .unwrap();
        (status, body)
    };
    let receipts = async || {
        let row = database
            .admin
            .query_one(
                "SELECT count(*) FROM registry_internal.registry_idempotency
                  WHERE result_kind = 'immediate_action'",
                &[],
            )
            .await
            .unwrap();
        row.get::<_, i64>(0)
    };
    let first_day = time::macros::datetime!(2026-06-10 12:00 UTC);
    let later_day = time::macros::datetime!(2026-06-12 12:00 UTC);
    // Without a reason this is allowed only while the date is not in the past.
    let command = json!({"input": {"jurisdiction": "zone-a", "effectiveDate": "2026-06-10"}});
    let lookup = json!({"lookupReceipt": command});

    let (status, applied) = post(PRINCIPAL, "lost-reply", first_day, &command).await;
    assert_eq!(status, StatusCode::OK, "{applied:?}");
    assert_eq!(receipts().await, 1);

    let (status, held) = post(PRINCIPAL, "lost-reply", later_day, &lookup).await;
    assert_eq!(status, StatusCode::OK, "{held:?}");
    assert_eq!(held, applied);

    let mut other_input = lookup.clone();
    other_input["lookupReceipt"]["input"]["effectiveDate"] = json!("2026-06-09");
    for (principal, key, body, code) in [
        (
            PRINCIPAL,
            "lost-reply",
            &other_input,
            "idempotency.key-reused",
        ),
        (
            "another-registrar",
            "lost-reply",
            &lookup,
            "mutation.conflict",
        ),
        (PRINCIPAL, "never-sent", &lookup, "mutation.conflict"),
    ] {
        let (status, problem) = post(principal, key, later_day, body).await;
        assert_eq!(status, StatusCode::CONFLICT, "{principal} {key}");
        let problem: Value = serde_json::from_slice(&problem).unwrap();
        assert_eq!(problem["code"], code, "{principal} {key}");
    }

    // A first call on the later day still meets the rule.
    let (status, problem) = post(PRINCIPAL, "new-call", later_day, &command).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);
    let problem: Value = serde_json::from_slice(&problem).unwrap();
    assert_eq!(problem["code"], "field.rule-failed");
    assert_eq!(receipts().await, 1);

    drop(app);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn proposal_submit_runs_candidate_row_check_under_non_owner_runtime_role() {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _) = build_app(
        &database,
        person_project_json(false),
        "field-rules-pg",
        false,
    )
    .await;
    let claims = claims_with_scopes("zone-a", &["records:write"]);

    // Draft with literal marital-status="single" + spouseName bypasses derived
    // input rules and violates spouse-name.allowed-when in jsonb_populate_record
    // on Submit (not Apply).
    let started = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/propose-single-with-spouse/proposals?accessProfile=registrar",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "prop-submit-start"),
            ],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "spouse": "bad-spouse" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert!(
        started.status == StatusCode::CREATED || started.status == StatusCode::OK,
        "{}",
        started.body
    );
    let proposal_id = started.body["data"]["id"]
        .as_str()
        .or_else(|| started.body["id"].as_str())
        .expect("proposal id returned")
        .to_owned();
    let if_match = started.body["links"]["submit"]["ifMatch"]
        .as_str()
        .map(str::to_owned)
        .or(started.etag)
        .expect("proposal submit ifMatch present");

    let submitted = read_resp(
        send(
            &app,
            Method::POST,
            &format!("/v1/proposals/{proposal_id}/submit?accessProfile=registrar"),
            claims,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "prop-submit-fail"),
                ("if-match", &if_match),
            ],
            b"{}".to_vec(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &submitted,
        "allowed-when",
        "/spouseName",
        "spouse-name.allowed-when",
        "spouse-name",
        &["marital-status", "maritalStatus", "bad-spouse", "single"],
    );

    drop(app);
    drop(pool);
    database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn encrypted_governed_field_enforces_required_when_and_allowed_when_on_create_patch_and_action(
) {
    let database = TestDatabase::create(8).await;
    let (app, pool, _, _, _secret_dir) =
        build_app(&database, person_project_json(true), "field-rules-pg", true).await;
    let claims = claims_with_scopes("zone-a", &["records:write"]);

    let missing_spouse = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "enc-married-empty"),
            ],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "maritalStatus": "married" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &missing_spouse,
        "required-when",
        "/spouseName",
        "spouse-name.required-when",
        "spouse-name",
        &["marital-status", "maritalStatus"],
    );

    let created = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims.clone(),
            &[("content-type", "application/json"), ("idempotency-key", "enc-married-ok")],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "maritalStatus": "married", "spouseName": "secret-spouse" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    let record_id = created.body["data"]["recordId"]
        .as_str()
        .unwrap()
        .to_owned();
    let etag = created.etag.expect("create returns ETag");

    // Switching to single without clearing encrypted spouseName must be refused.
    let patch_refused = read_resp(
        send(
            &app,
            Method::PATCH,
            &format!("/v1/records/people/{record_id}"),
            claims.clone(),
            &[
                ("content-type", "application/json-patch+json"),
                ("idempotency-key", "enc-patch-refused"),
                ("if-match", &etag),
            ],
            serde_json::to_vec(&json!([
                { "op": "replace", "path": "/data/maritalStatus", "value": "single" }
            ]))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_field_rule_problem(
        &patch_refused,
        "allowed-when",
        "/spouseName",
        "spouse-name.allowed-when",
        "spouse-name",
        &["marital-status", "maritalStatus", "secret-spouse"],
    );

    // Immediate Action with encrypted governed field present and status=married succeeds.
    let action_claims = claims_with_scopes("zone-a", &["actions:intake"]);
    let action_ok = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/intake-person?accessProfile=intake-action",
            action_claims.clone(),
            &[("content-type", "application/json"), ("idempotency-key", "enc-act-ok")],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "status": "married", "spouse": "encrypted-spouse" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert!(
        action_ok.status == StatusCode::OK || action_ok.status == StatusCode::CREATED,
        "encrypted governed field present with married must not false-fail: {}",
        action_ok.body
    );

    // Immediate Action with encrypted governed field missing and status=married fails without leaking rule/field names.
    let action_bad = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/actions/intake-person?accessProfile=intake-action",
            action_claims,
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "enc-act-bad"),
            ],
            serde_json::to_vec(&json!({
                "input": { "jurisdiction": "zone-a", "status": "married" }
            }))
            .unwrap(),
        )
        .await,
    )
    .await;
    assert_eq!(
        action_bad.status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "{}",
        action_bad.body
    );
    assert_eq!(
        action_bad.body["code"], "field.rule-failed",
        "{}",
        action_bad.body
    );
    assert!(action_bad.body.get("rule").is_none(), "{}", action_bad.body);
    assert!(
        action_bad.body.get("constraint").is_none(),
        "{}",
        action_bad.body
    );
    let rendered = serde_json::to_string(&action_bad.body).unwrap();
    for forbidden in [
        "marital-status",
        "maritalStatus",
        "spouse-name",
        "spouseName",
        "married",
    ] {
        assert!(
            !rendered.contains(forbidden),
            "leaked `{forbidden}`: {rendered}"
        );
    }

    drop(app);
    drop(pool);
    database.cleanup().await;
}

fn migration_project_bytes(module_digest: &str) -> Vec<u8> {
    format!(
        r#"{{
          "apiVersion":"id.registrystack.org/formats/breg/project/v1",
          "kind":"BRegProject",
          "project":{{"id":"field-rules-mig","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://field-rules.example.test","timezone":"UTC"}},
          "package":{{"sourceRevision":"{SOURCE_REVISION}"}},
          "datasets":{{"people":{{}}}},
          "vocabularies":{{"marital-statuses":{{"values":["single","married"]}}}},
          "manifestProjection":{{
            "accessProfile":"reader",
            "classificationCeiling":"internal",
            "catalog":{{"baseUrl":"https://field-rules.example.test","title":"Field Rules Migration Test","publisher":{{"id":"field-rules-authority","name":"Field Rules Authority"}}}},
            "authorities":[{{"id":"field-rules-authority","name":"Field Rules Authority"}}],
            "publicServices":[{{"id":"field-rules-service","title":"Field Rules Service","competentAuthority":"field-rules-authority"}}],
            "datasets":[{{"id":"people","title":"People","owner":"Field Rules Authority","status":"active"}}],
            "dataServices":[{{"id":"field-rules-data-service","title":"Field Rules Data Service","endpointUrl":"https://field-rules.example.test","servesDatasets":["people"]}}]
          }},
          "modules":{{"core":{{"version":"1","digest":"{module_digest}"}}}}
        }}"#
    )
    .into_bytes()
}

fn migration_module_bytes(with_required_when: bool) -> Vec<u8> {
    let rule = if with_required_when {
        r#","requiredWhen":{"field":"marital-status","equals":"married"}"#
    } else {
        ""
    };
    format!(
        r#"{{
          "apiVersion":"id.registrystack.org/formats/breg/module/v1",
          "kind":"BRegModule",
          "id":"core",
          "version":"1",
          "recordTypes":{{"person":{{
            "primaryDataset":"people",
            "route":"people",
            "mutationMode":"mutable",
            "classification":"internal",
            "fields":[
              {{"id":"jurisdiction","type":"string","maximumLength":32,"required":true,"classification":"internal"}},
              {{"id":"marital-status","type":"vocabulary-code","vocabulary":"marital-statuses","classification":"internal"}},
              {{"id":"spouse-name","type":"string","maximumLength":80,"classification":"internal"{rule}}}
            ],
            "accessProfiles":{{
              "reader":{{
                "default":true,
                "principalClaim":"registry_principal",
                "requiredScopes":"unrestricted",
                "operations":["get","list"],
                "readableFields":["jurisdiction","marital-status","spouse-name"],
                "rowBoundaries":[{{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}}]
              }},
              "writer":{{
                "principalClaim":"registry_principal",
                "requiredScopes":["records:write"],
                "operations":["create","get","list"],
                "readableFields":["jurisdiction","marital-status","spouse-name"],
                "writableFields":["jurisdiction","marital-status","spouse-name"],
                "rowBoundaries":[{{"field":"jurisdiction","claim":"jurisdiction","operator":"equals"}}]
              }}
            }}
          }}}}
        }}"#
    )
    .into_bytes()
}

async fn measure_fingerprint(
    database: &TestDatabase,
    registry: &registry_breg::CompiledRegistry,
) -> String {
    let (mut migration, task) = database.connect_migration().await;
    database.provision_policy_roles(registry).await;
    if registry.ddl().requires_btree_gist {
        install_btree_gist(database).await;
    }
    let tx = migration
        .transaction()
        .await
        .expect("fingerprint tx starts");
    install_compiled_schema(&tx, registry, &database.runtime_role)
        .await
        .expect("compiled schema installs in rolled-back tx");
    let fp = managed_schema_fingerprint(
        &tx,
        &database.runtime_role,
        &ExpectedManagedCatalog::compiled(registry),
    )
    .await
    .expect("catalog fingerprints");
    tx.rollback().await.expect("fingerprint tx rolls back");
    drop(migration);
    task.abort();
    fp
}

async fn install_btree_gist(database: &TestDatabase) {
    database
        .admin
        .batch_execute("CREATE EXTENSION btree_gist")
        .await
        .expect("administrator installs btree_gist for temporal exclusion constraints");
}

fn build_package_in_dir(
    dir: &tempfile::TempDir,
    subdir: &str,
    from_digest: Option<&str>,
    schema_fingerprint: String,
    module_bytes: Vec<u8>,
    migration_plan: PackageMigrationPlanInput,
) -> registry_breg::package::VerifiedPackage {
    let module = parse_module_yaml(&module_bytes).expect("module parses");
    let project_bytes = migration_project_bytes(&module_digest(&module));
    let journeys = br#"apiVersion: id.registrystack.org/formats/breg/journeys/v1
kind: BRegJourneys
journeys:
  - id: read-people
    steps:
      - id: list-people
        entity: person
        accessProfile: reader
        claims: {principal: reader, jurisdiction: zone-a}
        request: {type: list}
        expect: {outcome: success, status: 200, count: 0}
"#;
    let prepared = prepare_package(PackageBuildRequest {
        from_package_digest: from_digest.map(str::to_owned),
        compiler_source_revision: SOURCE_REVISION.to_owned(),
        schema_fingerprint,
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project_bytes,
        },
        modules: vec![PackageModuleSource {
            id: "core".to_owned(),
            path: "source/modules/core/module.yaml".to_owned(),
            bytes: module_bytes,
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: journeys.to_vec(),
        },
        migration_plan,
    })
    .expect("package prepares");
    let path = dir.path().join(subdir);
    prepared
        .publish_to_directory(&path)
        .expect("package publishes");
    load_package(
        &path,
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    )
    .expect("published package verifies")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn migration_plan_lifts_forced_rls_and_apply_refuses_violating_rows() {
    let database = TestDatabase::create(4).await;
    let temp = tempfile::Builder::new()
        .prefix("breg-field-rules-pkg-")
        .tempdir_in(
            std::env::temp_dir()
                .canonicalize()
                .expect("temp dir canonicalizes"),
        )
        .expect("package tempdir creates");

    let initial_module = migration_module_bytes(false);
    let initial_parsed = parse_module_yaml(&initial_module).expect("initial module parses");
    let initial_project =
        parse_project_json(&migration_project_bytes(&module_digest(&initial_parsed)))
            .expect("initial project parses");
    let initial_compiled = compile_project(
        &initial_project,
        &[initial_parsed],
        CompileProfile::Authoring,
    )
    .expect("initial project compiles");
    let initial_fp = measure_fingerprint(&database, &initial_compiled).await;
    let initial = build_package_in_dir(
        &temp,
        "initial",
        None,
        initial_fp,
        initial_module,
        PackageMigrationPlanInput::InitialCompiledDdl,
    );

    let timeouts = ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60))
        .expect("valid timeouts");
    let active = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &initial,
        ActivationDeployment::new("local", INSTANCE_ID, DATABASE_ID),
        ApplyPrecondition::InitialActivation,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
        database.activation_audit(),
    ))
    .await
    .expect("initial package applies");

    let person_table = initial.registry().entities()["person"]
        .physical_table
        .clone();
    let marital_col = initial.registry().entities()["person"].fields["marital-status"]
        .physical_name
        .clone();
    let spouse_col = initial.registry().entities()["person"].fields["spouse-name"]
        .physical_name
        .clone();
    let jurisdiction_col = initial.registry().entities()["person"].fields["jurisdiction"]
        .physical_name
        .clone();

    // Insert 2 violating rows (married, null spouse) and 1 compliant row via admin.
    let package_rev = active.package_digest.replace('\'', "''");
    database
        .admin
        .batch_execute(&format!(
            "INSERT INTO registry_data.\"{person_table}\" (record_id, record_revision, active_package_revision, \"{jurisdiction_col}\", \"{marital_col}\", \"{spouse_col}\") VALUES
             ('00000000-0000-4000-8000-000000000001', 1, '{package_rev}', 'zone-a', 'married', NULL),
             ('00000000-0000-4000-8000-000000000002', 1, '{package_rev}', 'zone-b', 'married', NULL),
             ('00000000-0000-4000-8000-000000000003', 1, '{package_rev}', 'zone-a', 'married', 'Compliant Spouse');"
        ))
        .await
        .expect("admin inserts test rows");

    // Verify FORCE ROW LEVEL SECURITY hides those rows from a non-lifted migration-role SELECT.
    let (migration, migration_task) = database.connect_migration().await;
    let unlifted_count: i64 = migration
        .query_one(
            &format!("SELECT count(*)::bigint FROM registry_data.\"{person_table}\""),
            &[],
        )
        .await
        .expect("unlifted count query runs")
        .get(0);
    assert_eq!(
        unlifted_count, 0,
        "forced RLS must hide rows from migration role unless lifted"
    );
    migration_task.abort();

    // Build successor package adding requiredWhen on spouse-name.
    let successor_module = migration_module_bytes(true);
    let successor_parsed = parse_module_yaml(&successor_module).expect("successor module parses");
    let successor_project =
        parse_project_json(&migration_project_bytes(&module_digest(&successor_parsed)))
            .expect("successor project parses");
    let successor_compiled = compile_project(
        &successor_project,
        &[successor_parsed],
        CompileProfile::Authoring,
    )
    .expect("successor project compiles");
    let successor_fp_db = TestDatabase::create(1).await;
    let successor_fp = measure_fingerprint(&successor_fp_db, &successor_compiled).await;
    successor_fp_db.cleanup().await;
    let successor = build_package_in_dir(
        &temp,
        "successor",
        Some(&active.package_digest),
        successor_fp,
        successor_module,
        PackageMigrationPlanInput::Successor {
            prior_registry: Box::new(initial.registry().clone()),
        },
    );

    // plan_verified_package must lift forced RLS and report violating_rows == Some(2).
    let plan = plan_verified_package(ApplyVerifiedPackageRequest::plan(
        &database.migration_config,
        &successor,
        ActivationDeployment::new("local", INSTANCE_ID, DATABASE_ID),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
    ))
    .await
    .expect("plan_verified_package succeeds");
    assert_eq!(
        plan.field_rule_impacts.len(),
        1,
        "{:?}",
        plan.field_rule_impacts
    );
    let impact = &plan.field_rule_impacts[0];
    assert_eq!(impact.record_type, "person");
    assert_eq!(impact.field, "spouse-name");
    assert_eq!(impact.rule_id, "spouse-name.required-when");
    assert_eq!(impact.violating_rows, Some(2));
    let filter = impact
        .violation_filter
        .as_deref()
        .expect("violation_filter present");
    registry_platform_predicate::parse_filter(filter)
        .unwrap_or_else(|err| panic!("violation_filter `{filter}` must parse cleanly: {err:?}"));

    // apply_verified_package without a reviewed plan must refuse with FieldRuleViolations.
    let err = apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        &successor,
        ActivationDeployment::new("local", INSTANCE_ID, DATABASE_ID),
        ApplyPrecondition::Successor { current: &active },
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        timeouts,
        database.activation_audit(),
    ))
    .await
    .expect_err("apply_verified_package must refuse when existing rows violate new rule");
    match err {
        MigrationError::FieldRuleViolations(violations) => {
            assert_eq!(violations.len(), 1, "{violations:?}");
            assert_eq!(violations[0].record_type, "person");
            assert_eq!(violations[0].field, "spouse-name");
            assert_eq!(violations[0].rule_id, "spouse-name.required-when");
            assert_eq!(violations[0].violating_rows, Some(2));
        }
        other => panic!("expected MigrationError::FieldRuleViolations, got {other:?}"),
    }

    database.cleanup().await;
}

/// The migration module without a rule, after `edit` changed its Record type.
/// `writer` reads single Records only, so a field it gains leaves every list
/// query alone and the successor needs no reviewed migration.
fn edited_module(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let mut module: Value =
        serde_json::from_slice(&migration_module_bytes(false)).expect("module JSON parses");
    let person = &mut module["recordTypes"]["person"];
    person["accessProfiles"]["writer"]["operations"] = json!(["create", "get", "patch"]);
    edit(person);
    serde_json::to_vec(&module).expect("module serializes")
}

fn field_of<'a>(person: &'a mut Value, id: &str) -> &'a mut Value {
    let mut fields = person["fields"].as_array_mut().unwrap().iter_mut();
    fields.find(|field| field["id"] == id).unwrap()
}

/// Removes a field from every list that names it.
fn remove_member(value: &mut Value, id: &str) {
    if let Some(list) = value.as_array_mut() {
        list.retain(|entry| entry != id && entry["id"] != id);
        list.iter_mut().for_each(|entry| remove_member(entry, id));
    } else if let Some(object) = value.as_object_mut() {
        object
            .values_mut()
            .for_each(|entry| remove_member(entry, id));
    }
}

/// Appends `field` to the Record type and lets `writer` read and write it.
fn add_writer_field(person: &mut Value, field: Value) {
    let id = field["id"].clone();
    let writer = &mut person["accessProfiles"]["writer"];
    for list in ["readableFields", "writableFields"] {
        writer[list]
            .as_array_mut()
            .expect("writer lists its fields")
            .push(id.clone());
    }
    person["fields"]
        .as_array_mut()
        .expect("fields are listed")
        .push(field);
}

/// Puts `rule` on the stored field `spouse-name`.
fn add_spouse_rule(person: &mut Value, keyword: &str, rule: Value) {
    person["fields"]
        .as_array_mut()
        .expect("fields are listed")
        .iter_mut()
        .find(|field| field["id"] == "spouse-name")
        .expect("spouse-name is declared")[keyword] = rule;
}

/// An applied registry that serves its Records over HTTP, for successors that
/// carry one edit of its module.
struct AppliedRegistry {
    database: TestDatabase,
    packages: tempfile::TempDir,
    initial: registry_breg::package::VerifiedPackage,
    active: ExpectedRegistryIdentity,
}

impl AppliedRegistry {
    async fn start(module: Vec<u8>) -> Self {
        let database = TestDatabase::create(4).await;
        let packages = tempfile::Builder::new()
            .prefix("breg-field-rules-pkg-")
            .tempdir_in(
                std::env::temp_dir()
                    .canonicalize()
                    .expect("temp dir canonicalizes"),
            )
            .expect("package tempdir creates");
        let initial = build_package_in_dir(
            &packages,
            "initial",
            None,
            module_fingerprint(&module).await,
            module,
            PackageMigrationPlanInput::InitialCompiledDdl,
        );
        let active = apply(&database, &initial, ApplyPrecondition::InitialActivation)
            .await
            .expect("initial package applies");
        Self {
            database,
            packages,
            initial,
            active,
        }
    }

    async fn successor(
        &self,
        name: &str,
        module: Vec<u8>,
    ) -> registry_breg::package::VerifiedPackage {
        build_package_in_dir(
            &self.packages,
            name,
            Some(&self.active.package_digest),
            module_fingerprint(&module).await,
            module,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(self.initial.registry().clone()),
            },
        )
    }

    /// A successor with one review for each class of change that needs one. The
    /// review of a change of the data runs `steps`, which write or constrain
    /// fields of `person`.
    async fn reviewed_successor(
        &self,
        name: &str,
        module: Vec<u8>,
        steps: &[String],
    ) -> registry_breg::package::VerifiedPackage {
        let canonical = |value: &Value| {
            registry_platform_canonical_json::canonicalize_json(value).expect("canonical JSON")
        };
        let digest = registry_platform_config::sha256_uri;
        let candidate = compiled(&module);
        let fingerprint = module_fingerprint(&module).await;
        let person = &candidate.entities()["person"];
        let changes = compiled_registry_change_set(
            self.initial.registry(),
            &candidate,
            &self.active.package_digest,
        )
        .changes;
        let mut migrations = Vec::new();
        for (id, class) in [
            (
                "access-review",
                CompiledRegistryChangeClass::AccessOrDisclosureChange,
            ),
            (
                "data-review",
                CompiledRegistryChangeClass::DataBackfillRequired,
            ),
        ] {
            let mut covers = changes
                .iter()
                .filter(|change| change.class == class)
                .map(ReviewedChangeCover::from)
                .collect::<Vec<_>>();
            covers.sort();
            if covers.is_empty() {
                continue;
            }
            let base = format!("modules/core/migrations/{id}");
            let steps = if id == "data-review" { steps } else { &[] };
            let file = |path: String, text: &str| ReviewedMigrationFile {
                path,
                bytes: text.as_bytes().to_vec(),
            };
            let step_files = (0..)
                .zip(steps)
                .map(|(index, sql)| file(format!("{base}/steps/step-{index}.sql"), sql))
                .collect::<Vec<_>>();
            let holds = format!(
                "SELECT pg_catalog.count(*) >= 0 FROM registry_data.{}",
                person.physical_table
            );
            let assertion_files = ["pre", "post"]
                .iter()
                .filter(|_| !steps.is_empty())
                .map(|name| file(format!("{base}/assertions/{name}.sql"), &holds))
                .collect::<Vec<_>>();
            let fixture_files = steps.first().map(|_| {
                file(
                    format!("{base}/fixtures/one.jsonl"),
                    "{\"fixture\":\"one\"}\n",
                )
            });
            let assertion = |name: &str| {
                assertion_files
                    .iter()
                    .filter(|file| file.path.ends_with(&format!("/{name}.sql")))
                    .map(|file| ReviewedMigrationAssertionDescriptor {
                        id: name.to_owned(),
                        sql_path: file.path.clone(),
                    })
                    .collect()
            };
            let writes = |sql: &String| sql.starts_with("UPDATE");
            let descriptor = ReviewedMigrationDescriptor {
                id: id.to_owned(),
                change_class: class,
                covers,
                open_work: Vec::new(),
                recovery: ReviewedMigrationRecovery::ExactTargetResume,
                history: None,
                lock_timeout_ms: 10_000,
                statement_timeout_ms: 60_000,
                steps: (0..)
                    .zip(steps)
                    .map(
                        |(index, sql)| ReviewedMigrationStepDescriptor::TransactionalSql {
                            id: format!("step-{index}"),
                            sql_path: format!("{base}/steps/step-{index}.sql"),
                            // The one field that the statement writes or constrains.
                            objects: person
                                .fields
                                .iter()
                                .filter(|(_, field)| {
                                    [" SET ", " COLUMN "].iter().any(|before| {
                                        sql.contains(&format!("{before}{} ", field.physical_name))
                                    })
                                })
                                .map(|(id, field)| ReviewedMigrationObject {
                                    schema: "registry_data".to_owned(),
                                    table: person.physical_table.clone(),
                                    entity_id: "person".to_owned(),
                                    kind: ReviewedMigrationObjectKind::Field,
                                    member_id: Some(id.clone()),
                                    physical_name: field.physical_name.clone(),
                                })
                                .collect(),
                            affected_rows: writes(sql)
                                .then_some(AffectedRowBounds { min: 0, max: 10 }),
                        },
                    )
                    .collect(),
                pre_assertions: assertion("pre"),
                post_assertions: assertion("post"),
                rehearsal_receipt_path: format!("{base}/rehearsal.json"),
                backup_binding_path: None,
            };
            let descriptor_bytes = canonical(&serde_json::to_value(&descriptor).unwrap());
            let digests = |files: &[ReviewedMigrationFile]| {
                files
                    .iter()
                    .map(|file| ArtifactDigestBinding {
                        path: file.path.clone(),
                        sha256: digest(&file.bytes),
                    })
                    .collect()
            };
            let receipt = MigrationRehearsalReceipt {
                prior_package_digest: self.active.package_digest.clone(),
                prior_schema_fingerprint: self.active.schema_fingerprint.clone(),
                plan_sha256: digest(&descriptor_bytes),
                sql_sha256: digests(&step_files),
                assertion_sha256: digests(&assertion_files),
                fixture_inventory: fixture_files
                    .iter()
                    .map(|file| RehearsalFixture {
                        id: "one".to_owned(),
                        path: file.path.clone(),
                        sha256: digest(&file.bytes),
                        row_count: 1,
                    })
                    .collect(),
                postgres_major: 17,
                row_assertions: (0..)
                    .zip(steps)
                    .filter(|(_, sql)| writes(sql))
                    .map(|(index, _): (usize, _)| RehearsalRowAssertion {
                        step_id: format!("step-{index}"),
                        affected_rows: 1,
                    })
                    .collect(),
                final_schema_fingerprint: fingerprint.clone(),
            };
            let receipt = ReviewedMigrationFile {
                path: descriptor.rehearsal_receipt_path,
                bytes: canonical(&serde_json::to_value(&receipt).unwrap()),
            };
            let mut files = [step_files, assertion_files, vec![receipt]].concat();
            files.extend(fixture_files);
            files.sort_by(|left, right| left.path.cmp(&right.path));
            migrations.push(ReviewedMigrationSource {
                module_id: "core".to_owned(),
                descriptor: ReviewedMigrationFile {
                    path: format!("{base}/descriptor.json"),
                    bytes: descriptor_bytes,
                },
                files,
            });
        }
        assert!(!migrations.is_empty(), "the edit needs a review");
        build_package_in_dir(
            &self.packages,
            name,
            Some(&self.active.package_digest),
            fingerprint,
            module,
            PackageMigrationPlanInput::ReviewedSuccessor {
                prior_registry: Box::new(self.initial.registry().clone()),
                prior_schema_fingerprint: self.active.schema_fingerprint.clone(),
                migrations,
            },
        )
    }

    async fn planned_impacts(
        &self,
        package: &registry_breg::package::VerifiedPackage,
    ) -> Vec<FieldRuleImpact> {
        self.planned(package).await.field_rule_impacts
    }

    async fn planned(
        &self,
        package: &registry_breg::package::VerifiedPackage,
    ) -> registry_breg::migration::ActivationPlan {
        plan_verified_package(ApplyVerifiedPackageRequest::plan(
            &self.database.migration_config,
            package,
            ActivationDeployment::new("local", INSTANCE_ID, DATABASE_ID),
            ApplyPrecondition::Successor {
                current: &self.active,
            },
            ApplyRoles::new(&self.database.migration_role, &self.database.runtime_role),
            ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60))
                .expect("valid timeouts"),
        ))
        .await
        .expect("successor plans")
    }

    async fn apply_successor(
        &self,
        package: &registry_breg::package::VerifiedPackage,
    ) -> Result<ExpectedRegistryIdentity, MigrationError> {
        apply(
            &self.database,
            package,
            ApplyPrecondition::Successor {
                current: &self.active,
            },
        )
        .await
    }

    /// The Record routes of `package`, which `identity` activated.
    fn serve(
        &self,
        package: &registry_breg::package::VerifiedPackage,
        identity: &ExpectedRegistryIdentity,
    ) -> (axum::Router, registry_breg::postgres::RuntimePool) {
        let lock_key = RegistryLockKey::derive(&identity.package_id)
            .expect("lock key derives")
            .for_posture(registry_platform_config::Posture::Development);
        serve(
            &self.database,
            Arc::new(package.registry().clone()),
            identity,
            lock_key,
            None,
        )
    }

    /// Everything a refused apply must leave as it was: the active package,
    /// the maintenance state, the migration ledger and the table's columns.
    async fn activation_state(&self) -> (String, String, Option<String>, i64, Vec<String>) {
        let row = self
            .database
            .admin
            .query_one(
                "SELECT active_package_digest, maintenance_status,
                        maintenance_target_package_digest,
                        (SELECT count(*) FROM registry_internal.registry_migrations)
                 FROM registry_internal.registry_state WHERE singleton",
                &[],
            )
            .await
            .expect("registry state reads");
        let columns = self
            .database
            .admin
            .query(
                "SELECT column_name::text FROM information_schema.columns
                 WHERE table_schema = 'registry_data' AND table_name = $1
                 ORDER BY 1",
                &[&self.initial.registry().entities()["person"].physical_table],
            )
            .await
            .expect("table columns read")
            .iter()
            .map(|column| column.get(0))
            .collect();
        (row.get(0), row.get(1), row.get(2), row.get(3), columns)
    }
}

fn compiled(module: &[u8]) -> registry_breg::CompiledRegistry {
    let module = parse_module_yaml(module).expect("module parses");
    let project = parse_project_json(&migration_project_bytes(&module_digest(&module)))
        .expect("project parses");
    compile_project(&project, &[module], CompileProfile::Authoring).expect("project compiles")
}

async fn module_fingerprint(module: &[u8]) -> String {
    let database = TestDatabase::create(1).await;
    let fingerprint = measure_fingerprint(&database, &compiled(module)).await;
    database.cleanup().await;
    fingerprint
}

async fn apply(
    database: &TestDatabase,
    package: &registry_breg::package::VerifiedPackage,
    precondition: ApplyPrecondition<'_>,
) -> Result<ExpectedRegistryIdentity, MigrationError> {
    database.provision_policy_roles(package.registry()).await;
    apply_verified_package(ApplyVerifiedPackageRequest::new(
        &database.migration_config,
        package,
        ActivationDeployment::new("local", INSTANCE_ID, DATABASE_ID),
        precondition,
        ApplyRoles::new(&database.migration_role, &database.runtime_role),
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(60))
            .expect("valid timeouts"),
        database.activation_audit(),
    ))
    .await
}

async fn create_person(app: &axum::Router, key: &str, data: Value) -> Resp {
    read_resp(
        send(
            app,
            Method::POST,
            "/v1/records/people?accessProfile=writer",
            claims_with_scopes("zone-a", &["records:write"]),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", key),
            ],
            serde_json::to_vec(&json!({ "data": data })).expect("body serializes"),
        )
        .await,
    )
    .await
}

/// PostgreSQL lets `.` match a line break and ECMAScript does not. The served
/// schema may not refuse a value the server accepts, so it leaves the pattern
/// to the server and says so.
#[tokio::test]
async fn a_value_the_server_accepts_is_never_refused_by_the_served_schema() {
    let database = TestDatabase::create(8).await;
    let mut project = person_project_json(false);
    project["recordTypes"]["person"]["fields"]
        .as_array_mut()
        .expect("person fields")
        .push(json!({
            "id": "note", "type": "text", "maximumLength": 80,
            "classification": "internal", "pattern": "^.{1,40}$"
        }));
    let grant = &mut project["accessProfiles"]["registrar"]["permissions"]["records"][0];
    for list in ["readableFields", "writableFields"] {
        grant[list].as_array_mut().expect(list).push(json!("note"));
    }
    let (app, pool, compiled, _, _) = build_app(&database, project, "field-rules-pg", false).await;

    let two_lines = "first line\nsecond line";
    let created = read_resp(
        send(
            &app,
            Method::POST,
            "/v1/records/people",
            claims_with_scopes("zone-a", &["records:write"]),
            &[
                ("content-type", "application/json"),
                ("idempotency-key", "two-lines"),
            ],
            serde_json::to_vec(&json!({
                "data": { "jurisdiction": "zone-a", "note": two_lines }
            }))
            .expect("body serializes"),
        )
        .await,
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);

    let artifact = compiled
        .artifacts()
        .entries()
        .values()
        .find(|artifact| artifact.path == "generated/schemas/person.schema.json")
        .expect("the person schema is served");
    let schema: Value = serde_json::from_slice(&artifact.bytes).expect("the schema is JSON");
    let note = jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&schema["properties"]["note"])
        .expect("the note schema compiles");
    assert!(
        note.is_valid(&json!(two_lines)),
        "{}",
        schema["properties"]["note"]
    );
    assert!(
        !note.is_valid(&json!("x".repeat(81))),
        "the schema still bounds the note"
    );
    assert!(
        schema["x-registry-serverChecked"]
            .as_array()
            .is_some_and(|rules| rules.contains(&json!("note.pattern"))),
        "{schema}"
    );

    drop(app);
    drop(pool);
    database.cleanup().await;
}

async fn get_person(app: &axum::Router, record_id: &str) -> Resp {
    read_resp(
        send(
            app,
            Method::GET,
            &format!("/v1/records/people/{record_id}?accessProfile=writer"),
            claims_with_scopes("zone-a", &["records:write"]),
            &[],
            Vec::new(),
        )
        .await,
    )
    .await
}

fn only_impact(impacts: &[FieldRuleImpact]) -> &FieldRuleImpact {
    assert_eq!(impacts.len(), 1, "{impacts:?}");
    &impacts[0]
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_a_rule_on_a_new_field_before_maintenance() {
    let registry = AppliedRegistry::start(edited_module(|_| {})).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    let mut married = Vec::new();
    for key in ["first-married", "second-married"] {
        let created = create_person(
            &app,
            key,
            json!({ "jurisdiction": "zone-a", "maritalStatus": "married" }),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        let id = created.body["data"]["recordId"]
            .as_str()
            .expect("create answers the Record identifier")
            .to_owned();
        married.push((id, created.etag.expect("create answers an ETag")));
    }
    let single = create_person(
        &app,
        "single",
        json!({ "jurisdiction": "zone-a", "maritalStatus": "single" }),
    )
    .await;
    assert_eq!(single.status, StatusCode::CREATED, "{}", single.body);

    let successor = registry
        .successor(
            "marriage-place",
            edited_module(|person| {
                add_writer_field(
                    person,
                    json!({
                        "id": "marriage-place",
                        "type": "string",
                        "maximumLength": 80,
                        "classification": "internal",
                        "requiredWhen": { "field": "marital-status", "equals": "married" }
                    }),
                );
            }),
        )
        .await;
    let before = registry.activation_state().await;
    assert_eq!(before.1, "ready");
    assert_eq!(before.2, None);
    let stored = get_person(&app, &married[0].0).await;
    assert_eq!(stored.status, StatusCode::OK, "{}", stored.body);

    let impacts = registry.planned_impacts(&successor).await;
    let impact = only_impact(&impacts);
    assert_eq!(impact.rule_id, "marriage-place.required-when");
    assert_eq!(impact.violating_rows, Some(2));
    assert_eq!(
        impact.violation_filter, None,
        "the active package refuses a filter that names the new field"
    );

    match registry.apply_successor(&successor).await {
        Err(MigrationError::FieldRuleViolations(violations)) => {
            let violation = only_impact(&violations);
            assert_eq!(violation.record_type, "person");
            assert_eq!(violation.field, "marriage-place");
            assert_eq!(violation.violating_rows, Some(2));
        }
        other => panic!("expected MigrationError::FieldRuleViolations, got {other:?}"),
    }
    assert_eq!(
        registry.activation_state().await,
        before,
        "a refused apply enters no maintenance and changes no schema"
    );
    let still_stored = get_person(&app, &married[0].0).await;
    assert_eq!(still_stored.status, StatusCode::OK, "{}", still_stored.body);
    assert_eq!(still_stored.etag, stored.etag);
    assert_eq!(still_stored.body["data"], stored.body["data"]);

    // The active package still takes writes, which is how staff bring the
    // Records in line.
    for (index, (record_id, etag)) in married.iter().enumerate() {
        let corrected = read_resp(
            send(
                &app,
                Method::PATCH,
                &format!("/v1/records/people/{record_id}?accessProfile=writer"),
                claims_with_scopes("zone-a", &["records:write"]),
                &[
                    ("content-type", "application/json-patch+json"),
                    ("idempotency-key", &format!("correct-{index}")),
                    ("if-match", etag),
                ],
                serde_json::to_vec(&json!([
                    { "op": "replace", "path": "/data/maritalStatus", "value": "single" }
                ]))
                .expect("patch serializes"),
            )
            .await,
        )
        .await;
        assert_eq!(corrected.status, StatusCode::OK, "{}", corrected.body);
    }
    assert_eq!(
        only_impact(&registry.planned_impacts(&successor).await).violating_rows,
        Some(0)
    );
    let applied = registry
        .apply_successor(&successor)
        .await
        .expect("the same package applies once no Record breaks the rule");
    let after = registry.activation_state().await;
    assert_eq!(after.0, applied.package_digest);
    assert_ne!(after.0, before.0);
    assert_eq!(after.1, "ready");
    assert_eq!(after.2, None);

    drop(app);
    drop(pool);
    let (app, pool) = registry.serve(&successor, &applied);
    let refused = create_person(
        &app,
        "married-without-place",
        json!({ "jurisdiction": "zone-a", "maritalStatus": "married" }),
    )
    .await;
    assert_field_rule_problem(
        &refused,
        "required-when",
        "/marriagePlace",
        "marriage-place.required-when",
        "marriage-place",
        &["marital-status", "maritalStatus"],
    );

    drop(app);
    drop(pool);
    registry.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plan_reads_every_field_the_package_adds_as_empty() {
    let registry = AppliedRegistry::start(edited_module(|_| {})).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, data) in [
        (
            "with-spouse",
            json!({ "jurisdiction": "zone-a", "maritalStatus": "married", "spouseName": "Sam" }),
        ),
        (
            "without-spouse",
            json!({ "jurisdiction": "zone-a", "maritalStatus": "married" }),
        ),
    ] {
        let created = create_person(&app, key, data).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);

    let separation_date = json!({
        "id": "separation-date",
        "type": "date",
        "classification": "internal"
    });
    let mut allowed = separation_date.clone();
    allowed["allowedWhen"] = json!({ "field": "marital-status", "equals": "single" });
    for (name, field, spouse_rule, rule_id, violating) in [
        (
            "allowed-new-field",
            allowed,
            None,
            "separation-date.allowed-when",
            0,
        ),
        (
            "required-while-new-field-empty",
            separation_date.clone(),
            Some((
                "requiredWhen",
                json!({ "field": "separation-date", "isNull": true }),
            )),
            "spouse-name.required-when",
            1,
        ),
        (
            "allowed-once-new-field-set",
            separation_date,
            Some((
                "allowedWhen",
                json!({ "field": "separation-date", "isNull": false }),
            )),
            "spouse-name.allowed-when",
            1,
        ),
    ] {
        let successor = registry
            .successor(
                name,
                edited_module(|person| {
                    add_writer_field(person, field);
                    if let Some((keyword, rule)) = spouse_rule {
                        add_spouse_rule(person, keyword, rule);
                    }
                }),
            )
            .await;
        let impacts = registry.planned_impacts(&successor).await;
        let impact = only_impact(&impacts);
        assert_eq!(impact.rule_id, rule_id, "{name}");
        assert_eq!(impact.violating_rows, Some(violating), "{name}");
        assert_eq!(impact.violation_filter, None, "{name}");
    }

    registry.database.cleanup().await;
}

/// A review that names access or metadata changes runs nothing over the
/// Records, so it does not stand in for the count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_counts_a_rule_that_arrives_with_a_review_of_access_alone() {
    let registry = AppliedRegistry::start(edited_module(|_| {})).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    let created = create_person(
        &app,
        "married",
        json!({ "jurisdiction": "zone-a", "maritalStatus": "married" }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    drop(app);
    drop(pool);

    let module = edited_module(|person| {
        add_spouse_rule(
            person,
            "requiredWhen",
            json!({ "field": "marital-status", "equals": "married" }),
        );
        person["accessProfiles"]["writer"]["filterableFields"] = json!(["marital-status"]);
    });
    let successor = registry
        .reviewed_successor("reviewed-access", module, &[])
        .await;
    let plan = successor
        .reviewed_migration_plan()
        .expect("the package carries a reviewed migration");
    assert!(plan
        .migrations()
        .iter()
        .all(|migration| migration.steps.is_empty()));

    assert_eq!(
        only_impact(&registry.planned_impacts(&successor).await).violating_rows,
        Some(1)
    );
    let before = registry.activation_state().await;
    match registry.apply_successor(&successor).await {
        Err(MigrationError::FieldRuleViolations(violations)) => {
            assert_eq!(only_impact(&violations).violating_rows, Some(1));
        }
        other => panic!("expected MigrationError::FieldRuleViolations, got {other:?}"),
    }
    assert_eq!(registry.activation_state().await, before);
    registry.database.cleanup().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_counts_a_rule_that_arrives_with_a_longer_text_limit() {
    let text_limit = |person: &mut Value, limit: u64| {
        let spouse = person["fields"]
            .as_array_mut()
            .expect("fields are listed")
            .iter_mut()
            .find(|field| field["id"] == "spouse-name")
            .expect("spouse-name is declared");
        spouse["type"] = json!("text");
        spouse["maximumLength"] = json!(limit);
    };
    let registry = AppliedRegistry::start(edited_module(|person| text_limit(person, 80))).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    let created = create_person(
        &app,
        "married",
        json!({ "jurisdiction": "zone-a", "maritalStatus": "married" }),
    )
    .await;
    assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    drop(app);
    drop(pool);

    let successor = registry
        .successor(
            "longer-spouse-name",
            edited_module(|person| {
                text_limit(person, 120);
                add_spouse_rule(
                    person,
                    "requiredWhen",
                    json!({ "field": "marital-status", "equals": "married" }),
                );
            }),
        )
        .await;
    let before = registry.activation_state().await;
    match registry.apply_successor(&successor).await {
        Err(MigrationError::FieldRuleViolations(violations)) => {
            let violation = only_impact(&violations);
            assert_eq!(violation.violating_rows, Some(1));
            assert!(violation.violation_filter.is_some());
        }
        other => panic!("expected MigrationError::FieldRuleViolations, got {other:?}"),
    }
    assert_eq!(registry.activation_state().await, before);

    registry.database.cleanup().await;
}

/// The module without a rule, for a Record type that also holds a code, two
/// numbers and a period, so that a successor can add each kind of constraint.
fn constrained_module(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    edited_module(|person| {
        for field in [
            json!({ "id": "code", "type": "string", "maximumLength": 40,
                    "required": true, "classification": "internal" }),
            json!({ "id": "adults", "type": "int64", "classification": "internal" }),
            json!({ "id": "members", "type": "int64", "classification": "internal" }),
            json!({ "id": "valid-from", "type": "date", "required": true,
                    "classification": "internal" }),
            json!({ "id": "valid-to", "type": "date", "classification": "internal" }),
        ] {
            add_writer_field(person, field);
        }
        person["temporal"] = json!({ "startField": "valid-from", "endField": "valid-to" });
        // Every profile that queries a temporal type reads its period.
        for profile in person["accessProfiles"]
            .as_object_mut()
            .expect("profiles are an object")
            .values_mut()
        {
            let readable = profile["readableFields"]
                .as_array_mut()
                .expect("profile lists its readable fields");
            for id in ["valid-from", "valid-to"] {
                if !readable.contains(&json!(id)) {
                    readable.push(json!(id));
                }
            }
        }
        edit(person);
    })
}

/// Two Records that break every constraint of [`added_constraints`] and one
/// that breaks none.
fn constrained_people() -> [(&'static str, Value); 3] {
    let broken = json!({
        "jurisdiction": "zone-a", "maritalStatus": "married", "code": "a1",
        "adults": 12, "members": 3, "validFrom": "2026-01-01"
    });
    [
        ("first-broken", broken.clone()),
        ("second-broken", broken),
        (
            "kept",
            json!({
                "jurisdiction": "zone-a", "maritalStatus": "single", "code": "B2",
                "adults": 2, "members": 3, "validFrom": "2026-01-01"
            }),
        ),
    ]
}

/// One edit for each kind, the ID its impact names, and how many of the
/// [`constrained_people`] break it.
#[allow(clippy::type_complexity)]
fn added_constraints() -> Vec<(&'static str, &'static str, u64, Box<dyn Fn(&mut Value)>)> {
    let constraint = |constraint: Value| -> Box<dyn Fn(&mut Value)> {
        Box::new(move |person: &mut Value| person["constraints"] = json!([constraint]))
    };
    vec![
        (
            "unique",
            "one-code",
            2,
            constraint(json!({ "id": "one-code", "type": "unique", "fields": ["code"] })),
        ),
        (
            "unique",
            "one-active-code",
            2,
            constraint(json!({ "id": "one-active-code", "type": "unique",
                    "fields": ["code"], "activeOnly": true })),
        ),
        (
            "int-range",
            "few-adults",
            2,
            constraint(json!({ "id": "few-adults", "type": "int-range",
                    "field": "adults", "maximum": 10 })),
        ),
        (
            "compare",
            "adults-are-members",
            2,
            constraint(json!({ "id": "adults-are-members", "type": "compare",
                    "left": "adults", "operator": "less-than-or-equal", "right": "members" })),
        ),
        (
            "vocabulary",
            "only-single",
            2,
            constraint(json!({ "id": "only-single", "type": "vocabulary",
                    "field": "marital-status", "values": ["single"] })),
        ),
        (
            "temporal-non-overlap",
            "one-period",
            2,
            constraint(json!({ "id": "one-period", "type": "temporal-non-overlap",
                    "scopeFields": ["code"] })),
        ),
        (
            "pattern",
            "code.pattern",
            2,
            Box::new(|person: &mut Value| {
                person["fields"]
                    .as_array_mut()
                    .expect("fields are listed")
                    .iter_mut()
                    .find(|field| field["id"] == "code")
                    .expect("code is declared")["pattern"] = json!("^[A-Z][0-9]$");
            }),
        ),
    ]
}

/// PostgreSQL checks the stored Records when it adds a constraint. Without a
/// count first, that check fails after maintenance began and the registry
/// answers nothing until an operator reconciles it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_a_constraint_that_stored_records_break_before_maintenance() {
    let registry = AppliedRegistry::start(constrained_module(|_| {})).await;
    install_btree_gist(&registry.database).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    let mut people = Vec::new();
    for (key, data) in constrained_people() {
        let created = create_person(&app, key, data).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
        people.push(
            created.body["data"]["recordId"]
                .as_str()
                .expect("a created Record has its identifier")
                .to_owned(),
        );
    }
    let before = registry.activation_state().await;
    for (kind, id, violating_rows, edit) in added_constraints() {
        let successor = registry.successor(id, constrained_module(edit)).await;
        let plan = registry.planned(&successor).await;
        let [impact] = plan.constraint_impacts.as_slice() else {
            panic!(
                "{id}: one impact expected, got {:?}",
                plan.constraint_impacts
            );
        };
        assert_eq!(
            (
                impact.record_type.as_str(),
                impact.constraint.as_str(),
                impact.kind.as_str(),
                impact.violating_rows
            ),
            ("person", id, kind, Some(violating_rows))
        );
        let refused = registry
            .apply_successor(&successor)
            .await
            .expect_err("stored Records break the constraint");
        assert_eq!(
            refused,
            MigrationError::ConstraintViolations(vec![impact.clone()]),
            "{id}"
        );
        // The refusal names the rule and never a stored value.
        assert!(refused.to_string().contains(id), "{refused}");
        for value in ["a1", "married", "2026-01-01"] {
            assert!(!refused.to_string().contains(value), "{refused}");
        }
        assert_eq!(registry.activation_state().await, before, "{id}");
        for person in &people {
            let read = get_person(&app, person).await;
            assert_eq!(read.status, StatusCode::OK, "{id}: {}", read.body);
        }
    }
    drop(app);
    drop(pool);
    registry.database.cleanup().await;
}

/// PostgreSQL adds a check before the steps of a reviewed migration run, so
/// they cannot correct a Record for it. A plain `unique` constraint waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_counts_for_the_rules_that_come_before_the_reviewed_steps() {
    let registry = AppliedRegistry::start(constrained_module(|_| {})).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, mut data) in constrained_people() {
        data["code"] = json!(key);
        let created = create_person(&app, key, data).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);
    let entity = &registry.initial.registry().entities()["person"];
    let table = &entity.physical_table;
    let [adults, code] = ["adults", "code"].map(|id| &entity.fields[id].physical_name);
    let with_steps = |name: &'static str, edit: &dyn Fn(&mut Value), set: &str| {
        let module = constrained_module(|person| {
            field_of(person, "adults")["required"] = json!(true);
            edit(person);
        });
        let steps = [
            format!("UPDATE registry_data.{table} SET {adults} = {set}"),
            format!("ALTER TABLE registry_data.{table} ALTER COLUMN {adults} SET NOT NULL"),
        ];
        let registry = &registry;
        async move { registry.reviewed_successor(name, module, &steps).await }
    };
    let every_record = "1 WHERE true";
    let before = registry.activation_state().await;

    let few = |person: &mut Value| {
        person["constraints"] =
            json!([{ "id": "few-adults", "type": "int-range", "field": "adults", "maximum": 10 }]);
    };
    let few = with_steps("few-adults", &few, every_record).await;
    match registry.apply_successor(&few).await {
        Err(MigrationError::ConstraintViolations(violations)) => {
            assert_eq!(violations, registry.planned(&few).await.constraint_impacts);
            assert_eq!(violations[0].violating_rows, Some(2));
        }
        other => panic!("expected MigrationError::ConstraintViolations, got {other:?}"),
    }
    let rule = |person: &mut Value| {
        field_of(person, "members")["allowedWhen"] =
            json!({ "field": "marital-status", "equals": "single" });
    };
    let rule = with_steps("only-single", &rule, every_record).await;
    match registry.apply_successor(&rule).await {
        Err(MigrationError::FieldRuleViolations(violations)) => {
            assert_eq!(only_impact(&violations).violating_rows, Some(2));
        }
        other => panic!("expected MigrationError::FieldRuleViolations, got {other:?}"),
    }
    assert_eq!(registry.activation_state().await, before);

    let own = |person: &mut Value| {
        person["constraints"] =
            json!([{ "id": "own-adults", "type": "unique", "fields": ["adults"] }]);
    };
    let own = with_steps(
        "own-adults",
        &own,
        &format!("7 WHERE {code} = 'first-broken'"),
    )
    .await;
    let plan = registry.planned(&own).await;
    assert_eq!(plan.constraint_impacts[0].violating_rows, Some(2));
    registry
        .apply_successor(&own)
        .await
        .expect("the steps correct the Records before the constraint");
    registry.database.cleanup().await;
}

/// A step that ran has filled what the first count read as empty, so the same
/// `apply` goes on without a count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_resumes_after_a_step_that_filled_a_new_field() {
    let registry = AppliedRegistry::start(constrained_module(|_| {})).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, mut data) in constrained_people() {
        data["adults"] = json!(1);
        let created = create_person(&app, key, data).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);
    let module = constrained_module(|person| {
        field_of(person, "adults")["required"] = json!(true);
        add_writer_field(
            person,
            json!({ "id": "reason", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal" }),
        );
        field_of(person, "members")["allowedWhen"] = json!({ "anyOf": [
            { "field": "adults", "equals": 1 }, { "field": "reason", "equals": "moved" }] });
    });
    let candidate = compiled(&module);
    let entity = &candidate.entities()["person"];
    let table = format!("registry_data.{}", entity.physical_table);
    let [adults, reason, code] =
        ["adults", "reason", "code"].map(|id| &entity.fields[id].physical_name);
    let steps = [
        format!("UPDATE {table} SET {reason} = 'moved' WHERE true"),
        format!("UPDATE {table} SET {adults} = 7 WHERE true"),
        // Divides by zero until this Record is corrected.
        format!("UPDATE {table} SET {adults} = 1 / ({adults} - 7) WHERE {code} = 'B2'"),
        format!("ALTER TABLE {table} ALTER COLUMN {adults} SET NOT NULL"),
    ];
    let successor = registry.reviewed_successor("reason", module, &steps).await;
    registry
        .apply_successor(&successor)
        .await
        .expect_err("the third step fails");
    registry
        .database
        .admin
        .batch_execute(&format!(
            "UPDATE {table} SET {adults} = 8 WHERE {code} = 'B2'"
        ))
        .await
        .unwrap();
    registry
        .apply_successor(&successor)
        .await
        .expect("the same apply finishes");
    registry.database.cleanup().await;
}

/// A package that adds the start of an interval adds the constraint before a
/// step fills the start, and PostgreSQL takes an empty start as one before all
/// others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_without_a_start_overlap_each_other() {
    let without_interval = constrained_module(|person| {
        person.as_object_mut().unwrap().remove("temporal");
        for id in ["valid-from", "valid-to"] {
            remove_member(person, id);
        }
    });
    let registry = AppliedRegistry::start(without_interval).await;
    install_btree_gist(&registry.database).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, code) in [("first", "A1"), ("second", "A1"), ("alone", "B2")] {
        let data = json!({ "jurisdiction": "zone-a", "code": code });
        let created = create_person(&app, key, data).await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);
    let module = one_period_module(true);
    let candidate = compiled(&module);
    let entity = &candidate.entities()["person"];
    let step = format!(
        "UPDATE registry_data.{} SET {} = '2026-01-01' WHERE true",
        entity.physical_table, entity.fields["valid-from"].physical_name
    );
    let successor = registry
        .reviewed_successor("one-period", module, &[step])
        .await;
    match registry.apply_successor(&successor).await {
        Err(MigrationError::ConstraintViolations(violations)) => {
            assert_eq!(violations[0].violating_rows, Some(2));
        }
        other => panic!("expected MigrationError::ConstraintViolations, got {other:?}"),
    }
    registry.database.cleanup().await;
}

/// Records with a period and no `temporal` block, with or without the
/// constraint that each code has one period at a time.
fn one_period_module(constrained: bool) -> Vec<u8> {
    constrained_module(|person| {
        person.as_object_mut().unwrap().remove("temporal");
        for id in ["valid-from", "valid-to"] {
            field_of(person, id)["validTimeRole"] = json!(id);
        }
        if constrained {
            person["constraints"] = json!([{ "id": "one-period",
                "type": "temporal-non-overlap", "scopeFields": ["code"] }]);
        }
    })
}

/// Without a `temporal` block no check keeps the end after the start, and
/// PostgreSQL refuses to make a range of such a Record.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_interval_that_ends_before_it_starts_breaks_the_constraint() {
    let registry = AppliedRegistry::start(one_period_module(false)).await;
    install_btree_gist(&registry.database).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, to) in [
        ("inverted", "2026-01-01"),
        ("kept", "2026-03-01"),
        ("empty", "2026-02-01"),
    ] {
        let created = create_person(
            &app,
            key,
            json!({ "jurisdiction": "zone-a", "code": "A1", "validFrom": "2026-02-01", "validTo": to }),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);
    let successor = registry
        .successor("one-period", one_period_module(true))
        .await;
    let impacts = registry.planned(&successor).await.constraint_impacts;
    assert_eq!(impacts[0].violating_rows, Some(1), "{impacts:?}");
    registry.database.cleanup().await;
}

/// A count that waits for one table keeps no other table locked, so a report
/// that reads both ends and lets the count go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_count_locks_one_table_at_a_time() {
    let two_types = |constrained: bool| {
        let mut module: Value = serde_json::from_slice(&constrained_module(|person| {
            if constrained {
                person["constraints"] = json!([{ "id": "few-adults", "type": "int-range",
                    "field": "adults", "maximum": 10 }]);
            }
        }))
        .unwrap();
        let mut boat = module["recordTypes"]["person"].clone();
        boat["route"] = json!("boats");
        module["recordTypes"]["boat"] = boat;
        serde_json::to_vec(&module).unwrap()
    };
    let registry = AppliedRegistry::start(two_types(false)).await;
    let successor = registry.successor("few-adults", two_types(true)).await;
    let mut tables = ["person", "boat"].map(|id| {
        registry.initial.registry().entities()[id]
            .physical_table
            .clone()
    });
    tables.sort();
    let report = &registry.database.admin;
    report
        .batch_execute(&format!(
            "BEGIN; SELECT count(*) FROM registry_data.\"{}\"",
            tables[1]
        ))
        .await
        .expect("the report reads the later table");
    let read_both = async {
        let waits = "SELECT EXISTS (SELECT 1 FROM pg_catalog.pg_locks WHERE NOT granted
                     AND relation = format('registry_data.%I', $1::text)::regclass)";
        while !report
            .query_one(waits, &[&tables[1]])
            .await
            .unwrap()
            .get::<_, bool>(0)
        {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        report
            .batch_execute(&format!(
                "SET LOCAL lock_timeout = '500ms'; SELECT count(*) FROM registry_data.\"{}\"; COMMIT",
                tables[0]
            ))
            .await
            .expect("the earlier table is free again");
    };
    let (plan, ()) = tokio::join!(registry.planned(&successor), read_both);
    assert_eq!(plan.constraint_impacts.len(), 2);
    registry.database.cleanup().await;
}

/// The count of overlapping intervals agrees with a comparison of every pair,
/// and is zero exactly when PostgreSQL accepts the constraint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_overlap_count_agrees_with_every_pair_and_with_postgresql() {
    for (field_type, closing, bounds) in [
        ("date", "endField", "daterange(one, two, '[)')"),
        ("date", "lastDayField", "daterange(one, two, '[]')"),
        ("timestamp", "endField", "tstzrange(one, two, '[)')"),
    ] {
        let typed = |person: &mut Value| {
            for field in person["fields"].as_array_mut().expect("fields are listed") {
                if ["valid-from", "valid-to"].contains(&field["id"].as_str().unwrap()) {
                    field["type"] = json!(field_type);
                }
            }
            person["temporal"] = json!({ "startField": "valid-from", closing: "valid-to" });
        };
        let registry = AppliedRegistry::start(constrained_module(typed)).await;
        install_btree_gist(&registry.database).await;
        let successor = registry
            .successor(
                "one-period",
                constrained_module(|person| {
                    typed(person);
                    person["constraints"] = json!([{ "id": "one-period",
                        "type": "temporal-non-overlap", "scopeFields": ["code"] }]);
                }),
            )
            .await;
        let constraint = &successor
            .registry()
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.sql.contains("EXCLUDE USING gist"))
            .expect("the constraint is an exclusion")
            .sql;
        let entity = &registry.initial.registry().entities()["person"];
        let table = format!("registry_data.\"{}\"", entity.physical_table);
        let column = |id: &str| format!("\"{}\"", entity.fields[id].physical_name);
        let (scope, from, to) = (column("code"), column("valid-from"), column("valid-to"));
        let admin = &registry.database.admin;
        // Days since the first of January. Every row is a scope, a start and
        // an end, which can be open.
        let store = |rows: &[(&'static str, Option<i64>, Option<i64>)]| {
            let day = |day: Option<i64>| {
                day.map_or_else(
                    || "NULL".to_owned(),
                    |day| format!("(date '2026-01-01' + {day})::{field_type}"),
                )
            };
            let values = rows
                .iter()
                .map(|(scope, from, to)| {
                    format!(
                        "(gen_random_uuid(), 'overlap-test', 'zone-a', '{scope}', {}, {})",
                        day(*from),
                        day(*to)
                    )
                })
                .collect::<Vec<_>>()
                .join(", ");
            format!(
                "INSERT INTO {table} (record_id, active_package_revision, {}, {scope}, {from}, {to}) VALUES {values}",
                column("jurisdiction"),
            )
        };

        // An interval without a start, or an empty one, is never stored.
        for (row, refused) in [
            (("a", None, Some(3)), SqlState::NOT_NULL_VIOLATION),
            (
                (
                    "a",
                    Some(3),
                    Some(if closing == "endField" { 3 } else { 2 }),
                ),
                SqlState::CHECK_VIOLATION,
            ),
        ] {
            let error = admin.batch_execute(&store(&[row])).await.unwrap_err();
            assert_eq!(error.code(), Some(&refused), "{closing}");
        }

        let (a, b) = ("a", "b");
        let mut cases = vec![
            // One long interval covers later ones that are not its neighbours.
            vec![
                (a, Some(1), Some(100)),
                (a, Some(2), Some(3)),
                (a, Some(50), Some(60)),
            ],
            vec![
                (a, Some(1), Some(100)),
                (a, Some(2), Some(3)),
                (a, Some(200), None),
            ],
            // The end of one is the start of the next.
            vec![
                (a, Some(1), Some(5)),
                (a, Some(5), Some(9)),
                (a, Some(10), Some(12)),
            ],
            // Equal starts, and equal intervals.
            vec![
                (a, Some(1), Some(5)),
                (a, Some(1), Some(3)),
                (b, Some(1), Some(5)),
            ],
            vec![
                (a, Some(1), Some(5)),
                (a, Some(1), Some(5)),
                (a, Some(6), None),
            ],
            // Open ends.
            vec![(a, Some(1), None), (a, Some(9), None), (b, Some(4), None)],
            vec![
                (a, Some(1), Some(4)),
                (a, Some(9), None),
                (b, Some(4), None),
            ],
        ];
        // The same intervals in each run.
        let mut state = 20_261_229_u64;
        let mut below = |limit: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            i64::try_from((state >> 33) % limit).unwrap()
        };
        for size in 0..40 {
            cases.push(
                (0..2 + size % 9)
                    .map(|_| {
                        let from = below(40);
                        let length = below(12) + 1;
                        (
                            [a, a, b][usize::try_from(below(3)).unwrap()],
                            Some(from),
                            (below(12) > 0).then_some(from + length),
                        )
                    })
                    .collect(),
            );
        }
        let (mut kept, mut broken) = (0, 0);
        for rows in cases {
            admin
                .batch_execute(&format!("DELETE FROM {table}; {}", store(&rows)))
                .await
                .expect("the rows are stored");
            let pairwise: i64 = admin
                .query_one(
                    &format!(
                        "WITH stored AS (SELECT record_id, {scope} AS scope, {} AS period FROM {table})
                         SELECT count(*) FROM stored AS a WHERE EXISTS (SELECT 1 FROM stored AS b
                         WHERE a.scope = b.scope AND a.record_id <> b.record_id AND a.period && b.period)",
                        bounds.replace("one", &from).replace("two", &to)
                    ),
                    &[],
                )
                .await
                .expect("the pairs compare")
                .get(0);
            let plan = registry.planned(&successor).await;
            assert_eq!(
                plan.constraint_impacts[0].violating_rows,
                Some(u64::try_from(pairwise).unwrap()),
                "{field_type} {closing}: {rows:?}"
            );
            let added = admin
                .batch_execute(&format!("BEGIN; {constraint}"))
                .await
                .map_err(|error| error.code().cloned());
            admin.batch_execute("ROLLBACK").await.unwrap();
            if pairwise == 0 {
                kept += 1;
                assert_eq!(added, Ok(()), "{field_type} {closing}: {rows:?}");
            } else {
                broken += 1;
                assert_eq!(
                    added,
                    Err(Some(SqlState::EXCLUSION_VIOLATION)),
                    "{field_type} {closing}: {rows:?}"
                );
            }
        }
        assert!(kept > 5 && broken > 5, "{kept} kept, {broken} broken");
        registry.database.cleanup().await;
    }
}

/// A session that keeps the table, such as a backup, stops the count. That is
/// no failed migration: nothing was changed, and the same command works later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_count_that_another_session_stops_changes_nothing() {
    let registry = AppliedRegistry::start(constrained_module(|_| {})).await;
    install_btree_gist(&registry.database).await;
    let before = registry.activation_state().await;
    let (_, id, _, edit) = added_constraints().remove(0);
    let successor = registry.successor(id, constrained_module(edit)).await;
    let table = &successor.registry().entities()["person"].physical_table;
    let other = &registry.database.admin;
    other
        .batch_execute(&format!(
            "BEGIN; SELECT count(*) FROM registry_data.\"{table}\""
        ))
        .await
        .expect("the other session reads the table");

    let stopped = registry
        .apply_successor(&successor)
        .await
        .expect_err("the table is held");
    let MigrationError::StoredRecordCountStopped(failure) = &stopped else {
        panic!("{stopped:?}");
    };
    assert_eq!(failure.sqlstate.as_deref(), Some("55P03"), "{stopped}");
    assert_eq!(registry.activation_state().await, before);

    other
        .batch_execute("ROLLBACK")
        .await
        .expect("the other session ends");
    registry
        .apply_successor(&successor)
        .await
        .expect("the same package applies once the table is free");
    registry.database.cleanup().await;
}

/// No stored Record reaches the pattern of a field or Record type the package
/// adds, so a count alone never makes PostgreSQL read it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_refuses_an_unreadable_pattern_on_a_new_field_or_type_before_maintenance() {
    let registry = AppliedRegistry::start(edited_module(|_| {})).await;
    let before = registry.activation_state().await;
    let code = json!({ "id": "code", "type": "string", "maximumLength": 40,
        "pattern": "[", "classification": "internal" });
    let add_code = |entity: &mut Value| {
        entity["fields"]
            .as_array_mut()
            .expect("fields are listed")
            .push(code.clone());
    };
    let new_field = edited_module(add_code);
    let mut new_type: Value =
        serde_json::from_slice(&edited_module(|_| {})).expect("module JSON parses");
    let mut boat = new_type["recordTypes"]["person"].clone();
    boat["route"] = json!("boats");
    add_code(&mut boat);
    new_type["recordTypes"]["boat"] = boat;
    let new_type = serde_json::to_vec(&new_type).expect("module serializes");
    for (entity, module) in [("person", new_field), ("boat", new_type)] {
        let successor = build_package_in_dir(
            &registry.packages,
            entity,
            Some(&registry.active.package_digest),
            // Measuring the schema would already refuse the pattern.
            format!("sha256:{}", "f".repeat(64)),
            module,
            PackageMigrationPlanInput::Successor {
                prior_registry: Box::new(registry.initial.registry().clone()),
            },
        );
        assert_eq!(
            registry.apply_successor(&successor).await.unwrap_err(),
            MigrationError::FieldPatternSyntaxRefused {
                entity_id: entity.to_owned(),
                field_id: "code".to_owned(),
            }
        );
        assert_eq!(registry.activation_state().await, before, "{entity}");
    }
    registry.database.cleanup().await;
}

/// The count follows PostgreSQL: Records without a value equal no other, and
/// Records the condition leaves out are not compared. The constraint then
/// installs.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn apply_installs_the_constraints_that_every_stored_record_keeps() {
    let registry = AppliedRegistry::start(constrained_module(|_| {})).await;
    install_btree_gist(&registry.database).await;
    let (app, pool) = registry.serve(&registry.initial, &registry.active);
    for (key, from, to) in [
        ("first", "2026-01-01", "2026-02-01"),
        ("next", "2026-02-01", "2026-03-01"),
    ] {
        let created = create_person(
            &app,
            key,
            json!({ "jurisdiction": "zone-a", "code": "A1", "validFrom": from, "validTo": to }),
        )
        .await;
        assert_eq!(created.status, StatusCode::CREATED, "{}", created.body);
    }
    drop(app);
    drop(pool);
    let successor = registry
        .successor(
            "kept",
            constrained_module(|person| {
                person["constraints"] = json!([
                    { "id": "one-spouse", "type": "unique", "fields": ["spouse-name"] },
                    { "id": "one-married-code", "type": "unique", "fields": ["code"],
                      "when": { "field": "marital-status", "equals": "married" } },
                    { "id": "few-adults", "type": "int-range", "field": "adults", "maximum": 10 },
                    { "id": "one-period", "type": "temporal-non-overlap", "scopeFields": ["code"] },
                ]);
            }),
        )
        .await;
    let counts = registry
        .planned(&successor)
        .await
        .constraint_impacts
        .into_iter()
        .map(|impact| (impact.constraint, impact.violating_rows))
        .collect::<Vec<_>>();
    assert_eq!(
        counts,
        ["few-adults", "one-married-code", "one-period", "one-spouse"]
            .map(|id| (id.to_owned(), Some(0)))
    );
    registry
        .apply_successor(&successor)
        .await
        .expect("no stored Record breaks a constraint");
    registry.database.cleanup().await;
}
