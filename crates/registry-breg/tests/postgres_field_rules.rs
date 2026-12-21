// SPDX-License-Identifier: Apache-2.0

//! Live PostgreSQL 17 integration tests for conditional field rules
//! (`requiredWhen` / `allowedWhen`, issue #3523).

#![cfg(feature = "postgres-test")]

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
use registry_breg::cursor::CursorCodec;
use registry_breg::field_encryption::{FieldEncryptionProvider, FieldEncryptionService};
use registry_breg::migration::{
    apply_verified_package, plan_verified_package, ActivationDeployment, ApplyPrecondition,
    ApplyRoles, ApplyTimeouts, ApplyVerifiedPackageRequest, MigrationError,
};
use registry_breg::package::{
    load_package, prepare_package, PackageBuildRequest, PackageLoadContext,
    PackageMigrationPlanInput, PackageModuleSource, PackageSourceFile,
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
    let mut direct_claims = std::collections::BTreeMap::new();
    direct_claims.insert(
        "jurisdiction".to_owned(),
        VerifiedClaimValue::direct_string(zone).expect("direct claim"),
    );
    VerifiedRequestClaims::authenticated(
        "registry_principal",
        PRINCIPAL,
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

    let pool = database.runtime_config.build_pool().expect("pool builds");
    let cursors = test_cursor_codec();
    let audit = database.audit(
        AuditProfile::production_from_secret_bytes(vec![0x7d; 32].into())
            .expect("audit profile builds"),
    );
    let lock_key = RegistryLockKey::derive(package_id).expect("lock key derives");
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
        Duration::from_secs(2),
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
        compiled.clone(),
        read_identity,
        Arc::new(records),
        Arc::new(AlwaysReady),
        cursors,
    )
    .with_postgres_mutations(Arc::new(mutations));
    if let Some(service) = http_field_encryption {
        http_service = http_service.with_field_encryption(service);
    }
    let app = router(Arc::new(http_service));
    (app, pool, compiled, identity, secret_dir)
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

    let timeouts =
        ApplyTimeouts::new(Duration::from_secs(2), Duration::from_secs(5)).expect("valid timeouts");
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
